// SPDX-License-Identifier: AGPL-3.0-or-later

//! G22 (port of NAN-3503 to the ClickHouse product): the directory writer
//! behind a connector identity feed (`kind: identity`).
//!
//! On main, identity feeds staged snapshots at the lake's lean enrichment
//! coordinator. Here the directory is the ClickHouse `user_registry`
//! ReplacingMergeTree (keyed `(provider_id, external_id)`, latest `version`
//! wins) with the provider row in PostgreSQL `identity_providers`; the
//! connector runner writes both through this type, so a feed's users land in
//! the same table the native syncs and the `user_registry_dict` read.
//!
//! ```text
//!  feed (connector_feeds.id) ─► identity_providers row  id = cfeed_<feed>,
//!                                 connector_feed_id = <feed>  (one per feed)
//!  users page (full)  ─► upsert: replace the user's attributes; groups kept
//!  users page (delta) ─► upsert: patch (an absent field is unchanged);
//!                          `deleted: true` tombstones the user
//!  full run committed ─► retire_absent: tombstone live users not in the run
//!  memberships        ─► replace_groups: every live user's `groups` set to
//!                          what the walk found (none: emptied)
//! ```
//!
//! Every write is a higher-`version` row, so a later write always wins and a
//! retried page is idempotent. Versions are strictly increasing per writer
//! (wall-clock milliseconds, bumped past the previous one), so two writes to
//! the same user inside one millisecond still order.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicI64, Ordering};

use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use sqlx::{Postgres, QueryBuilder};
use uuid::Uuid;

use super::repository::{
    clamp_pg_opt_str, clamp_pg_str, pg_select_user_registry, sanitize_pg_groups,
    user_registry_read_source, IdentityRepository, IdentityRepositoryError, PgUserRegistryRow,
};
use super::types::{UserRecordUpsert, UserRegistryRow};

/// Free-text `user_registry` columns a connector row may carry.
pub const DIRECTORY_TEXT_FIELDS: &[&str] = &[
    "username",
    "upn",
    "email",
    "display_name",
    "first_name",
    "last_name",
    "department",
    "title",
    "manager_upn",
    "manager_display_name",
    "company",
    "office_location",
    "city",
    "country",
    "phone",
    "employee_id",
    "employee_type",
];

/// Rows per ClickHouse INSERT / ID read chunk.
const CHUNK: usize = 1000;

/// Rows per PostgreSQL multi-row UPDATE chunk (keeps bind params well below 65,535).
const PG_UPDATE_CHUNK: usize = 500;

/// One canonical directory row from a connector program. `None` / absent
/// means "not sent": a full row replaces the user's attributes (absent =
/// empty), a delta row patches them (absent = unchanged).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirectoryRow {
    pub external_id: String,
    /// Present text columns (keys from [`DIRECTORY_TEXT_FIELDS`]).
    pub text: BTreeMap<String, String>,
    pub account_status: Option<String>,
    pub account_enabled: Option<bool>,
    pub mfa_enabled: Option<bool>,
    /// Epoch milliseconds.
    pub last_sign_in_at: Option<i64>,
    pub created_in_directory_at: Option<i64>,
    /// Groups carried on the users row itself (most specs send memberships
    /// on their own streams instead).
    pub groups: Option<Vec<String>>,
    /// A tombstone: the vendor reports the user removed.
    pub deleted: bool,
    /// The row names its manager by id only and the id is resolved later:
    /// keep the stored `manager_upn` instead of clearing it.
    pub keep_manager: bool,
}

/// The `identity_providers.provider_type` a bundled identity connector feeds.
pub fn provider_type_for_connector(connector: &str) -> Option<&'static str> {
    match connector {
        "entra_directory" => Some("entra_id"),
        "okta_users" => Some("okta"),
        _ => None,
    }
}

/// The `identity_providers.id` of a feed: its `cfeed_...` typeid (stable,
/// unique per feed, within the VARCHAR(50) id).
pub fn provider_id_for_feed(feed_id: Uuid) -> String {
    crate::typeid::encode(crate::typeid::connector_feed::PREFIX, &feed_id)
}

#[derive(Debug, thiserror::Error)]
pub enum DirectoryFeedError {
    #[error(transparent)]
    Repository(#[from] IdentityRepositoryError),
    #[error(transparent)]
    ClickHouse(#[from] clickhouse::error::Error),
    #[error("identity provider id {0} is already used by a provider that is not this feed's")]
    ProviderIdTaken(String),
}

impl From<sqlx::Error> for DirectoryFeedError {
    fn from(e: sqlx::Error) -> Self {
        Self::Repository(IdentityRepositoryError::DatabaseError(e))
    }
}

/// Writes one connector identity feed's users into `user_registry`.
pub struct FeedDirectory {
    repo: IdentityRepository,
    provider_id: String,
    last_version: AtomicI64,
}

impl std::fmt::Debug for FeedDirectory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FeedDirectory").field("provider_id", &self.provider_id).finish_non_exhaustive()
    }
}

impl FeedDirectory {
    /// The feed's provider row, created on first use and kept in step with
    /// the feed's name. A row with the same id that some other owner holds
    /// is refused.
    pub async fn open(
        repo: IdentityRepository,
        feed_id: Uuid,
        name: &str,
        provider_type: &str,
    ) -> Result<Self, DirectoryFeedError> {
        let provider_id = provider_id_for_feed(feed_id);
        let name: String = name.chars().filter(|c| !c.is_control()).take(100).collect();
        let affected = sqlx::query(
            "INSERT INTO identity_providers (id, name, provider_type, enabled, config, connector_feed_id)
             VALUES ($1, $2, $3, true, '{}'::jsonb, $4)
             ON CONFLICT (id) DO UPDATE
                SET name = EXCLUDED.name, provider_type = EXCLUDED.provider_type, enabled = true
              WHERE identity_providers.connector_feed_id = EXCLUDED.connector_feed_id",
        )
        .bind(&provider_id)
        .bind(&name)
        .bind(provider_type)
        .bind(feed_id)
        .execute(repo.pool())
        .await?
        .rows_affected();
        if affected == 0 {
            return Err(DirectoryFeedError::ProviderIdTaken(provider_id));
        }
        Ok(Self {
            repo,
            provider_id,
            last_version: AtomicI64::new(0),
        })
    }

    pub fn provider_id(&self) -> &str {
        &self.provider_id
    }

    /// A version above every one this writer used and above the clock.
    fn next_version(&self) -> i64 {
        let now = Utc::now().timestamp_millis();
        let mut prev = self.last_version.load(Ordering::SeqCst);
        loop {
            let next = now.max(prev + 1);
            match self.last_version.compare_exchange(prev, next, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => return next,
                Err(seen) => prev = seen,
            }
        }
    }

    /// Mark the provider's sync as running.
    pub async fn mark_running(&self) -> Result<(), DirectoryFeedError> {
        self.repo
            .update_sync_status(&self.provider_id, "in_progress", None, None, None, None)
            .await?;
        Ok(())
    }

    /// Record the run's outcome on the provider row (status, error, user
    /// count, duration, rows applied).
    pub async fn finish(
        &self,
        status: &str,
        error: Option<&str>,
        duration_ms: i64,
        rows: u64,
    ) -> Result<(), DirectoryFeedError> {
        let users = self.repo.get_user_count(&self.provider_id).await.ok().map(|n| n.clamp(0, i32::MAX as i64) as i32);
        let counts = super::gate::SyncTally { total: rows, dead_lettered: 0, first_reason: None };
        self.repo
            .finish_sync(&self.provider_id, status, error, users, Some(duration_ms), Some(&counts))
            .await?;
        Ok(())
    }

    const SELECT: &'static str = "SELECT provider_id, external_id, username, upn, email, display_name, \
        first_name, last_name, department, title, manager_upn, \
        manager_display_name, company, office_location, city, country, groups, \
        account_enabled, account_status, mfa_enabled, \
        toUnixTimestamp64Milli(last_sign_in_at) AS last_sign_in_at, \
        toUnixTimestamp64Milli(created_in_directory_at) AS created_in_directory_at, \
        phone, employee_id, employee_type, sync_hash, \
        toUnixTimestamp64Milli(last_synced_at) AS last_synced_at, version";

    /// The latest row (any status) of each of `ids`.
    async fn rows_by_id(&self, ids: &[String]) -> Result<HashMap<String, UserRegistryRow>, DirectoryFeedError> {
        let mut out = HashMap::with_capacity(ids.len());
        if ids.is_empty() {
            return Ok(out);
        }
        if !self.repo.has_clickhouse() {
            let pg_rows = self.repo.pg_fetch_rows_by_id(&self.provider_id, ids).await?;
            for (k, r) in pg_rows {
                out.insert(k, UserRegistryRow::from(r));
            }
            return Ok(out);
        }
        let ch = self.repo.ch()?;
        let src = user_registry_read_source();
        for chunk in ids.chunks(CHUNK) {
            let rows: Vec<UserRegistryRow> = ch
                .query(&format!("{} FROM {src} WHERE provider_id = ? AND has(?, external_id)", Self::SELECT))
                .bind(&self.provider_id)
                .bind(chunk.to_vec())
                .fetch_all()
                .await?;
            for r in rows {
                out.insert(r.external_id.clone(), r);
            }
        }
        Ok(out)
    }

    /// Every live (not deleted) row of the feed's provider.
    async fn live_rows(&self) -> Result<Vec<UserRegistryRow>, DirectoryFeedError> {
        Ok(self.repo.fetch_live_rows_for_provider(&self.provider_id).await?)
    }

    async fn write(&self, rows: &[UserRecordUpsert]) -> Result<(), DirectoryFeedError> {
        if rows.is_empty() {
            return Ok(());
        }
        if !self.repo.has_clickhouse() {
            let mut tx = self.repo.pool().begin().await?;
            IdentityRepository::pg_upsert_user_rows_in_tx(&mut tx, &self.provider_id, Utc::now(), rows).await?;
            tx.commit().await?;
            return Ok(());
        }
        let ch = self.repo.ch()?;
        for chunk in rows.chunks(CHUNK) {
            IdentityRepository::insert_user_rows(ch, &self.provider_id, self.next_version(), chunk).await?;
        }
        Ok(())
    }

    /// Upsert one page. `patch`: a delta page (absent fields unchanged).
    /// Returns the rows written.
    pub async fn upsert(&self, rows: &[DirectoryRow], patch: bool) -> Result<u64, DirectoryFeedError> {
        if rows.is_empty() {
            return Ok(0);
        }
        // Later rows for the same user win within a page too.
        let mut latest: Vec<&DirectoryRow> = Vec::with_capacity(rows.len());
        let mut index: HashMap<&str, usize> = HashMap::new();
        for r in rows {
            match index.get(r.external_id.as_str()) {
                Some(&i) => latest[i] = r,
                None => {
                    index.insert(&r.external_id, latest.len());
                    latest.push(r);
                }
            }
        }
        if !self.repo.has_clickhouse() {
            return self.pg_upsert(&latest, patch).await;
        }
        let ids: Vec<String> = latest.iter().map(|r| r.external_id.clone()).collect();
        let existing = self.rows_by_id(&ids).await?;
        let merged: Vec<UserRecordUpsert> =
            latest.iter().map(|r| merge(r, existing.get(&r.external_id), patch)).collect();
        self.write(&merged).await?;
        Ok(merged.len() as u64)
    }

    /// PostgreSQL-native atomic upsert for a deduplicated page.
    async fn pg_upsert(&self, latest: &[&DirectoryRow], patch: bool) -> Result<u64, DirectoryFeedError> {
        let mut ids: Vec<String> = latest.iter().map(|r| r.external_id.clone()).collect();
        ids.sort();
        let mut tx = self.repo.pool().begin().await?;
        let existing = IdentityRepository::pg_fetch_rows_by_id_in_tx(
            &mut tx,
            &self.provider_id,
            &ids,
            true,
        )
        .await?;
        let merged: Vec<UserRecordUpsert> = latest
            .iter()
            .map(|r| merge_over_pg(r, existing.get(&r.external_id), patch))
            .collect();
        IdentityRepository::pg_upsert_user_rows_in_tx(&mut tx, &self.provider_id, Utc::now(), &merged).await?;
        tx.commit().await?;
        Ok(merged.len() as u64)
    }

    /// Manager references (upn, else email, else username) of stored users,
    /// for rows that name their manager by id.
    pub async fn references(&self, ids: &[String]) -> Result<HashMap<String, String>, DirectoryFeedError> {
        if ids.is_empty() {
            return Ok(HashMap::new());
        }
        if !self.repo.has_clickhouse() {
            let mut out = HashMap::with_capacity(ids.len());
            for chunk in ids.chunks(CHUNK) {
                let rows: Vec<(String, Option<String>, Option<String>, Option<String>)> =
                    sqlx::query_as(
                        "SELECT external_id, upn, email, username
                         FROM public.user_registry
                         WHERE provider_id = $1
                           AND external_id = ANY($2)
                           AND account_status IS DISTINCT FROM 'deleted'",
                    )
                    .bind(&self.provider_id)
                    .bind(chunk)
                    .fetch_all(self.repo.pool())
                    .await?;
                for (external_id, upn, email, username) in rows {
                    if let Some(reference) = [upn, email, username]
                        .into_iter()
                        .flatten()
                        .find(|s| !s.is_empty())
                    {
                        out.insert(external_id, reference);
                    }
                }
            }
            return Ok(out);
        }
        let rows = self.rows_by_id(ids).await?;
        Ok(rows
            .into_values()
            .filter(|r| r.account_status != "deleted")
            .filter_map(|r| {
                let reference = [&r.upn, &r.email, &r.username].into_iter().find(|s| !s.is_empty())?.clone();
                Some((r.external_id, reference))
            })
            .collect())
    }

    /// Set `manager_upn` (and `manager_display_name` when resolvable in PG mode)
    /// on `(user external_id, manager reference)` pairs.
    pub async fn set_managers(&self, pairs: &[(String, String)]) -> Result<u64, DirectoryFeedError> {
        if pairs.is_empty() {
            return Ok(0);
        }
        if !self.repo.has_clickhouse() {
            return self.pg_set_managers(pairs).await;
        }
        let ids: Vec<String> = pairs.iter().map(|(u, _)| u.clone()).collect();
        let existing = self.rows_by_id(&ids).await?;
        let rows: Vec<UserRecordUpsert> = pairs
            .iter()
            .filter_map(|(user, manager)| {
                let row = existing.get(user)?;
                (row.manager_upn != *manager).then(|| {
                    let mut up = upsert_from_row(row);
                    up.manager_upn = Some(manager.clone());
                    up.sync_hash = hash_of(&up);
                    up
                })
            })
            .collect();
        self.write(&rows).await?;
        Ok(rows.len() as u64)
    }

    /// Build a batched PostgreSQL UPDATE for `set_managers` (pure; testable).
    pub(crate) fn build_pg_set_managers_query(
        provider_id: &str,
        updates: &[(String, String, Option<String>, String)],
    ) -> QueryBuilder<Postgres> {
        let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
            "UPDATE public.user_registry AS u \
             SET manager_upn = v.manager_upn, \
                 manager_display_name = v.manager_display_name, \
                 sync_hash = v.sync_hash, \
                 last_synced_at = NOW(), \
                 updated_at = NOW() \
             FROM (VALUES ",
        );
        for (i, (ext_id, mgr_upn, mgr_dn, sync_hash)) in updates.iter().enumerate() {
            if i > 0 {
                qb.push(", ");
            }
            qb.push("(")
                .push_bind(clamp_pg_str(ext_id, 256))
                .push("::text, ")
                .push_bind(clamp_pg_opt_str(Some(mgr_upn.as_str()), 256))
                .push("::text, ")
                .push_bind(clamp_pg_opt_str(mgr_dn.as_deref(), 256))
                .push("::text, ")
                .push_bind(clamp_pg_opt_str(Some(sync_hash.as_str()), 64))
                .push("::text)");
        }
        qb.push(
            ") AS v(external_id, manager_upn, manager_display_name, sync_hash) \
             WHERE u.provider_id = ",
        )
        .push_bind(provider_id)
        .push(" AND u.external_id = v.external_id");
        qb
    }

    async fn pg_set_managers(&self, pairs: &[(String, String)]) -> Result<u64, DirectoryFeedError> {
        // Later pair wins if a user appears twice in the same batch.
        let mut deduped: BTreeMap<&str, &str> = BTreeMap::new();
        for (user, manager) in pairs {
            deduped.insert(user.as_str(), manager.as_str());
        }
        let ids: Vec<String> = deduped.keys().map(|u| (*u).to_string()).collect();
        let mut mgr_refs_lower: Vec<String> = deduped.values().map(|m| m.to_lowercase()).collect();
        mgr_refs_lower.sort();
        mgr_refs_lower.dedup();

        let mut tx = self.repo.pool().begin().await?;
        let existing = IdentityRepository::pg_fetch_rows_by_id_in_tx(
            &mut tx,
            &self.provider_id,
            &ids,
            true,
        )
        .await?;

        // Best-effort resolve manager display names within the same provider.
        let mut mgr_display_names: HashMap<String, String> = HashMap::new();
        for chunk in mgr_refs_lower.chunks(CHUNK) {
            let mgr_rows: Vec<(Option<String>, Option<String>, Option<String>, Option<String>)> =
                sqlx::query_as(
                    "SELECT upn, email, username, display_name
                     FROM public.user_registry
                     WHERE provider_id = $1
                       AND account_status IS DISTINCT FROM 'deleted'
                       AND (lower(upn) = ANY($2) OR lower(email) = ANY($2) OR lower(username) = ANY($2))",
                )
                .bind(&self.provider_id)
                .bind(chunk)
                .fetch_all(&mut *tx)
                .await?;
            for (upn, email, username, display_name) in mgr_rows {
                let Some(dn) = display_name.filter(|s| !s.is_empty()) else {
                    continue;
                };
                for key in [upn, email, username].into_iter().flatten() {
                    if !key.is_empty() {
                        mgr_display_names.entry(key.to_lowercase()).or_insert_with(|| dn.clone());
                    }
                }
            }
        }

        let mut updates: Vec<(String, String, Option<String>, String)> = Vec::new();
        for (user, manager) in deduped {
            let Some(pg_row) = existing.get(user) else {
                continue;
            };
            let existing_mgr_upn = pg_row.manager_upn.as_deref().unwrap_or("");
            let existing_mgr_dn = pg_row.manager_display_name.as_deref().filter(|s| !s.is_empty());
            let resolved_mgr_dn = mgr_display_names.get(&manager.to_lowercase()).map(String::as_str);
            let desired_mgr_dn = resolve_manager_display_name(
                existing_mgr_upn,
                existing_mgr_dn,
                manager,
                resolved_mgr_dn,
            );
            if existing_mgr_upn == manager && existing_mgr_dn == desired_mgr_dn.as_deref() {
                continue;
            }
            let mut up = upsert_from_pg_row(pg_row);
            up.manager_upn = Some(manager.to_string());
            up.manager_display_name = desired_mgr_dn.clone();
            up.sync_hash = hash_of(&up);
            updates.push((user.to_string(), manager.to_string(), desired_mgr_dn, up.sync_hash));
        }

        for chunk in updates.chunks(PG_UPDATE_CHUNK) {
            let mut qb = Self::build_pg_set_managers_query(&self.provider_id, chunk);
            qb.build().execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(updates.len() as u64)
    }

    /// After a committed full run: tombstone every live user the run did
    /// not return. Returns how many were retired.
    pub async fn retire_absent(&self, seen: &HashSet<String>) -> Result<u64, DirectoryFeedError> {
        if !self.repo.has_clickhouse() {
            let affected = if seen.is_empty() {
                sqlx::query(
                    "UPDATE public.user_registry
                     SET account_status = 'deleted',
                         account_enabled = false,
                         last_synced_at = NOW(),
                         updated_at = NOW()
                     WHERE provider_id = $1
                       AND account_status IS DISTINCT FROM 'deleted'",
                )
                .bind(&self.provider_id)
                .execute(self.repo.pool())
                .await?
                .rows_affected()
            } else {
                let seen_vec: Vec<String> = seen.iter().cloned().collect();
                sqlx::query(
                    "UPDATE public.user_registry
                     SET account_status = 'deleted',
                         account_enabled = false,
                         last_synced_at = NOW(),
                         updated_at = NOW()
                     WHERE provider_id = $1
                       AND account_status IS DISTINCT FROM 'deleted'
                       AND NOT (external_id = ANY($2))",
                )
                .bind(&self.provider_id)
                .bind(&seen_vec)
                .execute(self.repo.pool())
                .await?
                .rows_affected()
            };
            return Ok(affected);
        }
        let gone: Vec<UserRecordUpsert> = self
            .live_rows()
            .await?
            .iter()
            .filter(|r| !seen.contains(&r.external_id))
            .map(|r| {
                let mut up = upsert_from_row(r);
                up.account_status = "deleted".into();
                up.account_enabled = false;
                up.sync_hash = hash_of(&up);
                up
            })
            .collect();
        self.write(&gone).await?;
        Ok(gone.len() as u64)
    }

    /// Tombstone every live user of the feed (the feed is being removed).
    pub async fn retire_all(&self) -> Result<u64, DirectoryFeedError> {
        self.retire_absent(&HashSet::new()).await
    }

    /// Build a batched PostgreSQL UPDATE for `replace_groups` (pure; testable).
    pub(crate) fn build_pg_replace_groups_query(
        provider_id: &str,
        updates: &[(String, Vec<String>, String)],
    ) -> QueryBuilder<Postgres> {
        let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
            "UPDATE public.user_registry AS u \
             SET groups = v.groups, \
                 sync_hash = v.sync_hash, \
                 last_synced_at = NOW(), \
                 updated_at = NOW() \
             FROM (VALUES ",
        );
        for (i, (ext_id, groups, sync_hash)) in updates.iter().enumerate() {
            if i > 0 {
                qb.push(", ");
            }
            qb.push("(")
                .push_bind(clamp_pg_str(ext_id, 256))
                .push("::text, ")
                .push_bind(sanitize_pg_groups(groups))
                .push("::text[], ")
                .push_bind(clamp_pg_opt_str(Some(sync_hash.as_str()), 64))
                .push("::text)");
        }
        qb.push(
            ") AS v(external_id, groups, sync_hash) \
             WHERE u.provider_id = ",
        )
        .push_bind(provider_id)
        .push(" AND u.external_id = v.external_id");
        qb
    }

    /// A complete membership walk: each live user's `groups` becomes what
    /// the walk found for them (sorted, deduped), users it did not name get
    /// none. Returns `(users changed, members not in the directory)`.
    pub async fn replace_groups(&self, groups: &HashMap<String, Vec<String>>) -> Result<(u64, u64), DirectoryFeedError> {
        if !self.repo.has_clickhouse() {
            return self.pg_replace_groups(groups).await;
        }
        let live = self.live_rows().await?;
        let known: HashSet<&str> = live.iter().map(|r| r.external_id.as_str()).collect();
        let unmatched = groups.keys().filter(|m| !known.contains(m.as_str())).count() as u64;
        let changed: Vec<UserRecordUpsert> = live
            .iter()
            .filter_map(|r| {
                let mut want = groups.get(&r.external_id).cloned().unwrap_or_default();
                want.sort();
                want.dedup();
                let mut have = r.groups.clone();
                have.sort();
                (want != have).then(|| {
                    let mut up = upsert_from_row(r);
                    up.groups = want;
                    up.sync_hash = hash_of(&up);
                    up
                })
            })
            .collect();
        self.write(&changed).await?;
        Ok((changed.len() as u64, unmatched))
    }

    async fn pg_replace_groups(&self, groups: &HashMap<String, Vec<String>>) -> Result<(u64, u64), DirectoryFeedError> {
        let mut tx = self.repo.pool().begin().await?;
        let live: Vec<PgUserRegistryRow> = sqlx::query_as(pg_select_user_registry!(
            "WHERE provider_id = $1 AND account_status IS DISTINCT FROM 'deleted' ORDER BY external_id FOR UPDATE"
        ))
        .bind(&self.provider_id)
        .fetch_all(&mut *tx)
        .await?;

        let known: HashSet<&str> = live.iter().map(|r| r.external_id.as_str()).collect();
        let unmatched = groups.keys().filter(|m| !known.contains(m.as_str())).count() as u64;
        let updates: Vec<(String, Vec<String>, String)> = live
            .iter()
            .filter_map(|pg_row| {
                let mut want = groups.get(&pg_row.external_id).cloned().unwrap_or_default();
                want.sort();
                want.dedup();
                let mut have = pg_row.groups.clone().unwrap_or_default();
                have.sort();
                (want != have).then(|| {
                    let mut up = upsert_from_pg_row(pg_row);
                    up.groups = want.clone();
                    up.sync_hash = hash_of(&up);
                    (pg_row.external_id.clone(), want, up.sync_hash)
                })
            })
            .collect();

        for chunk in updates.chunks(PG_UPDATE_CHUNK) {
            let mut qb = Self::build_pg_replace_groups_query(&self.provider_id, chunk);
            qb.build().execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok((updates.len() as u64, unmatched))
    }
}

fn opt(s: &str) -> Option<String> {
    (!s.is_empty()).then(|| s.to_string())
}

fn ts(ms: i64) -> Option<DateTime<Utc>> {
    (ms != 0).then(|| DateTime::<Utc>::from_timestamp_millis(ms)).flatten()
}

/// A stored row as an upsert carrying everything forward.
fn upsert_from_row(r: &UserRegistryRow) -> UserRecordUpsert {
    UserRecordUpsert {
        external_id: r.external_id.clone(),
        username: opt(&r.username),
        upn: opt(&r.upn),
        email: opt(&r.email),
        display_name: opt(&r.display_name),
        first_name: opt(&r.first_name),
        last_name: opt(&r.last_name),
        department: opt(&r.department),
        title: opt(&r.title),
        manager_upn: opt(&r.manager_upn),
        manager_display_name: opt(&r.manager_display_name),
        company: opt(&r.company),
        office_location: opt(&r.office_location),
        city: opt(&r.city),
        country: opt(&r.country),
        groups: r.groups.clone(),
        account_enabled: r.account_enabled != 0,
        account_status: r.account_status.clone(),
        mfa_enabled: Some(r.mfa_enabled != 0),
        last_sign_in_at: ts(r.last_sign_in_at),
        created_in_directory_at: ts(r.created_in_directory_at),
        phone: opt(&r.phone),
        employee_id: opt(&r.employee_id),
        employee_type: opt(&r.employee_type),
        sync_hash: r.sync_hash.clone(),
    }
}

fn text_slot<'a>(up: &'a mut UserRecordUpsert, field: &str) -> Option<&'a mut Option<String>> {
    Some(match field {
        "username" => &mut up.username,
        "upn" => &mut up.upn,
        "email" => &mut up.email,
        "display_name" => &mut up.display_name,
        "first_name" => &mut up.first_name,
        "last_name" => &mut up.last_name,
        "department" => &mut up.department,
        "title" => &mut up.title,
        "manager_upn" => &mut up.manager_upn,
        "manager_display_name" => &mut up.manager_display_name,
        "company" => &mut up.company,
        "office_location" => &mut up.office_location,
        "city" => &mut up.city,
        "country" => &mut up.country,
        "phone" => &mut up.phone,
        "employee_id" => &mut up.employee_id,
        "employee_type" => &mut up.employee_type,
        _ => return None,
    })
}

/// Merge a connector row over the stored one (see [`DirectoryRow`]).
pub fn merge(row: &DirectoryRow, existing: Option<&UserRegistryRow>, patch: bool) -> UserRecordUpsert {
    let mut up = match existing {
        Some(e) => upsert_from_row(e),
        None => UserRecordUpsert {
            external_id: row.external_id.clone(),
            username: None,
            upn: None,
            email: None,
            display_name: None,
            first_name: None,
            last_name: None,
            department: None,
            title: None,
            manager_upn: None,
            manager_display_name: None,
            company: None,
            office_location: None,
            city: None,
            country: None,
            groups: Vec::new(),
            account_enabled: false,
            account_status: "unknown".into(),
            mfa_enabled: None,
            last_sign_in_at: None,
            created_in_directory_at: None,
            phone: None,
            employee_id: None,
            employee_type: None,
            sync_hash: String::new(),
        },
    };
    if row.deleted {
        // A tombstone keeps the rest of the record (who was removed).
        for field in DIRECTORY_TEXT_FIELDS {
            if let (Some(v), Some(slot)) = (row.text.get(*field), text_slot(&mut up, field)) {
                *slot = Some(v.clone());
            }
        }
        up.account_status = "deleted".into();
        up.account_enabled = false;
        up.sync_hash = hash_of(&up);
        return up;
    }
    for field in DIRECTORY_TEXT_FIELDS {
        let keep = patch || (*field == "manager_upn" && row.keep_manager);
        if let Some(slot) = text_slot(&mut up, field) {
            match row.text.get(*field) {
                Some(v) => *slot = Some(v.clone()),
                None if keep => {}
                None => *slot = None,
            }
        }
    }
    if let Some(g) = &row.groups {
        up.groups = g.clone();
    }
    match (patch, row.mfa_enabled) {
        (_, Some(m)) => up.mfa_enabled = Some(m),
        (false, None) => up.mfa_enabled = None,
        (true, None) => {}
    }
    match (patch, row.last_sign_in_at) {
        (_, Some(ms)) => up.last_sign_in_at = ts(ms),
        (false, None) => up.last_sign_in_at = None,
        (true, None) => {}
    }
    match (patch, row.created_in_directory_at) {
        (_, Some(ms)) => up.created_in_directory_at = ts(ms),
        (false, None) => up.created_in_directory_at = None,
        (true, None) => {}
    }
    // Status and enabled: what the row says, else derived from the other,
    // else (a patch) what was stored, else (a full row) `unknown`.
    let status = row.account_status.clone().or_else(|| match row.account_enabled {
        Some(true) => Some("active".to_string()),
        Some(false) => Some("disabled".to_string()),
        None => None,
    });
    match status {
        Some(s) => up.account_status = s,
        None if patch && existing.is_some() => {
            // A patch that does not touch status revives a tombstoned user
            // (the vendor sent it again) as unknown rather than deleted.
            if up.account_status == "deleted" {
                up.account_status = "unknown".into();
            }
        }
        None => up.account_status = "unknown".into(),
    }
    up.account_enabled = row.account_enabled.unwrap_or(up.account_status == "active");
    up.sync_hash = hash_of(&up);
    up
}

/// A content hash of the directory record (change detection; not secret).
fn hash_of(up: &UserRecordUpsert) -> String {
    let mut h = Sha256::new();
    let mut put = |s: &str| {
        h.update(s.as_bytes());
        h.update([0u8]);
    };
    put(&up.external_id);
    for v in [
        &up.username, &up.upn, &up.email, &up.display_name, &up.first_name, &up.last_name, &up.department,
        &up.title, &up.manager_upn, &up.manager_display_name, &up.company, &up.office_location, &up.city,
        &up.country, &up.phone, &up.employee_id, &up.employee_type,
    ] {
        put(v.as_deref().unwrap_or(""));
    }
    put(&up.groups.join(","));
    put(&up.account_status);
    put(if up.account_enabled { "1" } else { "0" });
    put(match up.mfa_enabled {
        Some(true) => "1",
        Some(false) => "0",
        None => "",
    });
    put(&up.last_sign_in_at.map(|t| t.timestamp_millis().to_string()).unwrap_or_default());
    put(&up.created_in_directory_at.map(|t| t.timestamp_millis().to_string()).unwrap_or_default());
    hex::encode(h.finalize())
}

/// A PostgreSQL `public.user_registry` row as an upsert preserving nullable
/// `mfa_enabled` fidelity.
fn upsert_from_pg_row(r: &PgUserRegistryRow) -> UserRecordUpsert {
    let mut up = upsert_from_row(&UserRegistryRow::from(r));
    up.mfa_enabled = r.mfa_enabled;
    up
}

/// Compute the desired `manager_display_name` when setting `manager_upn` in PG mode:
/// - If we resolved a display name for `new_upn` in the directory, use it.
/// - Otherwise preserve `existing_dn` only when `new_upn` matches `existing_upn`
///   (never carry a previous manager's display name onto a new manager).
pub(crate) fn resolve_manager_display_name(
    existing_upn: &str,
    existing_dn: Option<&str>,
    new_upn: &str,
    resolved_dn: Option<&str>,
) -> Option<String> {
    if let Some(dn) = resolved_dn.filter(|s| !s.is_empty()) {
        Some(dn.to_string())
    } else if existing_upn == new_upn {
        existing_dn.filter(|s| !s.is_empty()).map(str::to_string)
    } else {
        None
    }
}

/// Merge a connector [`DirectoryRow`] over an optional PostgreSQL stored row.
///
/// Mirrors [`merge`] exactly (patch vs full replace, `deleted` tombstoning,
/// `keep_manager`, and preserving `groups` when `row.groups.is_none()`) while
/// additionally preserving PostgreSQL's nullable `mfa_enabled = None` on patch
/// or tombstone rows that omit `mfa_enabled`.
pub(crate) fn merge_over_pg(
    row: &DirectoryRow,
    existing: Option<&PgUserRegistryRow>,
    patch: bool,
) -> UserRecordUpsert {
    let as_ch = existing.map(UserRegistryRow::from);
    let mut up = merge(row, as_ch.as_ref(), patch);
    if let Some(pg) = existing {
        if pg.mfa_enabled.is_none() && (row.deleted || (patch && row.mfa_enabled.is_none())) {
            up.mfa_enabled = None;
            up.sync_hash = hash_of(&up);
        }
    }
    up
}

#[cfg(test)]
#[path = "directory_feed_tests.rs"]
mod tests;

#[cfg(test)]
mod pg_tests {
    use super::*;

    fn pg_stored() -> PgUserRegistryRow {
        PgUserRegistryRow {
            provider_id: "cfeed_pg".into(),
            external_id: "u1".into(),
            username: Some("alice".into()),
            upn: Some("alice@example.com".into()),
            email: Some("alice@example.com".into()),
            display_name: Some("Alice".into()),
            first_name: Some("Alice".into()),
            last_name: Some("A".into()),
            department: Some("Eng".into()),
            title: Some("SRE".into()),
            manager_upn: Some("boss@example.com".into()),
            manager_display_name: Some("Boss".into()),
            company: None,
            office_location: None,
            city: Some("Paris".into()),
            country: Some("FR".into()),
            groups: Some(vec!["admins".into()]),
            account_enabled: Some(true),
            account_status: Some("active".into()),
            mfa_enabled: None,
            last_sign_in_at: DateTime::from_timestamp_millis(1_700_000_000_000),
            created_in_directory_at: DateTime::from_timestamp_millis(1_600_000_000_000),
            phone: None,
            employee_id: Some("42".into()),
            employee_type: Some("employee".into()),
            last_synced_at: DateTime::from_timestamp_millis(1_700_000_100_000),
            sync_hash: Some(String::new()),
            updated_at: DateTime::from_timestamp_millis(1_700_000_100_000),
        }
    }

    #[test]
    fn merge_over_pg_preserves_null_mfa_and_groups_on_patch() {
        let mut r = DirectoryRow {
            external_id: "u1".into(),
            ..Default::default()
        };
        r.text.insert("title".into(), "Principal SRE".into());
        let up = merge_over_pg(&r, Some(&pg_stored()), true);
        assert_eq!(up.title.as_deref(), Some("Principal SRE"));
        assert_eq!(up.department.as_deref(), Some("Eng"));
        assert_eq!(up.groups, vec!["admins".to_string()]);
        assert_eq!(up.mfa_enabled, None, "PG NULL mfa_enabled preserved on patch");
        assert_eq!(up.account_status, "active");
        assert!(up.account_enabled);
    }

    #[test]
    fn merge_over_pg_respects_keep_manager_and_tombstone() {
        let mut full = DirectoryRow {
            external_id: "u1".into(),
            keep_manager: true,
            account_status: Some("active".into()),
            ..Default::default()
        };
        full.text.insert("upn".into(), "alice@example.com".into());
        let up = merge_over_pg(&full, Some(&pg_stored()), false);
        assert_eq!(up.manager_upn.as_deref(), Some("boss@example.com"));
        assert_eq!(up.department, None, "full replace clears omitted fields");
        assert_eq!(up.groups, vec!["admins".to_string()], "groups kept when row.groups is None");

        let del = DirectoryRow {
            external_id: "u1".into(),
            deleted: true,
            ..Default::default()
        };
        let tomb = merge_over_pg(&del, Some(&pg_stored()), true);
        assert_eq!(tomb.account_status, "deleted");
        assert!(!tomb.account_enabled);
        assert_eq!(tomb.upn.as_deref(), Some("alice@example.com"));
        assert_eq!(tomb.mfa_enabled, None);
    }

    #[test]
    fn build_pg_set_managers_query_updates_manager_columns_for_provider() {
        let updates = vec![
            (
                "u1".into(),
                "boss@example.com".into(),
                Some("Boss Name".into()),
                "a".repeat(64),
            ),
            ("u2".into(), "lead@example.com".into(), None, "b".repeat(64)),
        ];
        let qb = FeedDirectory::build_pg_set_managers_query("cfeed_pg", &updates);
        let sql_str = qb.sql();
        let sql = sql_str.as_str();
        assert!(sql.starts_with("UPDATE public.user_registry AS u SET manager_upn = v.manager_upn, manager_display_name = v.manager_display_name, sync_hash = v.sync_hash"));
        assert!(sql.contains("FROM (VALUES ($1::text, $2::text, $3::text, $4::text), ($5::text, $6::text, $7::text, $8::text))"));
        assert!(sql.contains("WHERE u.provider_id = $9 AND u.external_id = v.external_id"));
    }

    #[test]
    fn resolve_manager_display_name_never_carries_stale_name_across_manager_change() {
        assert_eq!(
            resolve_manager_display_name("old@co", Some("Old Boss"), "new@co", None),
            None,
            "changing manager without resolving new display name must clear stale name"
        );
        assert_eq!(
            resolve_manager_display_name("old@co", Some("Old Boss"), "new@co", Some("New Boss")).as_deref(),
            Some("New Boss")
        );
        assert_eq!(
            resolve_manager_display_name("same@co", Some("Same Boss"), "same@co", None).as_deref(),
            Some("Same Boss"),
            "unchanged manager preserves existing display name when unresolved"
        );
    }

    #[test]
    fn build_pg_replace_groups_query_updates_groups_array_for_provider() {
        let updates = vec![
            ("u1".into(), vec!["admins".into(), "secops".into()], "a".repeat(64)),
            ("u2".into(), vec![], "b".repeat(64)),
        ];
        let qb = FeedDirectory::build_pg_replace_groups_query("cfeed_pg", &updates);
        let sql_str = qb.sql();
        let sql = sql_str.as_str();
        assert!(sql.starts_with("UPDATE public.user_registry AS u SET groups = v.groups, sync_hash = v.sync_hash"));
        assert!(sql.contains("FROM (VALUES ($1::text, $2::text[], $3::text), ($4::text, $5::text[], $6::text))"));
        assert!(sql.contains("WHERE u.provider_id = $7 AND u.external_id = v.external_id"));
    }
}
