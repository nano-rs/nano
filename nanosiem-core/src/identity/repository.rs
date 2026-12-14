// SPDX-License-Identifier: AGPL-3.0-or-later

//! Identity provider repository
//!
//! Database operations for identity providers and the user registry.

use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, Utc};
use sqlx::{PgPool, Postgres, QueryBuilder, Transaction};
use thiserror::Error;
use tracing::instrument;

use super::types::*;
use crate::crypto::EncryptionService;
use crate::db::dual_pool::{on_cluster_clause, TableNames};

/// Deduped read source for `user_registry` (NAN-1728).
///
/// `user_registry` is a per-shard ReplacingMergeTree with an additive
/// `_distributed` wrapper (in DISTRIBUTED_TABLES). Reads MUST route through the
/// wrapper so a user is visible regardless of which shard the sync INSERT landed
/// on. But `FINAL` on a Distributed table only collapses WITHIN each shard, so
/// the same `(provider_id, external_id)` written to two shards survives as two
/// rows. On a cluster we therefore wrap the wrapper in a subquery that keeps the
/// single highest-`version` row per logical user across shards
/// (`ORDER BY version DESC LIMIT 1 BY provider_id, external_id`). `SELECT *`
/// omits MATERIALIZED columns, so the `*_lc` filter columns are re-exposed
/// explicitly. On single-node `.read()` returns the local name and this yields
/// exactly `nanosiem.user_registry FINAL` — byte-identical to the pre-NAN-1728
/// query.
pub(crate) fn user_registry_read_source() -> String {
    let tn = TableNames::new(!on_cluster_clause().is_empty());
    let table = tn.read("user_registry");
    if tn.is_clustered() {
        format!(
            "(SELECT *, username_lc, upn_lc, email_lc FROM {table} FINAL \
             ORDER BY version DESC LIMIT 1 BY provider_id, external_id)"
        )
    } else {
        format!("{table} FINAL")
    }
}

// =============================================================================
// Error Types
// =============================================================================

#[derive(Error, Debug)]
pub enum IdentityRepositoryError {
    #[error("Provider not found: {0}")]
    ProviderNotFound(String),
    #[error("Provider already exists: {0}")]
    ProviderAlreadyExists(String),
    #[error("Invalid provider type: {0}")]
    InvalidProviderType(String),
    #[error("Encryption error: {0}")]
    EncryptionError(String),
    #[error("Database error: {0}")]
    DatabaseError(#[from] sqlx::Error),
    #[error("ClickHouse error: {0}")]
    ClickHouse(#[from] clickhouse::error::Error),
}

// =============================================================================
// Repository
// =============================================================================

/// CHUNK size for batched ClickHouse INSERTs of directory rows (mirrors the
/// IOC/IP enrichment writers).
const CH_INSERT_CHUNK: usize = 1000;

/// Chunk size for batched PostgreSQL `user_registry` upserts.
/// 27 columns per row × 500 rows = 13,500 bind params (well below PG's 65,535 limit).
const PG_UPSERT_CHUNK: usize = 500;

/// Chunk size for batched PostgreSQL `ANY($2)` external_id reads.
const PG_FETCH_CHUNK: usize = 1000;

/// Compile-time SQL builder for `SELECT ... FROM public.user_registry <rest>`.
/// Expands to a `&'static str` literal so `sqlx::query_as` accepts it under
/// sqlx 0.9 `SqlSafeStr` without `AssertSqlSafe`.
macro_rules! pg_select_user_registry {
    ($rest:literal) => {
        concat!(
            "SELECT provider_id, external_id, username, upn, \
             email, display_name, first_name, last_name, department, title, manager_upn, \
             manager_display_name, company, office_location, city, country, groups, \
             account_enabled, account_status, mfa_enabled, last_sign_in_at, \
             created_in_directory_at, phone, employee_id, employee_type, last_synced_at, \
             sync_hash, updated_at FROM public.user_registry ",
            $rest
        )
    };
}
pub(crate) use pg_select_user_registry;

/// Column list for reading `PgUserRegistryRow` from PostgreSQL `public.user_registry`.
pub(crate) const PG_USER_REGISTRY_SELECT_COLS: &str = "provider_id, external_id, username, upn, \
    email, display_name, first_name, last_name, department, title, manager_upn, \
    manager_display_name, company, office_location, city, country, groups, \
    account_enabled, account_status, mfa_enabled, last_sign_in_at, \
    created_in_directory_at, phone, employee_id, employee_type, last_synced_at, \
    sync_hash, updated_at";

/// PostgreSQL row shape for `public.user_registry` (matches `000_open_init.sql`).
#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct PgUserRegistryRow {
    pub provider_id: String,
    pub external_id: String,
    pub username: Option<String>,
    pub upn: Option<String>,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub department: Option<String>,
    pub title: Option<String>,
    pub manager_upn: Option<String>,
    pub manager_display_name: Option<String>,
    pub company: Option<String>,
    pub office_location: Option<String>,
    pub city: Option<String>,
    pub country: Option<String>,
    pub groups: Option<Vec<String>>,
    pub account_enabled: Option<bool>,
    pub account_status: Option<String>,
    pub mfa_enabled: Option<bool>,
    pub last_sign_in_at: Option<DateTime<Utc>>,
    pub created_in_directory_at: Option<DateTime<Utc>>,
    pub phone: Option<String>,
    pub employee_id: Option<String>,
    pub employee_type: Option<String>,
    pub last_synced_at: Option<DateTime<Utc>>,
    pub sync_hash: Option<String>,
    pub updated_at: Option<DateTime<Utc>>,
}

impl From<PgUserRegistryRow> for UserRecord {
    fn from(r: PgUserRegistryRow) -> Self {
        let opt = |s: Option<String>| s.filter(|v| !v.is_empty());
        let id = UserRecord::composite_id(&r.provider_id, &r.external_id);
        let updated_at = r.updated_at.or(r.last_synced_at);
        UserRecord {
            id,
            provider_id: r.provider_id,
            external_id: r.external_id,
            username: opt(r.username),
            upn: opt(r.upn),
            email: opt(r.email),
            display_name: opt(r.display_name),
            first_name: opt(r.first_name),
            last_name: opt(r.last_name),
            department: opt(r.department),
            title: opt(r.title),
            manager_upn: opt(r.manager_upn),
            manager_display_name: opt(r.manager_display_name),
            company: opt(r.company),
            office_location: opt(r.office_location),
            city: opt(r.city),
            country: opt(r.country),
            groups: Some(r.groups.unwrap_or_default()),
            account_enabled: r.account_enabled,
            account_status: opt(r.account_status),
            mfa_enabled: r.mfa_enabled,
            last_sign_in_at: r.last_sign_in_at,
            created_in_directory_at: r.created_in_directory_at,
            phone: opt(r.phone),
            employee_id: opt(r.employee_id),
            employee_type: opt(r.employee_type),
            last_synced_at: r.last_synced_at,
            sync_hash: opt(r.sync_hash),
            updated_at,
        }
    }
}

impl From<&PgUserRegistryRow> for UserRegistryRow {
    fn from(r: &PgUserRegistryRow) -> Self {
        let to_ms = |ts: Option<DateTime<Utc>>| ts.map(|t| t.timestamp_millis()).unwrap_or(0);
        let version = r
            .updated_at
            .or(r.last_synced_at)
            .map(|t| t.timestamp_millis().max(0) as u64)
            .unwrap_or(0);
        UserRegistryRow {
            provider_id: r.provider_id.clone(),
            external_id: r.external_id.clone(),
            username: r.username.clone().unwrap_or_default(),
            upn: r.upn.clone().unwrap_or_default(),
            email: r.email.clone().unwrap_or_default(),
            display_name: r.display_name.clone().unwrap_or_default(),
            first_name: r.first_name.clone().unwrap_or_default(),
            last_name: r.last_name.clone().unwrap_or_default(),
            department: r.department.clone().unwrap_or_default(),
            title: r.title.clone().unwrap_or_default(),
            manager_upn: r.manager_upn.clone().unwrap_or_default(),
            manager_display_name: r.manager_display_name.clone().unwrap_or_default(),
            company: r.company.clone().unwrap_or_default(),
            office_location: r.office_location.clone().unwrap_or_default(),
            city: r.city.clone().unwrap_or_default(),
            country: r.country.clone().unwrap_or_default(),
            groups: r.groups.clone().unwrap_or_default(),
            account_enabled: if r.account_enabled.unwrap_or(false) { 1 } else { 0 },
            account_status: r
                .account_status
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "unknown".to_string()),
            mfa_enabled: if r.mfa_enabled.unwrap_or(false) { 1 } else { 0 },
            last_sign_in_at: to_ms(r.last_sign_in_at),
            created_in_directory_at: to_ms(r.created_in_directory_at),
            phone: r.phone.clone().unwrap_or_default(),
            employee_id: r.employee_id.clone().unwrap_or_default(),
            employee_type: r.employee_type.clone().unwrap_or_default(),
            sync_hash: r.sync_hash.clone().unwrap_or_default(),
            last_synced_at: to_ms(r.last_synced_at),
            version,
        }
    }
}

impl From<PgUserRegistryRow> for UserRegistryRow {
    fn from(r: PgUserRegistryRow) -> Self {
        Self::from(&r)
    }
}

/// Strip NUL (`\0`) bytes (rejected by PostgreSQL UTF-8 `VARCHAR`/`TEXT`) and
/// clamp an optional string to a PostgreSQL `VARCHAR(max_chars)` character
/// ceiling, normalizing empty strings to `None`.
pub(crate) fn clamp_pg_opt_str(val: Option<&str>, max_chars: usize) -> Option<String> {
    let s = val?;
    let cleaned = clamp_pg_str(s, max_chars);
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// Strip NUL (`\0`) bytes BEFORE clamping a string to a PostgreSQL
/// `VARCHAR(max_chars)` UTF-8 character-boundary ceiling.
pub(crate) fn clamp_pg_str(val: &str, max_chars: usize) -> String {
    val.chars()
        .filter(|&c| c != '\0')
        .take(max_chars)
        .collect()
}

/// Strip NUL (`\0`) bytes from every string in a PostgreSQL `TEXT[]` groups
/// array so an anomalous IdP group entry can never abort a batched transaction.
pub(crate) fn sanitize_pg_groups(groups: &[String]) -> Vec<String> {
    groups.iter().map(|g| g.replace('\0', "")).collect()
}

/// Build an escaped case-insensitive PostgreSQL `LIKE ... ESCAPE '\'` substring
/// pattern so `%`, `_`, and `\` in user search queries match literally and
/// embedded `\0` bytes never trigger PostgreSQL UTF-8 encoding errors.
pub(crate) fn pg_like_contains_pattern(search: &str) -> String {
    let lower = search.to_lowercase();
    let mut out = String::with_capacity(lower.len() + 2);
    out.push('%');
    for ch in lower.chars() {
        match ch {
            '\0' => continue,
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out.push('%');
    out
}

#[derive(Clone)]
pub struct IdentityRepository {
    /// PostgreSQL pool — always backs provider metadata (`identity_providers`,
    /// creds, sync_status, delta_link) AND natively backs `public.user_registry`
    /// when `clickhouse` is `None` (pure Postgres / `nanostore` mode).
    pool: PgPool,
    /// Optional ClickHouse client for legacy ClickHouse `user_registry` deployments
    /// (NAN-1117). When `None`, all `user_registry` reads and writes target
    /// PostgreSQL `public.user_registry` directly.
    clickhouse: Option<clickhouse::Client>,
    encryption: EncryptionService,
}

impl IdentityRepository {
    /// Construct a PostgreSQL-native repository (provider metadata AND
    /// PostgreSQL `public.user_registry` reads/writes for `nanostore` mode and
    /// marketplace credential push).
    pub fn new(pool: PgPool) -> Self {
        Self {
            encryption: EncryptionService::from_env(),
            pool,
            clickhouse: None,
        }
    }

    /// Construct a PostgreSQL-native repository with an explicit encryption
    /// service (used in tests and callers that inject a pre-initialized cipher).
    pub fn new_with_encryption(pool: PgPool, encryption: EncryptionService) -> Self {
        Self {
            encryption,
            pool,
            clickhouse: None,
        }
    }

    /// Construct a full repository with the ClickHouse client backing the
    /// user_registry directory feed (NAN-1117). Used by legacy ClickHouse API deployments.
    pub fn new_with_clickhouse(pool: PgPool, clickhouse: clickhouse::Client) -> Self {
        Self {
            encryption: EncryptionService::from_env(),
            pool,
            clickhouse: Some(clickhouse),
        }
    }

    /// Returns `true` when ClickHouse backs `user_registry`; `false` means
    /// pure PostgreSQL (`public.user_registry`) mode.
    pub(crate) fn has_clickhouse(&self) -> bool {
        self.clickhouse.is_some()
    }

    /// Get the ClickHouse client or a typed error if it was never configured.
    pub(crate) fn ch(&self) -> Result<&clickhouse::Client, IdentityRepositoryError> {
        self.clickhouse.as_ref().ok_or_else(|| {
            IdentityRepositoryError::EncryptionError(
                "ClickHouse client not configured for identity user_registry".to_string(),
            )
        })
    }

    // ========================================================================
    // Provider CRUD
    // ========================================================================

    #[instrument(skip(self))]
    pub async fn list_providers(&self) -> Result<Vec<IdentityProvider>, IdentityRepositoryError> {
        let providers = sqlx::query_as::<_, IdentityProvider>(
            "SELECT id, name, provider_type, enabled, credentials_encrypted, config,
                    sync_status, last_sync_at, last_sync_error, last_sync_duration_ms,
                    user_count, deprovisioned_count, last_sync_records_total, last_sync_records_synced,
                    last_sync_records_dead_lettered, connector_feed_id, delta_link, created_at, updated_at
             FROM identity_providers ORDER BY name",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(providers)
    }

    #[instrument(skip(self))]
    pub async fn get_provider(
        &self,
        id: &str,
    ) -> Result<IdentityProvider, IdentityRepositoryError> {
        sqlx::query_as::<_, IdentityProvider>(
            "SELECT id, name, provider_type, enabled, credentials_encrypted, config,
                    sync_status, last_sync_at, last_sync_error, last_sync_duration_ms,
                    user_count, deprovisioned_count, last_sync_records_total, last_sync_records_synced,
                    last_sync_records_dead_lettered, connector_feed_id, delta_link, created_at, updated_at
             FROM identity_providers WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| IdentityRepositoryError::ProviderNotFound(id.to_string()))
    }

    #[instrument(skip(self))]
    pub async fn create_provider(
        &self,
        req: &CreateIdentityProvider,
    ) -> Result<IdentityProvider, IdentityRepositoryError> {
        // Validate provider type
        let _pt: IdentityProviderType = req
            .provider_type
            .parse()
            .map_err(|_| IdentityRepositoryError::InvalidProviderType(req.provider_type.clone()))?;

        let result = sqlx::query_as::<_, IdentityProvider>(
            "INSERT INTO identity_providers (id, name, provider_type, enabled, config)
             VALUES ($1, $2, $3, $4, $5)
             RETURNING id, name, provider_type, enabled, credentials_encrypted, config,
                       sync_status, last_sync_at, last_sync_error, last_sync_duration_ms,
                       user_count, deprovisioned_count, last_sync_records_total, last_sync_records_synced,
                    last_sync_records_dead_lettered, connector_feed_id, delta_link, created_at, updated_at",
        )
        .bind(&req.id)
        .bind(&req.name)
        .bind(&req.provider_type)
        .bind(req.enabled)
        .bind(&req.config)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| {
            if let sqlx::Error::Database(ref db_err) = e {
                if db_err.constraint() == Some("identity_providers_pkey") {
                    return IdentityRepositoryError::ProviderAlreadyExists(req.id.clone());
                }
            }
            IdentityRepositoryError::DatabaseError(e)
        })?;

        Ok(result)
    }

    #[instrument(skip(self))]
    pub async fn update_provider(
        &self,
        id: &str,
        req: &UpdateIdentityProvider,
    ) -> Result<IdentityProvider, IdentityRepositoryError> {
        // Ensure provider exists
        let _existing = self.get_provider(id).await?;

        let result = sqlx::query_as::<_, IdentityProvider>(
            "UPDATE identity_providers
             SET name = COALESCE($2, name),
                 enabled = COALESCE($3, enabled),
                 config = COALESCE($4, config)
             WHERE id = $1
             RETURNING id, name, provider_type, enabled, credentials_encrypted, config,
                       sync_status, last_sync_at, last_sync_error, last_sync_duration_ms,
                       user_count, deprovisioned_count, last_sync_records_total, last_sync_records_synced,
                    last_sync_records_dead_lettered, connector_feed_id, delta_link, created_at, updated_at",
        )
        .bind(id)
        .bind(&req.name)
        .bind(req.enabled)
        .bind(&req.config)
        .fetch_one(&self.pool)
        .await?;

        Ok(result)
    }

    #[instrument(skip(self))]
    pub async fn delete_provider(&self, id: &str) -> Result<(), IdentityRepositoryError> {
        let rows = sqlx::query("DELETE FROM identity_providers WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?
            .rows_affected();

        if rows == 0 {
            return Err(IdentityRepositoryError::ProviderNotFound(id.to_string()));
        }
        Ok(())
    }

    // ========================================================================
    // Credentials (encrypted)
    // ========================================================================

    #[instrument(skip(self, credentials))]
    pub async fn update_credentials(
        &self,
        id: &str,
        credentials: &serde_json::Value,
    ) -> Result<(), IdentityRepositoryError> {
        let _existing = self.get_provider(id).await?;

        let plaintext = serde_json::to_vec(credentials)
            .map_err(|e| IdentityRepositoryError::EncryptionError(e.to_string()))?;
        let encrypted = self
            .encryption
            .encrypt(&plaintext)
            .map_err(|e| IdentityRepositoryError::EncryptionError(e.to_string()))?;
        let encrypted_bytes = serde_json::to_vec(&encrypted)
            .map_err(|e| IdentityRepositoryError::EncryptionError(e.to_string()))?;

        sqlx::query("UPDATE identity_providers SET credentials_encrypted = $2 WHERE id = $1")
            .bind(id)
            .bind(&encrypted_bytes)
            .execute(&self.pool)
            .await?;

        Ok(())
    }

    #[instrument(skip(self))]
    pub async fn get_decrypted_credentials(
        &self,
        id: &str,
    ) -> Result<serde_json::Value, IdentityRepositoryError> {
        let provider = self.get_provider(id).await?;
        let encrypted_bytes = provider.credentials_encrypted.ok_or_else(|| {
            IdentityRepositoryError::EncryptionError("No credentials stored".to_string())
        })?;

        let encrypted: crate::crypto::EncryptedData = serde_json::from_slice(&encrypted_bytes)
            .map_err(|e| IdentityRepositoryError::EncryptionError(e.to_string()))?;
        let plaintext = self
            .encryption
            .decrypt(&encrypted)
            .map_err(|e| IdentityRepositoryError::EncryptionError(e.to_string()))?;
        let value: serde_json::Value = serde_json::from_slice(&plaintext)
            .map_err(|e| IdentityRepositoryError::EncryptionError(e.to_string()))?;

        Ok(value)
    }

    // ========================================================================
    // Sync Status
    // ========================================================================

    #[instrument(skip(self))]
    pub async fn update_sync_status(
        &self,
        id: &str,
        status: &str,
        error: Option<&str>,
        user_count: Option<i32>,
        duration_ms: Option<i64>,
        delta_link: Option<&str>,
    ) -> Result<(), IdentityRepositoryError> {
        sqlx::query(
            "UPDATE identity_providers
             SET sync_status = $2,
                 last_sync_error = $3,
                 user_count = COALESCE($4, user_count),
                 last_sync_duration_ms = $5,
                 delta_link = COALESCE($6, delta_link),
                 last_sync_at = CASE WHEN $2 = 'completed' THEN NOW() ELSE last_sync_at END
             WHERE id = $1",
        )
        .bind(id)
        .bind(status)
        .bind(error)
        .bind(user_count)
        .bind(duration_ms)
        .bind(delta_link)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// NAN-3483: record a finished (or failed) sync with its record counts.
    /// `last_sync_at` advances for `completed` and `partial` — a partial sync
    /// did run, so the scheduler waits its interval rather than retrying every
    /// tick.
    #[allow(clippy::too_many_arguments)]
    pub async fn finish_sync(
        &self,
        id: &str,
        status: &str,
        error: Option<&str>,
        user_count: Option<i32>,
        duration_ms: Option<i64>,
        counts: Option<&super::gate::SyncTally>,
    ) -> Result<(), IdentityRepositoryError> {
        let as_i64 = |n: u64| i64::try_from(n).unwrap_or(i64::MAX);
        sqlx::query(
            "UPDATE identity_providers
             SET sync_status = $2,
                 last_sync_error = $3,
                 user_count = COALESCE($4, user_count),
                 last_sync_duration_ms = $5,
                 last_sync_records_total = $6,
                 last_sync_records_synced = $7,
                 last_sync_records_dead_lettered = $8,
                 last_sync_at = CASE WHEN $2 IN ('completed', 'partial') THEN NOW() ELSE last_sync_at END
             WHERE id = $1",
        )
        .bind(id)
        .bind(status)
        .bind(error)
        .bind(user_count)
        .bind(duration_ms)
        .bind(counts.map(|c| as_i64(c.total)))
        .bind(counts.map(|c| as_i64(c.synced())))
        .bind(counts.map(|c| as_i64(c.dead_lettered)))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// NAN-3483: the normalize VRL the lane runs for `source` when an
    /// enrichment parser for it is imported and enabled — the first by name,
    /// matching the lane generator, which keeps the first parser per source
    /// in the name-ordered effective deployed set. `None` means the built-in
    /// normalizer applies.
    pub async fn deployed_identity_normalizer(
        &self,
        source: &str,
    ) -> Result<Option<(String, String)>, IdentityRepositoryError> {
        let row: Option<(String, Option<String>)> = sqlx::query_as(
            "SELECT name, normalize_vrl FROM log_sources
             WHERE kind = 'enrichment' AND enabled AND enrich_source = $1
             ORDER BY name
             LIMIT 1",
        )
        .bind(source)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|(name, vrl)| (name, vrl.unwrap_or_default())))
    }

    /// The PostgreSQL pool (provider metadata), for sibling identity modules.
    pub(crate) fn pool(&self) -> &PgPool {
        &self.pool
    }

    // ========================================================================
    // User Registry — Bulk Operations
    // ========================================================================

    /// Column list (and matching VALUES tuple) for a user_registry INSERT.
    /// `version` is the ReplacingMergeTree version (ms epoch); the materialized
    /// *_lc columns are NOT listed (CH computes them).
    const USER_COLUMNS: &'static str = "(provider_id, external_id, username, upn, email, \
        display_name, first_name, last_name, department, title, manager_upn, \
        manager_display_name, company, office_location, city, country, groups, \
        account_enabled, account_status, mfa_enabled, last_sign_in_at, \
        created_in_directory_at, phone, employee_id, employee_type, sync_hash, \
        last_synced_at, version)";
    /// NAN-4938: the three DateTime64(3) columns (`last_sign_in_at`,
    /// `created_in_directory_at`, `last_synced_at`) take ms-epoch through
    /// `fromUnixTimestamp64Milli`; a bare bound integer is read as SECONDS and
    /// clamped every tombstone to 9999-12-31.
    const USER_VALUE_TUPLE: &'static str = "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, \
         fromUnixTimestamp64Milli(toInt64(?), 'UTC'), fromUnixTimestamp64Milli(toInt64(?), 'UTC'), \
         ?, ?, ?, ?, fromUnixTimestamp64Milli(toInt64(?), 'UTC'), ?)";

    /// Build + execute a single multi-row INSERT for `rows` (length >= 1).
    /// DateTime64(3) columns are bound as ms-epoch i64 (0 = unset) and
    /// converted in SQL (see `USER_VALUE_TUPLE`).
    pub(crate) async fn insert_user_rows(
        ch: &clickhouse::Client,
        provider_id: &str,
        version_ms: i64,
        rows: &[UserRecordUpsert],
    ) -> Result<(), clickhouse::error::Error> {
        // Writes the LOCAL name. NAN-1728: user_registry is a per-shard
        // ReplacingMergeTree with an additive `_distributed` wrapper; this INSERT
        // (used for both fresh upserts and the higher-version tombstones that
        // implement soft-delete) lands on whichever shard the connection hit. The
        // write path is deliberately left per-shard; reads route through the
        // wrapper and collapse cross-shard duplicates by latest version (see
        // `user_registry_read_source`). Single-node: the one shard holds all rows.
        let tuples = vec![Self::USER_VALUE_TUPLE; rows.len()].join(", ");
        let sql = format!(
            "INSERT INTO nanosiem.user_registry {} VALUES {}",
            Self::USER_COLUMNS,
            tuples
        );
        let opt_str = |v: &Option<String>| v.clone().unwrap_or_default();
        let opt_ms = |v: &Option<chrono::DateTime<chrono::Utc>>| -> i64 {
            v.map(|d| d.timestamp_millis()).unwrap_or(0)
        };

        let mut q = ch.query(&sql);
        for r in rows {
            q = q
                .bind(provider_id)
                .bind(&r.external_id)
                .bind(opt_str(&r.username))
                .bind(opt_str(&r.upn))
                .bind(opt_str(&r.email))
                .bind(opt_str(&r.display_name))
                .bind(opt_str(&r.first_name))
                .bind(opt_str(&r.last_name))
                .bind(opt_str(&r.department))
                .bind(opt_str(&r.title))
                .bind(opt_str(&r.manager_upn))
                .bind(opt_str(&r.manager_display_name))
                .bind(opt_str(&r.company))
                .bind(opt_str(&r.office_location))
                .bind(opt_str(&r.city))
                .bind(opt_str(&r.country))
                .bind(r.groups.clone())
                .bind(if r.account_enabled { 1u8 } else { 0u8 })
                .bind(&r.account_status)
                .bind(if r.mfa_enabled.unwrap_or(false) { 1u8 } else { 0u8 })
                .bind(opt_ms(&r.last_sign_in_at))
                .bind(opt_ms(&r.created_in_directory_at))
                .bind(opt_str(&r.phone))
                .bind(opt_str(&r.employee_id))
                .bind(opt_str(&r.employee_type))
                .bind(r.sync_hash.clone())
                .bind(version_ms)
                .bind(version_ms);
        }
        q.execute().await
    }

    /// Build a multi-row PostgreSQL upsert `QueryBuilder` for `rows` (non-empty).
    ///
    /// Split out so SQL generation can be unit-tested without a live database.
    pub(crate) fn build_pg_upsert_query(
        provider_id: &str,
        synced_at: DateTime<Utc>,
        rows: &[UserRecordUpsert],
    ) -> QueryBuilder<Postgres> {
        let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
            "INSERT INTO public.user_registry (\
                provider_id, external_id, username, upn, email, \
                display_name, first_name, last_name, department, title, \
                manager_upn, manager_display_name, company, office_location, city, \
                country, groups, account_enabled, account_status, mfa_enabled, \
                last_sign_in_at, created_in_directory_at, phone, employee_id, employee_type, \
                sync_hash, last_synced_at\
            ) ",
        );
        qb.push_values(rows, |mut b, r| {
            b.push_bind(provider_id)
                .push_bind(clamp_pg_str(&r.external_id, 256))
                .push_bind(clamp_pg_opt_str(r.username.as_deref(), 256))
                .push_bind(clamp_pg_opt_str(r.upn.as_deref(), 256))
                .push_bind(clamp_pg_opt_str(r.email.as_deref(), 256))
                .push_bind(clamp_pg_opt_str(r.display_name.as_deref(), 256))
                .push_bind(clamp_pg_opt_str(r.first_name.as_deref(), 128))
                .push_bind(clamp_pg_opt_str(r.last_name.as_deref(), 128))
                .push_bind(clamp_pg_opt_str(r.department.as_deref(), 256))
                .push_bind(clamp_pg_opt_str(r.title.as_deref(), 256))
                .push_bind(clamp_pg_opt_str(r.manager_upn.as_deref(), 256))
                .push_bind(clamp_pg_opt_str(r.manager_display_name.as_deref(), 256))
                .push_bind(clamp_pg_opt_str(r.company.as_deref(), 256))
                .push_bind(clamp_pg_opt_str(r.office_location.as_deref(), 256))
                .push_bind(clamp_pg_opt_str(r.city.as_deref(), 128))
                .push_bind(clamp_pg_opt_str(r.country.as_deref(), 128))
                .push_bind(sanitize_pg_groups(&r.groups))
                .push_bind(r.account_enabled)
                .push_bind(clamp_pg_str(&r.account_status, 20))
                .push_bind(r.mfa_enabled)
                .push_bind(r.last_sign_in_at)
                .push_bind(r.created_in_directory_at)
                .push_bind(clamp_pg_opt_str(r.phone.as_deref(), 64))
                .push_bind(clamp_pg_opt_str(r.employee_id.as_deref(), 128))
                .push_bind(clamp_pg_opt_str(r.employee_type.as_deref(), 50))
                .push_bind(clamp_pg_opt_str(Some(r.sync_hash.as_str()), 64))
                .push_bind(synced_at);
        });
        qb.push(
            " ON CONFLICT (provider_id, external_id) DO UPDATE SET \
                username = EXCLUDED.username, \
                upn = EXCLUDED.upn, \
                email = EXCLUDED.email, \
                display_name = EXCLUDED.display_name, \
                first_name = EXCLUDED.first_name, \
                last_name = EXCLUDED.last_name, \
                department = EXCLUDED.department, \
                title = EXCLUDED.title, \
                manager_upn = EXCLUDED.manager_upn, \
                manager_display_name = EXCLUDED.manager_display_name, \
                company = EXCLUDED.company, \
                office_location = EXCLUDED.office_location, \
                city = EXCLUDED.city, \
                country = EXCLUDED.country, \
                groups = EXCLUDED.groups, \
                account_enabled = EXCLUDED.account_enabled, \
                account_status = EXCLUDED.account_status, \
                mfa_enabled = EXCLUDED.mfa_enabled, \
                last_sign_in_at = EXCLUDED.last_sign_in_at, \
                created_in_directory_at = EXCLUDED.created_in_directory_at, \
                phone = EXCLUDED.phone, \
                employee_id = EXCLUDED.employee_id, \
                employee_type = EXCLUDED.employee_type, \
                sync_hash = EXCLUDED.sync_hash, \
                last_synced_at = EXCLUDED.last_synced_at, \
                updated_at = NOW()",
        );
        qb
    }

    /// Upsert directory rows directly into PostgreSQL `public.user_registry`
    /// inside an existing transaction (batched in chunks of [`PG_UPSERT_CHUNK`]).
    pub(crate) async fn pg_upsert_user_rows_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        provider_id: &str,
        synced_at: DateTime<Utc>,
        rows: &[UserRecordUpsert],
    ) -> Result<(), IdentityRepositoryError> {
        for chunk in rows.chunks(PG_UPSERT_CHUNK) {
            let mut qb = Self::build_pg_upsert_query(provider_id, synced_at, chunk);
            qb.build().execute(&mut **tx).await?;
        }
        Ok(())
    }

    /// Fetch PostgreSQL `public.user_registry` rows for `provider_id` matching
    /// `ids` inside a transaction. When `for_update` is true, rows are locked
    /// in `external_id` order to prevent concurrent deadlock.
    pub(crate) async fn pg_fetch_rows_by_id_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        provider_id: &str,
        ids: &[String],
        for_update: bool,
    ) -> Result<HashMap<String, PgUserRegistryRow>, IdentityRepositoryError> {
        let mut out = HashMap::with_capacity(ids.len());
        if ids.is_empty() {
            return Ok(out);
        }
        let sql: &'static str = if for_update {
            pg_select_user_registry!(
                "WHERE provider_id = $1 AND external_id = ANY($2) ORDER BY external_id FOR UPDATE"
            )
        } else {
            pg_select_user_registry!("WHERE provider_id = $1 AND external_id = ANY($2)")
        };
        for chunk in ids.chunks(PG_FETCH_CHUNK) {
            let sanitized: Vec<String> = chunk.iter().map(|id| clamp_pg_str(id, 256)).collect();
            let rows: Vec<PgUserRegistryRow> = sqlx::query_as(sql)
                .bind(provider_id)
                .bind(&sanitized)
                .fetch_all(&mut **tx)
                .await?;
            for r in rows {
                out.insert(r.external_id.clone(), r);
            }
        }
        Ok(out)
    }

    /// Fetch PostgreSQL `public.user_registry` rows for `provider_id` matching `ids`.
    pub(crate) async fn pg_fetch_rows_by_id(
        &self,
        provider_id: &str,
        ids: &[String],
    ) -> Result<HashMap<String, PgUserRegistryRow>, IdentityRepositoryError> {
        let mut out = HashMap::with_capacity(ids.len());
        if ids.is_empty() {
            return Ok(out);
        }
        for chunk in ids.chunks(PG_FETCH_CHUNK) {
            let sanitized: Vec<String> = chunk.iter().map(|id| clamp_pg_str(id, 256)).collect();
            let rows: Vec<PgUserRegistryRow> = sqlx::query_as(pg_select_user_registry!(
                "WHERE provider_id = $1 AND external_id = ANY($2)"
            ))
            .bind(provider_id)
            .bind(&sanitized)
            .fetch_all(&self.pool)
            .await?;
            for r in rows {
                out.insert(r.external_id.clone(), r);
            }
        }
        Ok(out)
    }

    /// Mark users as deleted if they weren't touched during the current sync.
    /// Any live user whose last_synced_at is before `cutoff` wasn't in the
    /// provider's response. Runs directly on PostgreSQL `public.user_registry`
    /// when `clickhouse` is `None` (`nanostore` mode), or uses the CH
    /// ReplacingMergeTree tombstone path when ClickHouse is configured.
    #[instrument(skip(self))]
    pub async fn mark_absent_users_by_sync_time(
        &self,
        provider_id: &str,
        cutoff: chrono::DateTime<chrono::Utc>,
    ) -> Result<u64, IdentityRepositoryError> {
        if self.clickhouse.is_none() {
            let affected = sqlx::query(
                "UPDATE public.user_registry
                 SET account_status = 'deleted',
                     account_enabled = false,
                     updated_at = NOW()
                 WHERE provider_id = $1
                   AND account_status IS DISTINCT FROM 'deleted'
                   AND (last_synced_at IS NULL OR last_synced_at < $2)",
            )
            .bind(provider_id)
            .bind(cutoff)
            .execute(&self.pool)
            .await?
            .rows_affected();
            return Ok(affected);
        }
        let cutoff_ms = cutoff.timestamp_millis();
        let live = self.fetch_live_rows_for_provider(provider_id).await?;
        let stale: Vec<UserRegistryRow> = live
            .into_iter()
            .filter(|r| r.last_synced_at < cutoff_ms)
            .collect();
        self.soft_delete_rows(stale).await
    }

    /// Read the current (deduped, non-deleted) rows for a provider.
    /// Routes to PostgreSQL `public.user_registry` when `clickhouse` is `None`,
    /// or to ClickHouse `FINAL` (via `_distributed` on clusters) otherwise.
    pub(crate) async fn fetch_live_rows_for_provider(
        &self,
        provider_id: &str,
    ) -> Result<Vec<UserRegistryRow>, IdentityRepositoryError> {
        if self.clickhouse.is_none() {
            let rows: Vec<PgUserRegistryRow> = sqlx::query_as(pg_select_user_registry!(
                "WHERE provider_id = $1 AND account_status IS DISTINCT FROM 'deleted'"
            ))
            .bind(provider_id)
            .fetch_all(&self.pool)
            .await?;
            return Ok(rows.into_iter().map(UserRegistryRow::from).collect());
        }
        // Routes through the `_distributed` wrapper on clusters (see
        // `user_registry_read_source`) so the read half of the soft-delete
        // read-mutate cycle sees every shard's live rows, cross-shard collapsed to
        // the latest version per user. Single-node → local `… FINAL`,
        // byte-identical.
        let ch = self.ch()?;
        let src = user_registry_read_source();
        let rows: Vec<UserRegistryRow> = ch
            .query(&format!(
                "SELECT provider_id, external_id, username, upn, email, display_name, \
                    first_name, last_name, department, title, manager_upn, \
                    manager_display_name, company, office_location, city, country, groups, \
                    account_enabled, account_status, mfa_enabled, \
                    toUnixTimestamp64Milli(last_sign_in_at) AS last_sign_in_at, \
                    toUnixTimestamp64Milli(created_in_directory_at) AS created_in_directory_at, \
                    phone, employee_id, employee_type, sync_hash, \
                    toUnixTimestamp64Milli(last_synced_at) AS last_synced_at, version \
                 FROM {src} \
                 WHERE provider_id = ? AND account_status != 'deleted'",
            ))
            .bind(provider_id)
            .fetch_all()
            .await?;
        Ok(rows)
    }

    /// Soft-delete the given rows (`account_status = 'deleted'`, `account_enabled = false`).
    /// Runs an in-place `UPDATE` on PostgreSQL when `clickhouse` is `None`, or
    /// inserts higher-version tombstones into ClickHouse otherwise.
    pub(crate) async fn soft_delete_rows(
        &self,
        rows: Vec<UserRegistryRow>,
    ) -> Result<u64, IdentityRepositoryError> {
        if rows.is_empty() {
            return Ok(0);
        }
        if self.clickhouse.is_none() {
            let mut by_provider: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for r in rows {
                by_provider
                    .entry(r.provider_id)
                    .or_default()
                    .push(r.external_id);
            }
            let mut count = 0u64;
            for (provider_id, external_ids) in by_provider {
                for chunk in external_ids.chunks(PG_FETCH_CHUNK) {
                    let sanitized: Vec<String> =
                        chunk.iter().map(|id| clamp_pg_str(id, 256)).collect();
                    let affected = sqlx::query(
                        "UPDATE public.user_registry
                         SET account_status = 'deleted',
                             account_enabled = false,
                             updated_at = NOW()
                         WHERE provider_id = $1
                           AND external_id = ANY($2)
                           AND account_status IS DISTINCT FROM 'deleted'",
                    )
                    .bind(&provider_id)
                    .bind(&sanitized)
                    .execute(&self.pool)
                    .await?
                    .rows_affected();
                    count += affected;
                }
            }
            return Ok(count);
        }
        let ch = self.ch()?;
        let version_ms = chrono::Utc::now().timestamp_millis();
        let mut count = 0u64;
        for chunk in rows.chunks(CH_INSERT_CHUNK) {
            let upserts: Vec<UserRecordUpsert> = chunk
                .iter()
                .map(|r| UserRecordUpsert {
                    external_id: r.external_id.clone(),
                    username: Some(r.username.clone()),
                    upn: Some(r.upn.clone()),
                    email: Some(r.email.clone()),
                    display_name: Some(r.display_name.clone()),
                    first_name: Some(r.first_name.clone()),
                    last_name: Some(r.last_name.clone()),
                    department: Some(r.department.clone()),
                    title: Some(r.title.clone()),
                    manager_upn: Some(r.manager_upn.clone()),
                    manager_display_name: Some(r.manager_display_name.clone()),
                    company: Some(r.company.clone()),
                    office_location: Some(r.office_location.clone()),
                    city: Some(r.city.clone()),
                    country: Some(r.country.clone()),
                    groups: r.groups.clone(),
                    account_enabled: false,
                    account_status: "deleted".to_string(),
                    mfa_enabled: Some(r.mfa_enabled != 0),
                    last_sign_in_at: chrono::DateTime::from_timestamp_millis(r.last_sign_in_at),
                    created_in_directory_at: chrono::DateTime::from_timestamp_millis(
                        r.created_in_directory_at,
                    ),
                    phone: Some(r.phone.clone()),
                    employee_id: Some(r.employee_id.clone()),
                    employee_type: Some(r.employee_type.clone()),
                    sync_hash: r.sync_hash.clone(),
                })
                .collect();
            // provider_id is uniform within fetch_live_rows_for_provider results.
            let provider_id = chunk[0].provider_id.clone();
            Self::insert_user_rows(ch, &provider_id, version_ms, &upserts).await?;
            count += chunk.len() as u64;
        }
        Ok(count)
    }

    // ========================================================================
    // User Registry — Queries
    //
    // Pure Postgres (`clickhouse.is_none()`): queries `public.user_registry`
    // directly using its `(provider_id, external_id)` unique index and
    // functional `lower(username/upn/email)` indexes.
    //
    // Legacy ClickHouse (`clickhouse.is_some()`, NAN-1728): `user_registry` is
    // a per-shard ReplacingMergeTree with an additive `_distributed` wrapper.
    // Every read builds its FROM via `user_registry_read_source()`.
    // ========================================================================

    #[instrument(skip(self))]
    pub async fn list_users(
        &self,
        params: &ListUsersParams,
    ) -> Result<UserListResponse, IdentityRepositoryError> {
        let page = params.page.max(1);
        let page_size = params.page_size.max(0);
        let offset = (page - 1).saturating_mul(page_size);
        let (users, total) = if self.clickhouse.is_none() {
            self.pg_list_users_inner(params, page_size, offset).await?
        } else {
            self.list_users_inner(params, offset).await?
        };

        Ok(UserListResponse {
            users,
            total,
            page,
            page_size: params.page_size,
        })
    }

    /// Push shared WHERE predicates for PostgreSQL `list_users` count & page queries.
    fn push_pg_list_users_where(qb: &mut QueryBuilder<Postgres>, params: &ListUsersParams) {
        qb.push(" WHERE account_status IS DISTINCT FROM 'deleted'");
        if let Some(pid) = &params.provider_id {
            qb.push(" AND provider_id = ").push_bind(pid.as_str());
        }
        if let Some(status) = &params.account_status {
            qb.push(" AND account_status = ").push_bind(status.as_str());
        }
        if let Some(search) = params.search.as_deref().filter(|s| !s.is_empty()) {
            let pattern = pg_like_contains_pattern(search);
            qb.push(" AND (lower(username) LIKE ")
                .push_bind(pattern.clone())
                .push(" ESCAPE '\\' OR lower(display_name) LIKE ")
                .push_bind(pattern.clone())
                .push(" ESCAPE '\\' OR lower(email) LIKE ")
                .push_bind(pattern.clone())
                .push(" ESCAPE '\\' OR lower(department) LIKE ")
                .push_bind(pattern)
                .push(" ESCAPE '\\')");
        }
    }

    /// Build the PostgreSQL count and page queries for `list_users` (pure; testable).
    pub(crate) fn build_pg_list_users_queries(
        params: &ListUsersParams,
        limit: i64,
        offset: i64,
    ) -> (QueryBuilder<Postgres>, QueryBuilder<Postgres>) {
        let mut count_qb: QueryBuilder<Postgres> =
            QueryBuilder::new("SELECT COUNT(*)::bigint FROM public.user_registry");
        Self::push_pg_list_users_where(&mut count_qb, params);

        let mut data_qb: QueryBuilder<Postgres> = QueryBuilder::new(format!(
            "SELECT {PG_USER_REGISTRY_SELECT_COLS} FROM public.user_registry"
        ));
        Self::push_pg_list_users_where(&mut data_qb, params);
        data_qb
            .push(" ORDER BY display_name ASC NULLS LAST, external_id ASC LIMIT ")
            .push_bind(limit.max(0))
            .push(" OFFSET ")
            .push_bind(offset.max(0));

        (count_qb, data_qb)
    }

    async fn pg_list_users_inner(
        &self,
        params: &ListUsersParams,
        limit: i64,
        offset: i64,
    ) -> Result<(Vec<UserRecord>, i64), IdentityRepositoryError> {
        let (mut count_qb, mut data_qb) = Self::build_pg_list_users_queries(params, limit, offset);
        let total: i64 = count_qb
            .build_query_scalar()
            .fetch_one(&self.pool)
            .await?;
        let rows: Vec<PgUserRegistryRow> = data_qb
            .build_query_as()
            .fetch_all(&self.pool)
            .await?;
        let users: Vec<UserRecord> = rows.into_iter().map(UserRecord::from).collect();
        Ok((users, total))
    }

    /// Full SELECT column list for hydrating a `UserRegistryRow` from CH. The
    /// DateTime64(3) columns are projected to ms-epoch i64 to match the row
    /// struct. Used by list/lookup/get_user over `... FINAL`.
    const SELECT_COLS: &'static str = "provider_id, external_id, username, upn, email, \
        display_name, first_name, last_name, department, title, manager_upn, \
        manager_display_name, company, office_location, city, country, groups, \
        account_enabled, account_status, mfa_enabled, \
        toUnixTimestamp64Milli(last_sign_in_at) AS last_sign_in_at, \
        toUnixTimestamp64Milli(created_in_directory_at) AS created_in_directory_at, \
        phone, employee_id, employee_type, sync_hash, \
        toUnixTimestamp64Milli(last_synced_at) AS last_synced_at, version";

    async fn list_users_inner(
        &self,
        params: &ListUsersParams,
        offset: i64,
    ) -> Result<(Vec<UserRecord>, i64), IdentityRepositoryError> {
        let ch = self.ch()?;

        // Build the WHERE predicate (deduped via FINAL). All user values are
        // bound, never spliced. The optional search matches the same four
        // fields as the old PG path, case-insensitively via lower(col) LIKE.
        let mut conds: Vec<String> = vec!["account_status != 'deleted'".to_string()];
        if params.provider_id.is_some() {
            conds.push("provider_id = ?".to_string());
        }
        if params.account_status.is_some() {
            conds.push("account_status = ?".to_string());
        }
        if params.search.is_some() {
            conds.push(
                "(username_lc LIKE ? OR lower(display_name) LIKE ? OR email_lc LIKE ? \
                 OR lower(department) LIKE ?)"
                    .to_string(),
            );
        }
        let where_clause = conds.join(" AND ");
        let search_like = params
            .search
            .as_ref()
            .map(|s| format!("%{}%", s.to_lowercase()));

        // Bind helper: applies the conditional binds in declaration order.
        // (clickhouse::query::Query::bind consumes+returns self.)
        let apply_binds = |mut q: clickhouse::query::Query| -> clickhouse::query::Query {
            if let Some(pid) = &params.provider_id {
                q = q.bind(pid.clone());
            }
            if let Some(status) = &params.account_status {
                q = q.bind(status.clone());
            }
            if let Some(like) = &search_like {
                q = q.bind(like.clone()).bind(like.clone()).bind(like.clone()).bind(like.clone());
            }
            q
        };

        // Count over the deduped set — routed through the `_distributed` wrapper
        // + cross-shard version-collapse on clusters (see
        // `user_registry_read_source`); local `… FINAL` on single-node. Counting
        // over the collapsed source avoids the ~Nx over-count a bare
        // `Distributed FINAL` would produce (FINAL only dedups within a shard).
        let src = user_registry_read_source();
        let count_sql = format!(
            "SELECT count() FROM {src} WHERE {where_clause}"
        );
        let total: u64 = apply_binds(ch.query(&count_sql)).fetch_one().await?;

        // Page of rows (same deduped source).
        let data_sql = format!(
            "SELECT {cols} FROM {src} WHERE {where_clause} \
             ORDER BY display_name LIMIT ? OFFSET ?",
            cols = Self::SELECT_COLS
        );
        let rows: Vec<UserRegistryRow> = apply_binds(ch.query(&data_sql))
            .bind(params.page_size)
            .bind(offset)
            .fetch_all()
            .await?;

        let users: Vec<UserRecord> = rows.into_iter().map(UserRecord::from).collect();
        Ok((users, total as i64))
    }

    /// Look up a user by username, UPN, or email (case-insensitive exact match).
    /// Prefers active accounts if duplicates exist across providers and excludes
    /// deleted users.
    #[instrument(skip(self))]
    pub async fn lookup_user_by_identifier(
        &self,
        identifier: &str,
    ) -> Result<Option<UserRecord>, IdentityRepositoryError> {
        let lower = identifier.to_lowercase();
        if self.clickhouse.is_none() {
            let row: Option<PgUserRegistryRow> = sqlx::query_as(pg_select_user_registry!(
                "WHERE account_status IS DISTINCT FROM 'deleted' \
                   AND (lower(username) = $1 OR lower(upn) = $1 OR lower(email) = $1) \
                 ORDER BY (account_status = 'active') DESC NULLS LAST, \
                          updated_at DESC NULLS LAST, \
                          id DESC \
                 LIMIT 1"
            ))
            .bind(&lower)
            .fetch_optional(&self.pool)
            .await?;
            return Ok(row.map(UserRecord::from));
        }
        let ch = self.ch()?;
        let src = user_registry_read_source();
        let sql = format!(
            "SELECT {cols} FROM {src} \
             WHERE account_status != 'deleted' \
               AND (username_lc = ? OR upn_lc = ? OR email_lc = ?) \
             ORDER BY account_status = 'active' DESC, version DESC \
             LIMIT 1",
            cols = Self::SELECT_COLS
        );
        let rows: Vec<UserRegistryRow> = ch
            .query(&sql)
            .bind(lower.clone())
            .bind(lower.clone())
            .bind(lower)
            .fetch_all()
            .await?;
        Ok(rows.into_iter().next().map(UserRecord::from))
    }

    /// Fetch a single user by the composite id `"{provider_id}|{external_id}"`
    /// (NAN-1117: replaced the BIGSERIAL id — CH has no synthetic key).
    #[instrument(skip(self))]
    pub async fn get_user(&self, id: &str) -> Result<UserRecord, IdentityRepositoryError> {
        let (provider_id, external_id) = UserRecord::split_composite_id(id)
            .ok_or_else(|| IdentityRepositoryError::ProviderNotFound(format!("User {}", id)))?;
        if self.clickhouse.is_none() {
            let row: Option<PgUserRegistryRow> = sqlx::query_as(pg_select_user_registry!(
                "WHERE provider_id = $1 AND external_id = $2 LIMIT 1"
            ))
            .bind(provider_id)
            .bind(external_id)
            .fetch_optional(&self.pool)
            .await?;
            return row
                .map(UserRecord::from)
                .ok_or_else(|| IdentityRepositoryError::ProviderNotFound(format!("User {}", id)));
        }
        let ch = self.ch()?;
        // Deduped source (wrapper + cross-shard collapse on clusters): without it
        // a `Distributed FINAL … LIMIT 1` could return a stale-version row from
        // one shard. The collapse keeps one latest-version row per user, so
        // LIMIT 1 is unambiguous.
        let src = user_registry_read_source();
        let sql = format!(
            "SELECT {cols} FROM {src} \
             WHERE provider_id = ? AND external_id = ? LIMIT 1",
            cols = Self::SELECT_COLS
        );
        let rows: Vec<UserRegistryRow> = ch
            .query(&sql)
            .bind(provider_id)
            .bind(external_id)
            .fetch_all()
            .await?;
        rows.into_iter()
            .next()
            .map(UserRecord::from)
            .ok_or_else(|| IdentityRepositoryError::ProviderNotFound(format!("User {}", id)))
    }

    #[instrument(skip(self))]
    pub async fn get_user_count(&self, provider_id: &str) -> Result<i64, IdentityRepositoryError> {
        if self.clickhouse.is_none() {
            let count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*)::bigint FROM public.user_registry \
                 WHERE provider_id = $1 AND account_status IS DISTINCT FROM 'deleted'",
            )
            .bind(provider_id)
            .fetch_one(&self.pool)
            .await?;
            return Ok(count);
        }
        let ch = self.ch()?;
        let src = user_registry_read_source();
        let count: u64 = ch
            .query(&format!(
                "SELECT count() FROM {src} \
                 WHERE provider_id = ? AND account_status != 'deleted'",
            ))
            .bind(provider_id)
            .fetch_one()
            .await?;
        Ok(count as i64)
    }

    // ========================================================================
    // Stats
    // ========================================================================

    #[instrument(skip(self))]
    pub async fn get_stats(&self) -> Result<IdentityStats, IdentityRepositoryError> {
        if self.clickhouse.is_none() {
            let (total_users, active_users, disabled_users): (i64, i64, i64) = sqlx::query_as(
                "SELECT
                     COUNT(*) FILTER (WHERE account_status IS DISTINCT FROM 'deleted')::bigint,
                     COUNT(*) FILTER (WHERE account_status = 'active')::bigint,
                     COUNT(*) FILTER (WHERE account_status IN ('disabled', 'suspended'))::bigint
                 FROM public.user_registry",
            )
            .fetch_one(&self.pool)
            .await?;

            #[derive(sqlx::FromRow)]
            struct PgProviderStatsRow {
                provider_id: String,
                provider_name: String,
                provider_type: String,
                last_sync_at: Option<DateTime<Utc>>,
                sync_status: Option<String>,
                user_count: i64,
            }
            let providers: Vec<PgProviderStatsRow> = sqlx::query_as(
                "SELECT
                     p.id AS provider_id,
                     p.name AS provider_name,
                     p.provider_type,
                     p.last_sync_at,
                     p.sync_status,
                     COUNT(u.id) FILTER (WHERE u.account_status IS DISTINCT FROM 'deleted')::bigint AS user_count
                 FROM public.identity_providers p
                 LEFT JOIN public.user_registry u ON u.provider_id = p.id
                 GROUP BY p.id, p.name, p.provider_type, p.last_sync_at, p.sync_status
                 ORDER BY p.name",
            )
            .fetch_all(&self.pool)
            .await?;

            return Ok(IdentityStats {
                total_users,
                active_users,
                disabled_users,
                providers: providers
                    .into_iter()
                    .map(|r| ProviderStatsSummary {
                        provider_id: r.provider_id,
                        provider_name: r.provider_name,
                        provider_type: r.provider_type,
                        user_count: r.user_count,
                        last_sync_at: r.last_sync_at,
                        sync_status: r.sync_status,
                    })
                    .collect(),
            });
        }

        let ch = self.ch()?;

        // Aggregate counts over the deduped CH set — wrapper + cross-shard
        // version-collapse on clusters (see `user_registry_read_source`), local
        // `… FINAL` on single-node. Counting over the collapsed source is what
        // makes these totals correct on a cluster (a bare `Distributed FINAL`
        // count would multiply by the number of shards a user was written to).
        let src = user_registry_read_source();
        let total_users: u64 = ch
            .query(&format!(
                "SELECT count() FROM {src} \
                 WHERE account_status != 'deleted'",
            ))
            .fetch_one()
            .await?;
        let active_users: u64 = ch
            .query(&format!(
                "SELECT count() FROM {src} \
                 WHERE account_status = 'active'",
            ))
            .fetch_one()
            .await?;
        let disabled_users: u64 = ch
            .query(&format!(
                "SELECT count() FROM {src} \
                 WHERE account_status IN ('disabled', 'suspended')",
            ))
            .fetch_one()
            .await?;

        // Per-provider live counts from CH (the old PG LEFT JOIN broke once the
        // payload moved cross-DB — split: provider list + sync status from PG,
        // counts from CH, merged in Rust).
        #[derive(Debug, clickhouse::Row, serde::Deserialize)]
        struct ProviderCount {
            provider_id: String,
            #[serde(rename = "cnt")]
            cnt: u64,
        }
        let provider_counts: Vec<ProviderCount> = ch
            .query(&format!(
                "SELECT provider_id, count() AS cnt FROM {src} \
                 WHERE account_status != 'deleted' GROUP BY provider_id",
            ))
            .fetch_all()
            .await?;
        let count_by_provider: std::collections::HashMap<String, i64> = provider_counts
            .into_iter()
            .map(|p| (p.provider_id, p.cnt as i64))
            .collect();

        // Provider metadata from PG (config side stays PG).
        #[derive(sqlx::FromRow)]
        struct ProviderMetaRow {
            provider_id: String,
            provider_name: String,
            provider_type: String,
            last_sync_at: Option<chrono::DateTime<chrono::Utc>>,
            sync_status: Option<String>,
        }
        let providers: Vec<ProviderMetaRow> = sqlx::query_as(
            "SELECT id AS provider_id, name AS provider_name, provider_type,
                    last_sync_at, sync_status
             FROM identity_providers
             ORDER BY name",
        )
        .fetch_all(&self.pool)
        .await?;

        Ok(IdentityStats {
            total_users: total_users as i64,
            active_users: active_users as i64,
            disabled_users: disabled_users as i64,
            providers: providers
                .into_iter()
                .map(|r| ProviderStatsSummary {
                    user_count: *count_by_provider.get(&r.provider_id).unwrap_or(&0),
                    provider_id: r.provider_id,
                    provider_name: r.provider_name,
                    provider_type: r.provider_type,
                    last_sync_at: r.last_sync_at,
                    sync_status: r.sync_status,
                })
                .collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::postgres::PgPoolOptions;

    fn sample_pg_row() -> PgUserRegistryRow {
        let now = DateTime::from_timestamp_millis(1_700_000_000_000).unwrap();
        let synced = DateTime::from_timestamp_millis(1_700_000_500_000).unwrap();
        PgUserRegistryRow {
            provider_id: "cfeed_abc".into(),
            external_id: "ext-1".into(),
            username: Some("alice".into()),
            upn: Some("alice@example.com".into()),
            email: Some("alice@example.com".into()),
            display_name: Some("Alice Example".into()),
            first_name: Some("Alice".into()),
            last_name: Some("Example".into()),
            department: Some("Security".into()),
            title: Some("Analyst".into()),
            manager_upn: Some("boss@example.com".into()),
            manager_display_name: Some("Boss".into()),
            company: Some("Acme".into()),
            office_location: Some("HQ".into()),
            city: Some("NYC".into()),
            country: Some("US".into()),
            groups: Some(vec!["secops".into(), "admins".into()]),
            account_enabled: Some(true),
            account_status: Some("active".into()),
            mfa_enabled: None,
            last_sign_in_at: Some(now),
            created_in_directory_at: Some(now),
            phone: Some("".into()),
            employee_id: Some("E123".into()),
            employee_type: Some("employee".into()),
            last_synced_at: Some(synced),
            sync_hash: Some("a".repeat(64)),
            updated_at: None,
        }
    }

    #[test]
    fn pg_row_converts_to_user_record_with_composite_id_and_null_normalization() {
        let row = sample_pg_row();
        let rec = UserRecord::from(row.clone());
        assert_eq!(rec.id, "cfeed_abc|ext-1");
        assert_eq!(rec.username.as_deref(), Some("alice"));
        assert_eq!(rec.phone, None, "empty string normalizes to None");
        assert_eq!(rec.mfa_enabled, None, "PG nullable boolean is preserved");
        assert_eq!(rec.groups, Some(vec!["secops".into(), "admins".into()]));
        assert_eq!(
            rec.updated_at, row.last_synced_at,
            "updated_at falls back to last_synced_at when NULL"
        );
    }

    #[test]
    fn pg_row_converts_to_user_registry_row() {
        let row = sample_pg_row();
        let ch_row = UserRegistryRow::from(&row);
        assert_eq!(ch_row.provider_id, "cfeed_abc");
        assert_eq!(ch_row.external_id, "ext-1");
        assert_eq!(ch_row.account_enabled, 1);
        assert_eq!(ch_row.mfa_enabled, 0);
        assert_eq!(ch_row.account_status, "active");
        assert_eq!(ch_row.last_sign_in_at, 1_700_000_000_000);
        assert_eq!(ch_row.last_synced_at, 1_700_000_500_000);
        assert_eq!(ch_row.version, 1_700_000_500_000);
    }

    #[test]
    fn clamp_pg_strings_respects_utf8_char_boundaries_and_empty_as_none() {
        assert_eq!(clamp_pg_opt_str(None, 10), None);
        assert_eq!(clamp_pg_opt_str(Some(""), 10), None);
        assert_eq!(clamp_pg_opt_str(Some("hello"), 10).as_deref(), Some("hello"));
        let multi = "é".repeat(300);
        let clamped = clamp_pg_opt_str(Some(&multi), 128).unwrap();
        assert_eq!(clamped.chars().count(), 128);
        assert_eq!(clamp_pg_str("deleted_status_too_long_for_col", 20).chars().count(), 20);
    }

    #[test]
    fn clamp_pg_strips_nul_before_clamping_and_clamps_over_256_byte_utf8_external_id() {
        // NUL bytes must be stripped BEFORE applying max_chars ceiling so they do
        // not consume character budget or reach PostgreSQL UTF-8 VARCHAR/TEXT.
        assert_eq!(clamp_pg_str("\0a\0b\0c\0d", 3), "abc");
        assert_eq!(clamp_pg_opt_str(Some("\0a\0b\0c\0d"), 3).as_deref(), Some("abc"));
        assert_eq!(clamp_pg_opt_str(Some("\0\0\0"), 10), None);
        assert_eq!(clamp_pg_str("\0\0\0", 10), "");

        // >256-byte multi-byte UTF-8 external_id (255 ASCII + 4-byte emoji + tail)
        // clamps cleanly on a UTF-8 char boundary to VARCHAR(256) with NUL stripped.
        let raw_ext = format!("{}\0🚀{}", "x".repeat(255), "y".repeat(40));
        assert!(raw_ext.len() > 256);
        let clamped_ext = clamp_pg_str(&raw_ext, 256);
        assert_eq!(clamped_ext.chars().count(), 256);
        assert!(!clamped_ext.contains('\0'));
        assert!(clamped_ext.ends_with('🚀'));

        // Pure multi-byte UTF-8 external_id (>256 chars and >512 bytes).
        let accented = format!("{}\0{}", "é".repeat(150), "é".repeat(150));
        assert!(accented.len() > 600);
        let clamped_accented = clamp_pg_str(&accented, 256);
        assert_eq!(clamped_accented.chars().count(), 256);
        assert!(!clamped_accented.contains('\0'));

        // Groups array sanitization strips NUL from every element.
        let dirty_groups = vec![
            "sec\0ops".to_string(),
            "\0admins\0".to_string(),
            "clean-group".to_string(),
        ];
        assert_eq!(
            sanitize_pg_groups(&dirty_groups),
            vec!["secops", "admins", "clean-group"]
        );

        // LIKE pattern also strips embedded NULs.
        assert_eq!(pg_like_contains_pattern("al\0ice"), "%alice%");
    }

    #[test]
    fn build_pg_upsert_query_sanitizes_anomalous_external_id_and_groups() {
        let huge_ext = format!("ext-\0-{}", "é".repeat(300));
        let up = UserRecordUpsert {
            external_id: huge_ext,
            username: Some("al\0ice".into()),
            upn: Some("alice\0@example.com".into()),
            email: Some("alice@example.com".into()),
            display_name: Some("Alice\0Example".into()),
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
            groups: vec!["sec\0ops".into(), "eng\0team".into()],
            account_enabled: true,
            account_status: "act\0ive".into(),
            mfa_enabled: Some(true),
            last_sign_in_at: None,
            created_in_directory_at: None,
            phone: None,
            employee_id: None,
            employee_type: None,
            sync_hash: "c".repeat(64),
        };
        let qb = IdentityRepository::build_pg_upsert_query("cfeed_1", Utc::now(), &[up]);
        let sql_str = qb.sql();
        let sql = sql_str.as_str();
        assert!(sql.starts_with("INSERT INTO public.user_registry ("));
        assert!(sql.contains("ON CONFLICT (provider_id, external_id) DO UPDATE SET"));
    }

    #[test]
    fn pg_like_pattern_escapes_wildcards_and_lowercases() {
        assert_eq!(pg_like_contains_pattern("Alice"), "%alice%");
        assert_eq!(pg_like_contains_pattern("svc_admin%1\\x"), "%svc\\_admin\\%1\\\\x%");
    }

    #[test]
    fn build_pg_upsert_query_targets_unique_provider_external_id_constraint() {
        let up = UserRecordUpsert {
            external_id: "u-1".into(),
            username: Some("alice".into()),
            upn: Some("alice@example.com".into()),
            email: Some("alice@example.com".into()),
            display_name: Some("Alice".into()),
            first_name: None,
            last_name: None,
            department: Some("Eng".into()),
            title: None,
            manager_upn: None,
            manager_display_name: None,
            company: None,
            office_location: None,
            city: None,
            country: None,
            groups: vec!["admins".into()],
            account_enabled: true,
            account_status: "active".into(),
            mfa_enabled: Some(true),
            last_sign_in_at: None,
            created_in_directory_at: None,
            phone: None,
            employee_id: None,
            employee_type: None,
            sync_hash: "b".repeat(64),
        };
        let qb = IdentityRepository::build_pg_upsert_query("cfeed_1", Utc::now(), &[up]);
        let sql_str = qb.sql();
        let sql = sql_str.as_str();
        assert!(sql.starts_with("INSERT INTO public.user_registry ("));
        assert!(sql.contains("ON CONFLICT (provider_id, external_id) DO UPDATE SET"));
        assert!(sql.contains("groups = EXCLUDED.groups"));
        assert!(sql.contains("account_enabled = EXCLUDED.account_enabled"));
        assert!(sql.contains("account_status = EXCLUDED.account_status"));
        assert!(sql.contains("updated_at = NOW()"));
    }

    #[test]
    fn build_pg_list_users_queries_applies_all_filters_and_deleted_guard() {
        let params = ListUsersParams {
            provider_id: Some("cfeed_1".into()),
            search: Some("svc_user".into()),
            account_status: Some("active".into()),
            page: 2,
            page_size: 25,
        };
        let (count_qb, data_qb) = IdentityRepository::build_pg_list_users_queries(&params, 25, 25);
        let count_sql_str = count_qb.sql();
        let data_sql_str = data_qb.sql();
        let count_sql = count_sql_str.as_str();
        let data_sql = data_sql_str.as_str();

        for sql in [count_sql, data_sql] {
            assert!(sql.contains("account_status IS DISTINCT FROM 'deleted'"));
            assert!(sql.contains("AND provider_id = $1"));
            assert!(sql.contains("AND account_status = $2"));
            assert!(sql.contains("lower(username) LIKE $3 ESCAPE '\\'"));
            assert!(sql.contains("lower(display_name) LIKE $4 ESCAPE '\\'"));
            assert!(sql.contains("lower(email) LIKE $5 ESCAPE '\\'"));
            assert!(sql.contains("lower(department) LIKE $6 ESCAPE '\\'"));
        }
        assert!(data_sql.contains("ORDER BY display_name ASC NULLS LAST, external_id ASC LIMIT $7 OFFSET $8"));
    }

    #[tokio::test]
    async fn pg_only_constructor_reports_no_clickhouse() {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://127.0.0.1:5432/nanosiem")
            .expect("lazy pool");
        let repo = IdentityRepository::new_with_encryption(
            pool,
            EncryptionService::new(&[7u8; 32]),
        );
        assert!(!repo.has_clickhouse());
        assert!(repo.ch().is_err());
    }
}
