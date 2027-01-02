// SPDX-License-Identifier: AGPL-3.0-or-later

//! GDPR Anonymization Service
//!
//! Executes PII anonymization across ClickHouse and PostgreSQL tables.
//! Uses SHA256(salt || lower(value)) for deterministic, irreversible hashing.
//! This matches ClickHouse's `lower(hex(SHA256(concat(salt, lower(value))))` and
//! PostgreSQL's `encode(digest(salt || lower(value), 'sha256'), 'hex')`.

use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tracing::{error, info, warn};
use uuid::Uuid;

use super::subject_fit::{
    build_gdpr_token_boundary_regex, build_possible_match_regex, json_text_sql, SubjectFit, SubjectMatcher,
};
use super::{
    AnonymizationError, AnonymizationPreview, AnonymizationRequest, AnonymizationStatus,
    ErasureScope, IdentifierType,
};
use std::sync::{Arc, RwLock};

use chrono::{Duration, Utc};

use crate::auth::ScopeSet;
use crate::db::dual_pool::{on_cluster_clause, TableNames};
use crate::db::DualPool;
use crate::schema::{SchemaId, SchemaProfile};
use crate::search::external_executor::{
    global_gdpr_redaction_cache, install_gdpr_redaction_pool,
    normalize_gdpr_tenant_id, resolve_default_gdpr_tenant_id, with_gdpr_tenant,
    GdprRedactionCache, GdprTombstone,
};
use crate::search::{SearchRequest, SearchService, TimeRangeInput};

/// Process-wide default [`SearchService`] for legacy callers that construct
/// [`AnonymizationService::new`] without explicitly chaining
/// [`AnonymizationService::with_search_service`].
static DEFAULT_SEARCH_SERVICE: RwLock<Option<SearchService>> = RwLock::new(None);

/// Service for GDPR data subject anonymization
#[derive(Clone)]
pub struct AnonymizationService {
    pool: PgPool,
    dual_pool: DualPool,
    table_names: TableNames,
    /// Active schema profile (NAN-1259). Under OCSF, subject data lives in
    /// `ocsf_logs` and PII is inside the `event` JSON (the promoted columns are
    /// MATERIALIZED, hence not directly updatable) — so erasure rewrites `event`
    /// and the promoted columns re-derive. UDM path is byte-identical.
    profile: Arc<dyn SchemaProfile>,
    /// Optional [`SearchService`] (backed by `NanoOcsfCoreSearchExecutor` in
    /// nanostore mode) so GDPR estimation never touches dead `http://127.0.0.1:1`
    /// ClickHouse placeholders (`NEW-P1-9d`).
    search_service: Option<SearchService>,
    /// Authoritative tenant scope for GDPR estimation, DSAR export, and Art. 17
    /// tombstone erasure (`NAN-6063` / `W10-P1-3b`). When unset, falls back to
    /// `NANO_TENANT_ID` -> `NANO_ORG_ID` -> `"default"`.
    tenant_id: Option<String>,
    /// Whether `tenant_id` comes from a tenant claim of the caller.
    tenant_claimed: bool,
    /// Read-time redaction cache updated immediately after a tombstone commits
    /// durably in PostgreSQL.
    redaction_cache: Arc<GdprRedactionCache>,
}

impl AnonymizationService {
    pub fn new(pool: PgPool, dual_pool: DualPool) -> Self {
        let table_names = dual_pool.table_names();
        let profile = crate::schema::active_profile_from_env()
            .unwrap_or_else(|_| Arc::new(crate::schema::UdmProfile::new()));
        let search_service = DEFAULT_SEARCH_SERVICE
            .read()
            .ok()
            .and_then(|guard| guard.clone());
        install_gdpr_redaction_pool(pool.clone());
        Self {
            pool,
            dual_pool,
            table_names,
            profile,
            search_service,
            tenant_id: None,
            tenant_claimed: false,
            redaction_cache: Arc::clone(global_gdpr_redaction_cache()),
        }
    }

    /// Install a process-wide default [`SearchService`] so handlers calling
    /// [`Self::new`] automatically route through `NanoOcsfCoreSearchExecutor`
    /// in nanostore mode.
    pub fn install_default_search_service(search_service: SearchService) {
        if let Ok(mut guard) = DEFAULT_SEARCH_SERVICE.write() {
            *guard = Some(search_service);
        }
    }

    /// Attach an explicit [`SearchService`] to this instance.
    pub fn with_search_service(mut self, search_service: SearchService) -> Self {
        self.search_service = Some(search_service);
        self
    }

    /// Scope this service instance to an explicit `tenant_id`.
    pub fn with_tenant_id(mut self, tenant_id: impl Into<String>) -> Self {
        self.tenant_id = Some(normalize_gdpr_tenant_id(&tenant_id.into()));
        self
    }

    /// Say whether the tenant of this service comes from a tenant claim of the
    /// caller. Without one, the caller acts for the deployment itself.
    pub fn with_tenant_claimed(mut self, claimed: bool) -> Self {
        self.tenant_claimed = claimed;
        self
    }

    /// What this service instance may erase.
    pub async fn erasure_scope(&self) -> Result<ErasureScope, AnonymizationError> {
        self.erasure_scope_for(&self.effective_tenant_id()).await
    }

    async fn erasure_scope_for(&self, tenant_id: &str) -> Result<ErasureScope, AnonymizationError> {
        let deployment = super::deployment_tenant_names();
        if !deployment.contains(&normalize_gdpr_tenant_id(tenant_id)) {
            return Ok(ErasureScope::new(tenant_id, self.tenant_claimed, &deployment, true));
        }
        let other_tenants = other_tenants_exist(&self.pool, &deployment).await;
        Ok(ErasureScope::new(tenant_id, self.tenant_claimed, &deployment, other_tenants))
    }

    /// Attach a custom [`GdprRedactionCache`] (primarily for isolated tests).
    pub fn with_redaction_cache(mut self, cache: Arc<GdprRedactionCache>) -> Self {
        self.redaction_cache = cache;
        self
    }

    /// Resolve the authoritative tenant scope for this service instance.
    pub fn effective_tenant_id(&self) -> String {
        self.tenant_id
            .clone()
            .unwrap_or_else(resolve_default_gdpr_tenant_id)
    }

    fn effective_search_service(&self) -> Option<SearchService> {
        self.search_service.clone().or_else(|| {
            DEFAULT_SEARCH_SERVICE
                .read()
                .ok()
                .and_then(|guard| guard.clone())
        })
    }

    /// Whether GDPR queries/execution should run in `nanostore` mode (zero
    /// ClickHouse calls) rather than ClickHouse mode.
    pub fn is_nanostore_mode(&self) -> bool {
        self.effective_search_service()
            .as_ref()
            .is_some_and(SearchService::has_external_executor)
            || std::env::var("NANO_OCSF_DATA_DIR")
                .ok()
                .is_some_and(|dir| !dir.trim().is_empty())
    }

    /// The active ingested-events table key ("ocsf_logs" under OCSF, else "logs").
    fn logs_key(&self) -> &'static str {
        crate::schema::active_logs_table()
    }

    /// Quote a column for the anonymization SQL: dotted OCSF columns
    /// (`user.name`) get double-quoted (else CH reads them as `table.column`);
    /// the UDM `user` reserved word keeps its backticks; everything else is bare
    /// — so UDM output is byte-identical.
    fn quote_anon_col(col: &str) -> String {
        if col.contains('.') {
            crate::sql_hygiene::quote_identifier_always(col)
        } else if col == "user" {
            "`user`".to_string()
        } else {
            col.to_string()
        }
    }

    /// Build the salted-hash WHERE match (`... = '<hash>' OR ...`) over a set of
    /// identity columns. Mirrors the per-column check used in the UDM mutations.
    fn build_hash_match_where(columns: &[&str], salt_escaped: &str, anon_hash: &str) -> String {
        columns
            .iter()
            .map(|col| {
                let q = Self::quote_anon_col(col);
                format!("lower(hex(SHA256(concat('{salt_escaped}', lower({q}))))) = '{anon_hash}'")
            })
            .collect::<Vec<_>>()
            .join(" OR ")
    }

    /// Compute SHA256(salt || lower(value)) — matches ClickHouse and PostgreSQL
    fn salted_hash(value: &str, salt: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(salt.as_bytes());
        hasher.update(value.to_lowercase().as_bytes());
        hex::encode(hasher.finalize())
    }

    /// Load the GDPR anonymization salt from system_settings
    async fn load_salt(&self) -> Result<String, AnonymizationError> {
        let row: Option<(Option<String>,)> = sqlx::query_as(
            "SELECT gdpr_anonymization_salt FROM system_settings WHERE id = 'default'",
        )
        .fetch_optional(&self.pool)
        .await?;

        match row {
            Some((Some(salt),)) if !salt.is_empty() => Ok(salt),
            _ => Err(AnonymizationError::SaltNotConfigured),
        }
    }

    /// Get the ClickHouse client for read-only queries (estimates)
    fn clickhouse(&self) -> &clickhouse::Client {
        self.dual_pool.clickhouse()
    }

    /// Get the ClickHouse admin client for DDL operations (ALTER TABLE UPDATE/DELETE)
    fn clickhouse_admin(&self) -> &clickhouse::Client {
        self.dual_pool.clickhouse_admin()
    }

    /// Verify the durable PostgreSQL `gdpr_erasure_tombstones` table exists
    /// (`migrations/postgres/410_gdpr_erasure_tombstones.sql`).
    ///
    /// Performs a lock-free `to_regclass` probe first so migrated production
    /// databases running under least-privilege roles never execute runtime DDL
    /// or acquire `ACCESS EXCLUSIVE` locks. Falls back to idempotent
    /// `CREATE TABLE IF NOT EXISTS` only when the table does not yet exist
    /// (for example in an ad-hoc unmigrated test database).
    async fn ensure_tombstones_table(&self) -> Result<(), AnonymizationError> {
        ensure_gdpr_tombstones_table_on_pool(&self.pool).await
    }

    /// Mask a plaintext subject identifier for structured log output so raw PII
    /// is never written to application logs.
    fn mask_subject_for_log(subject_identifier: &str, subject_hash: &str) -> String {
        let trimmed_hash = subject_hash.trim();
        if !trimmed_hash.is_empty() {
            let prefix: String = trimmed_hash.chars().take(12).collect();
            return format!("sha256:{prefix}...");
        }
        let trimmed = subject_identifier.trim();
        if trimmed.is_empty() {
            return "[EMPTY]".to_string();
        }
        let mut hasher = Sha256::new();
        hasher.update(trimmed.to_lowercase().as_bytes());
        let digest = hex::encode(hasher.finalize());
        format!("sha256:{}...", &digest[..12])
    }

    /// Scrub any plaintext occurrence of `subject_identifier` (case-insensitive)
    /// from an error message before logging or persisting `error_message`.
    fn scrub_subject_from_error(msg: &str, subject_identifier: &str) -> String {
        let needle = subject_identifier.trim();
        if needle.is_empty() || msg.is_empty() {
            return msg.to_string();
        }
        let lower_msg = msg.to_ascii_lowercase();
        let lower_needle = needle.to_ascii_lowercase();
        if !lower_msg.contains(&lower_needle) {
            return msg.to_string();
        }
        let mut out = String::with_capacity(msg.len());
        let mut search_from = 0usize;
        while let Some(rel) = lower_msg[search_from..].find(&lower_needle) {
            let abs = search_from + rel;
            out.push_str(&msg[search_from..abs]);
            out.push_str("[REDACTED:GDPR]");
            search_from = abs + lower_needle.len();
        }
        out.push_str(&msg[search_from..]);
        out
    }

    /// Submit a new anonymization request under this service's effective tenant.
    pub async fn submit_request(
        &self,
        user_id: Uuid,
        identifier_type: IdentifierType,
        identifier_value: &str,
        justification: Option<&str>,
    ) -> Result<AnonymizationPreview, AnonymizationError> {
        let tenant_id = self.effective_tenant_id();
        self.submit_request_for_tenant(
            &tenant_id,
            user_id,
            identifier_type,
            identifier_value,
            justification,
        )
        .await
    }

    /// Submit a new anonymization request strictly scoped to `tenant_id`.
    ///
    /// Computes the salted hash, estimates affected row counts strictly within
    /// `tenant_id`, creates a pending job record, and (in `nanostore` mode)
    /// stages an inactive (`active = FALSE`) tombstone so execution can durably
    /// activate tenant-scoped read-time PII redaction across any API replica.
    pub async fn submit_request_for_tenant(
        &self,
        tenant_id: &str,
        user_id: Uuid,
        identifier_type: IdentifierType,
        identifier_value: &str,
        justification: Option<&str>,
    ) -> Result<AnonymizationPreview, AnonymizationError> {
        let scope = self.erasure_scope_for(tenant_id).await?;
        let tenant = scope.tenant().to_string();
        let trimmed = identifier_value.trim();
        if trimmed.is_empty() {
            return Err(AnonymizationError::InvalidIdentifier(
                "Identifier cannot be empty".into(),
            ));
        }
        let standard = Self::standard_identifier(identifier_type, trimmed)?;
        let trimmed = standard.as_str();

        let salt = self.load_salt().await?;
        self.redaction_cache.set_salt(salt.clone());
        let identifier_hash = Self::salted_hash(trimmed, &salt);
        let nanostore_mode = self.is_nanostore_mode();

        // Estimate affected rows per table. In nanostore mode route log and
        // cloud activity estimates through SearchService strictly scoped to
        // `tenant` instead of querying dead 127.0.0.1:1 or leaking cross-tenant.
        let (
            logs_affected,
            identity_obs_affected,
            cloud_activity_affected,
            user_registry_affected,
            mut limitations,
        ) = if nanostore_mode {
            let mut total_logs = 0i64;
            let mut cloud = 0i64;
            let mut at_most = false;
            let mut unclear = 0i64;
            let mut whole_reads_left = MAX_WHOLE_EVENT_READS;
            for name in scope.names() {
                let count = self
                    .count_subject_events(name, identifier_type, trimmed, &mut whole_reads_left)
                    .await?;
                total_logs = total_logs.saturating_add(count.total);
                cloud = cloud.saturating_add(count.cloud);
                at_most |= count.at_most;
                unclear = unclear.saturating_add(count.unclear);
            }
            let (logs, cloud) = Self::split_nanostore_log_and_cloud_counts(total_logs, cloud);
            let user_reg = self
                .estimate_pg_user_registry(&scope, identifier_type, trimmed)
                .await?;
            let count_note = at_most.then(|| {
                "The event count is an upper limit: it includes events that only mention a longer name or address with this one in it. Those are not erased".to_string()
            });
            let unclear_note = (unclear > 0).then(|| {
                format!("Will not be erased: {unclear} event(s) with a longer name or an encoded text that has this one in it. It could be another person. The event IDs are in the server log")
            });
            (
                logs,
                0,
                cloud,
                user_reg,
                count_note.into_iter().chain(unclear_note).chain([
                    "Process GUIDs are derived from host+pid, not user data — unaffected".into(),
                    "nanostore segments are immutable; execution activates a durable tenant-scoped GDPR erasure tombstone for immediate read-time PII redaction ([REDACTED:GDPR]) and queues background physical segment rewrite, after which the tombstone identifier is scrubbed".into(),
                ]).collect(),
            )
        } else {
            let ch = self.clickhouse();
            let logs = self.estimate_logs(ch, identifier_type, trimmed).await?;
            let identity_obs = self
                .estimate_identity_observations(ch, identifier_type, trimmed)
                .await?;
            let cloud = self
                .estimate_cloud_activity(ch, identifier_type, trimmed)
                .await?;
            let user_reg = self
                .estimate_user_registry(identifier_type, trimmed)
                .await?;
            (
                logs,
                identity_obs,
                cloud,
                user_reg,
                vec![
                    "Process GUIDs are derived from host+pid, not user data — unaffected".into(),
                ],
            )
        };

        if nanostore_mode && scope.owns_deployment_data() {
            limitations.push("PostgreSQL user_registry entries are anonymized directly".into());
        }
        let left = BaselineErasure {
            packets_without_owner: case_packets_without_owner(&self.pool, &scope, trimmed, &salt, &identifier_hash)
                .await?
                .len(),
            findings_without_owner: findings_without_owner(&self.pool, &scope, trimmed).await?.len(),
            ..BaselineErasure::default()
        };
        limitations.extend(ErasureGaps::new(&scope, identifier_type, nanostore_mode, left).notes());

        // Insert pending job
        let request_id: (Uuid,) = sqlx::query_as(
            r#"
            INSERT INTO gdpr_anonymization_requests
                (identifier_type, identifier_hash, status, logs_affected,
                 identity_observations_affected, cloud_activity_affected,
                 user_registry_affected, justification, requested_by)
            VALUES ($1, $2, 'pending', $3, $4, $5, $6, $7, $8)
            RETURNING id
            "#,
        )
        .bind(identifier_type.to_string())
        .bind(&identifier_hash)
        .bind(logs_affected)
        .bind(identity_obs_affected)
        .bind(cloud_activity_affected)
        .bind(user_registry_affected)
        .bind(justification)
        .bind(user_id)
        .fetch_one(&self.pool)
        .await?;

        if nanostore_mode {
            self.ensure_tombstones_table().await?;
            let tombstone_id = Uuid::now_v7();
            sqlx::query(
                r#"
                INSERT INTO gdpr_erasure_tombstones
                    (id, tenant_id, subject_identifier, subject_type, request_id, subject_hash, active)
                VALUES ($1, $2, $3, $4, $5, $6, FALSE)
                ON CONFLICT (request_id, tenant_id) DO UPDATE SET
                    subject_identifier = EXCLUDED.subject_identifier,
                    subject_hash = EXCLUDED.subject_hash,
                    subject_type = EXCLUDED.subject_type
                "#,
            )
            .bind(tombstone_id)
            .bind(&tenant)
            .bind(trimmed)
            .bind(identifier_type.to_string())
            .bind(request_id.0)
            .bind(&identifier_hash)
            .execute(&self.pool)
            .await?;
        }

        info!(
            request_id = %request_id.0,
            tenant_id = %tenant,
            identifier_type = %identifier_type,
            subject_masked = %Self::mask_subject_for_log(trimmed, &identifier_hash),
            logs_affected,
            nanostore_mode,
            "GDPR anonymization request submitted"
        );

        Ok(AnonymizationPreview {
            request_id: request_id.0,
            identifier_type,
            status: AnonymizationStatus::Pending,
            estimated_logs: logs_affected,
            estimated_identity_observations: identity_obs_affected,
            estimated_cloud_activity: cloud_activity_affected,
            estimated_user_registry: user_registry_affected,
            limitations,
        })
    }

    /// Execute a pending anonymization request under this service's effective tenant.
    pub async fn execute_request(
        &self,
        request_id: Uuid,
    ) -> Result<AnonymizationRequest, AnonymizationError> {
        let tenant_id = self.effective_tenant_id();
        self.execute_request_for_tenant(&tenant_id, request_id).await
    }

    /// Execute a pending anonymization request strictly scoped to `tenant_id`.
    ///
    /// In `nanostore` mode: durably persists and activates the tenant-scoped
    /// erasure tombstone in `gdpr_erasure_tombstones`, verifies it is active
    /// inside PostgreSQL, records redaction mode + matched count in metadata,
    /// and updates/invalidates the read-time redaction cache ONLY AFTER commit.
    /// Any DB persistence failure transitions the request to `'failed'` and
    /// NEVER marks `'completed'`.
    pub async fn execute_request_for_tenant(
        &self,
        tenant_id: &str,
        request_id: Uuid,
    ) -> Result<AnonymizationRequest, AnonymizationError> {
        let scope = self.erasure_scope_for(tenant_id).await?;
        let salt = self.load_salt().await?;
        self.redaction_cache.set_salt(salt.clone());

        // In nanostore mode, verify tenant ownership before transitioning
        // pending -> running so a cross-tenant caller cannot mutate another
        // tenant's request row.
        if self.is_nanostore_mode() {
            self.ensure_tombstones_table().await?;
            let store = PgNanostoreErasureStore { pool: &self.pool };
            if let Some(staged) = store.find_staged_tombstone_any_tenant(request_id).await? {
                if !scope.covers(&staged.tenant_id) {
                    return Err(AnonymizationError::InvalidIdentifier(
                        "Cross-tenant GDPR erasure execution denied".to_string(),
                    ));
                }
            }
        }

        // Atomically claim the request — only one caller can transition pending → running
        let claimed: Option<(Uuid,)> = sqlx::query_as(
            "UPDATE gdpr_anonymization_requests \
             SET status = 'running', started_at = NOW() \
             WHERE id = $1 AND status = 'pending' \
             RETURNING id",
        )
        .bind(request_id)
        .fetch_optional(&self.pool)
        .await?;

        if claimed.is_none() {
            // Either not found or not pending — check which
            let _exists = self.get_request(request_id).await?;
            return Err(AnonymizationError::NotPending);
        }

        let request = self.get_request(request_id).await?;

        let anon_value = &request.identifier_hash;
        let mut mutation_ids: Vec<String> = Vec::new();
        let mut note: Option<String> = None;

        if self.is_nanostore_mode() {
            let store = PgNanostoreErasureStore { pool: &self.pool };
            return self
                .execute_nanostore_erasure_with_store(
                    &store,
                    &scope,
                    &request,
                    &salt,
                    None,
                )
                .await;
        }

        let ch = self.clickhouse_admin();

        // Execute mutations based on identifier type
        let result = match request.identifier_type {
            IdentifierType::Username | IdentifierType::Email => {
                self.anonymize_user_fields(
                    ch,
                    request.identifier_type,
                    &salt,
                    anon_value,
                    &mut mutation_ids,
                )
                .await
            }
            IdentifierType::Ip => {
                self.anonymize_ip_fields(ch, &salt, anon_value, &mut mutation_ids)
                    .await
            }
        };

        // Also anonymize the user_registry directory feed if applicable
        // (NAN-1117: moved PG -> ClickHouse) and erase any Postgres baseline
        // episodes/rulings/trips belonging to this erased subject.
        if result.is_ok() {
            if let Err(e) = self
                .anonymize_user_registry(ch, &salt, &request, &mut mutation_ids)
                .await
            {
                warn!(error = %e, "Failed to anonymize user_registry (non-fatal)");
            }
            match erase_pg_baselines_on_pool(&self.pool, &scope, "", &salt, anon_value).await {
                Ok(outcome) => {
                    if outcome.erased > 0 {
                        mutation_ids.push(format!("pg_baseline_episodes:{}", outcome.erased));
                    }
                    let gaps = ErasureGaps::new(
                        &scope,
                        request.identifier_type,
                        false,
                        outcome,
                    );
                    mutation_ids.extend(gaps.markers());
                    note = gaps.note();
                }
                Err(e) => {
                    warn!(error = %e, "Failed to erase Postgres baseline tables for GDPR subject (non-fatal in ClickHouse mode)");
                }
            }
        }

        match result {
            Ok(()) => {
                sqlx::query(
                    r#"
                    UPDATE gdpr_anonymization_requests
                    SET status = 'completed', completed_at = NOW(), mutation_ids = $2,
                        error_message = $3
                    WHERE id = $1
                    "#,
                )
                .bind(request_id)
                .bind(serde_json::json!(mutation_ids))
                .bind(note.as_deref())
                .execute(&self.pool)
                .await?;

                info!(request_id = %request_id, mutations = ?mutation_ids, "GDPR anonymization completed");
                self.get_request(request_id).await
            }
            Err(e) => {
                // ClickHouse mutation errors can quote the values they touched.
                let err_msg = crate::db::pg_text::pg_safe_error_text(&e.to_string());
                error!(request_id = %request_id, error = %err_msg, "GDPR anonymization failed");

                sqlx::query(
                    r#"
                    UPDATE gdpr_anonymization_requests
                    SET status = 'failed', error_message = $2, mutation_ids = $3
                    WHERE id = $1
                    "#,
                )
                .bind(request_id)
                .bind(&err_msg)
                .bind(serde_json::json!(mutation_ids))
                .execute(&self.pool)
                .await?;

                Err(e)
            }
        }
    }

    /// Get a single anonymization request by ID
    pub async fn get_request(&self, id: Uuid) -> Result<AnonymizationRequest, AnonymizationError> {
        let row = sqlx::query_as::<_, AnonymizationRow>(
            r#"
            SELECT id, identifier_type, identifier_hash, status,
                   logs_affected, identity_observations_affected,
                   cloud_activity_affected, user_registry_affected,
                   mutation_ids, justification, error_message,
                   requested_by, created_at, started_at, completed_at
            FROM gdpr_anonymization_requests
            WHERE id = $1
            "#,
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(AnonymizationError::NotFound(id))?;

        Ok(row.into())
    }

    /// List anonymization requests with pagination
    pub async fn list_requests(
        &self,
        limit: i64,
        offset: i64,
    ) -> Result<(Vec<AnonymizationRequest>, i64), AnonymizationError> {
        let total: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM gdpr_anonymization_requests")
            .fetch_one(&self.pool)
            .await?;

        let rows = sqlx::query_as::<_, AnonymizationRow>(
            r#"
            SELECT id, identifier_type, identifier_hash, status,
                   logs_affected, identity_observations_affected,
                   cloud_activity_affected, user_registry_affected,
                   mutation_ids, justification, error_message,
                   requested_by, created_at, started_at, completed_at
            FROM gdpr_anonymization_requests
            ORDER BY created_at DESC
            LIMIT $1 OFFSET $2
            "#,
        )
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;

        Ok((rows.into_iter().map(Into::into).collect(), total.0))
    }

    // =========================================================================
    // Input validation
    // =========================================================================

    /// `value`, checked, in the one spelling that every store searches for. nano-spool gets only a
    /// hash of the decoded subject, so a spelling that decoding changes would be another subject
    /// there than in the preview and in PostgreSQL.
    fn standard_identifier(id_type: IdentifierType, value: &str) -> Result<String, AnonymizationError> {
        let value = value.trim();
        Self::validate_identifier(id_type, value)?;
        if id_type == IdentifierType::Ip {
            return Ok(value.parse::<std::net::Ipv6Addr>().map_or_else(|_| value.to_string(), |ip| ip.to_string()));
        }
        let encoded = value
            .as_bytes()
            .windows(3)
            .any(|w| w[0] == b'%' && w[1].is_ascii_hexdigit() && w[2].is_ascii_hexdigit());
        if encoded || value.contains("  ") {
            return Err(AnonymizationError::InvalidIdentifier(
                "Write the name without URL encoding (such as %20) and without two spaces in a row".into(),
            ));
        }
        Ok(value.to_string())
    }

    /// Validate identifier value to prevent SQL injection in ClickHouse queries.
    /// Since estimation queries use string interpolation (ClickHouse client
    /// limitations), we enforce strict character whitelists per identifier type.
    fn validate_identifier(id_type: IdentifierType, value: &str) -> Result<(), AnonymizationError> {
        if value.len() > super::subject_text::MAX_SUBJECT_LEN {
            return Err(AnonymizationError::InvalidIdentifier(format!(
                "Identifier is longer than {} characters",
                super::subject_text::MAX_SUBJECT_LEN
            )));
        }
        let valid = match id_type {
            IdentifierType::Ip => {
                // IPv4 or IPv6 characters only
                value
                    .chars()
                    .all(|c| c.is_ascii_hexdigit() || c == '.' || c == ':')
            }
            IdentifierType::Email => {
                // RFC 5322 email local-part + domain characters (including `$ ^ { } |`
                // now that ClickHouse RE2 escaping protects free-text regex matching), while
                // strictly rejecting nPL glob wildcards (`*`, `?` — which `adapter.rs` turns
                // into wildcard globs on NanoStore), quotes, backslashes, control chars,
                // whitespace, angle brackets, parentheses, brackets, and SQL delimiters.
                value.chars().all(|c| {
                    c.is_ascii_alphanumeric()
                        || matches!(
                            c,
                            '@' | '.'
                                | '+'
                                | '-'
                                | '_'
                                | '!'
                                | '#'
                                | '$'
                                | '%'
                                | '&'
                                | '/'
                                | '='
                                | '^'
                                | '{'
                                | '|'
                                | '}'
                                | '~'
                        )
                })
            }
            IdentifierType::Username => {
                // Alphanumeric + common username characters — no quotes or SQL metacharacters
                value.chars().all(|c| {
                    c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '@' | '+' | ' ')
                })
            }
        };

        if !valid {
            return Err(AnonymizationError::InvalidIdentifier(format!(
                "Identifier contains invalid characters for type {}",
                id_type
            )));
        }
        Ok(())
    }

    /// Escape a value for safe interpolation in a ClickHouse single-quoted string.
    /// Escapes backslashes and single quotes.
    fn escape_ch_string(value: &str) -> String {
        crate::sql_hygiene::escape_sql_string(value)
    }

    /// Escape a value for safe interpolation in a double-quoted nPL string.
    fn escape_npl_string(value: &str) -> String {
        value.replace('\\', "\\\\").replace('"', "\\\"")
    }

    /// Split nanostore total matching log count and `class_uid=6003` cloud count
    /// into disjoint `(non_cloud_logs, cloud_logs)` buckets so downstream sums
    /// never double-count cloud activity events.
    fn split_nanostore_log_and_cloud_counts(total_logs: i64, cloud_logs: i64) -> (i64, i64) {
        let total = total_logs.max(0);
        let cloud = cloud_logs.max(0);
        (total.saturating_sub(cloud).max(0), cloud)
    }

    /// nPL search for every event that has the subject anywhere in it, as the erasure does.
    ///
    /// It names no tenant. The search reads only segments of the tenant bound with
    /// `with_gdpr_tenant`, and that is also how the erasure picks its events. Many events have no
    /// `tenant_id` field, so a filter on it hides them (NAN-6332).
    fn nanostore_subject_query(matcher: &SubjectMatcher) -> String {
        let quoted = |piece: &String| format!("\"{}\"", Self::escape_npl_string(piece));
        let alternatives: Vec<String> = matcher
            .search_pieces()
            .iter()
            .map(|pieces| format!("({})", pieces.iter().map(quoted).collect::<Vec<_>>().join(" AND ")))
            .collect();
        format!("({})", alternatives.join(" OR "))
    }

    /// The events of `tenant` that an erasure of `value` selects, at most `limit`. The search
    /// finds candidates, and [`SubjectMatcher`] keeps those that certainly name the subject.
    ///
    /// A search row leaves out large and nested vendor fields, so a row that does not show the
    /// subject is checked again on the whole stored event. An export returns whole events only.
    async fn nanostore_subject_events(
        &self,
        tenant: &str,
        value: &str,
        scope: &ScopeSet,
        limit: usize,
        mut purpose: SubjectSearch<'_>,
    ) -> Result<SubjectEvents, AnonymizationError> {
        use futures::StreamExt;

        let matcher = SubjectMatcher::new(value)
            .map_err(|e| AnonymizationError::InvalidIdentifier(format!("cannot search for it: {e}")))?;
        let query = Self::nanostore_subject_query(&matcher);
        let mut found = SubjectEvents { events: Vec::new(), unclear_ids: Vec::new(), complete: true };
        let matcher = &matcher;
        // The erasure also reads the deviations, which a search of `logs` leaves out.
        for dataset in ["logs", "deviations"] {
            let mut offset = 0usize;
            loop {
                let is_preview = matches!(purpose, SubjectSearch::Preview { .. });
                let rows = if is_preview && offset == 0 { FIRST_PREVIEW_PAGE_ROWS } else { SUBJECT_PAGE_ROWS };
                let resp = self
                    .nanostore_search(tenant, &query, dataset, rows, offset, scope)
                    .await?;
                if is_preview && resp.total_count >= MAX_SUBJECT_CANDIDATES as u64 {
                    found.complete = false;
                    return Ok(found);
                }
                let page = resp.results.len();
                offset += page;
                let rows: Vec<(bool, serde_json::Value)> =
                    resp.results
                        .into_iter()
                        .map(|row| (matcher.json_fit(&row) == SubjectFit::Sure, row))
                        .collect();
                if let SubjectSearch::Preview { whole_reads_left } = &mut purpose {
                    let needed = rows.iter().filter(|(shown, _)| !shown).count();
                    let Some(left) = whole_reads_left.checked_sub(needed) else {
                        found.complete = false;
                        return Ok(found);
                    };
                    **whole_reads_left = left;
                }
                // `buffered` keeps the order of the search.
                let mut checked = futures::stream::iter(rows.into_iter().map(|(shown, row)| async move {
                    if shown && is_preview {
                        return Ok((SubjectFit::Sure, row));
                    }
                    let whole = self.nanostore_whole_event(tenant, &row, scope).await?;
                    let fit = match &whole {
                        _ if shown => SubjectFit::Sure,
                        Some(event) => matcher.json_fit(event),
                        // The search found something in it that nobody can look at now.
                        None => SubjectFit::Unclear,
                    };
                    Ok::<_, AnonymizationError>((fit, whole.unwrap_or(row)))
                }))
                .buffered(WHOLE_EVENT_READS_AT_ONCE);
                while let Some(event) = checked.next().await {
                    match event? {
                        (SubjectFit::Sure, _) if found.events.len() == limit => {
                            found.complete = false;
                            return Ok(found);
                        }
                        (SubjectFit::Sure, event) => found.events.push(event),
                        (SubjectFit::Unclear, event) => found
                            .unclear_ids
                            .push(event["id"].as_str().unwrap_or_default().to_string()),
                        (SubjectFit::Other, _) => {}
                    }
                }
                if page == 0 || (offset as u64 >= resp.total_count && !resp.truncated) {
                    break;
                }
                if is_preview && offset >= MAX_SUBJECT_CANDIDATES {
                    found.complete = false;
                    return Ok(found);
                }
            }
        }
        Ok(found)
    }

    /// The event of the search row `row` with every stored field.
    async fn nanostore_whole_event(
        &self,
        tenant: &str,
        row: &serde_json::Value,
        scope: &ScopeSet,
    ) -> Result<Option<serde_json::Value>, AnonymizationError> {
        let Some(svc) = self.effective_search_service() else {
            return Ok(None);
        };
        let Some(id) = row.get("id").and_then(serde_json::Value::as_str) else {
            return Ok(None);
        };
        let event = with_gdpr_tenant(
            normalize_gdpr_tenant_id(tenant),
            svc.fetch_log_by_id(id, None, None, scope),
        )
        .await
        .map_err(|e| AnonymizationError::ClickHouse(format!("nanostore event: {e}")))?;
        Ok(event.map(|mut event| {
            if let Some(fields) = event.as_object_mut() {
                fields.entry("id").or_insert_with(|| id.into());
            }
            event
        }))
    }

    async fn nanostore_search(
        &self,
        tenant: &str,
        query: &str,
        dataset: &str,
        limit: usize,
        offset: usize,
        scope: &ScopeSet,
    ) -> Result<crate::search::SearchResponse, AnonymizationError> {
        let Some(svc) = self.effective_search_service() else {
            return Err(AnonymizationError::ClickHouse(
                "nanostore SearchService is not wired for GDPR requests".to_string(),
            ));
        };
        if !svc.has_external_executor() {
            return Err(AnonymizationError::ClickHouse(
                "nanostore external search executor is not attached to SearchService".to_string(),
            ));
        }
        let now = Utc::now();
        let req = SearchRequest {
            query: query.to_string(),
            // The erasure has no time limit: it also takes events with a wrong clock.
            time_range: TimeRangeInput::new(
                chrono::DateTime::UNIX_EPOCH,
                now + Duration::days(3650),
            ),
            limit: Some(limit),
            offset: Some(offset),
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: None,
            dataset: Some(dataset.to_string()),
            deep_scan: None,
        };
        with_gdpr_tenant(normalize_gdpr_tenant_id(tenant), svc.search(req, scope))
            .await
            .map_err(|e| AnonymizationError::ClickHouse(format!("nanostore search: {e}")))
    }

    async fn nanostore_count_for_tenant(
        &self,
        tenant: &str,
        query: &str,
        dataset: &str,
    ) -> Result<i64, AnonymizationError> {
        let resp = self
            .nanostore_search(tenant, query, dataset, 1, 0, &ScopeSet::unrestricted())
            .await?;
        if let Some(first) = resp.results.first().and_then(serde_json::Value::as_object) {
            for key in ["count", "count()", "cnt", "total"] {
                if let Some(val) = first.get(key) {
                    if let Some(n) = val.as_i64() {
                        return Ok(n.max(0));
                    }
                    if let Some(n) = val.as_u64() {
                        return Ok(i64::try_from(n).unwrap_or(i64::MAX));
                    }
                    if let Some(n) = val.as_f64() {
                        if n.is_finite() {
                            return Ok(n.max(0.0) as i64);
                        }
                    }
                }
            }
            for val in first.values() {
                if let Some(n) = val.as_i64() {
                    return Ok(n.max(0));
                }
                if let Some(n) = val.as_u64() {
                    return Ok(i64::try_from(n).unwrap_or(i64::MAX));
                }
            }
        }
        Ok(i64::try_from(resp.total_count).unwrap_or(0))
    }

    /// How many events of `tenant_id` an erasure of `value` selects.
    ///
    /// For a subject in very many events it does not read them all, and the numbers are the
    /// candidates of the search: an upper limit, marked with `at_most`.
    pub async fn count_subject_events_for_tenant(
        &self,
        tenant_id: &str,
        id_type: IdentifierType,
        value: &str,
    ) -> Result<SubjectEventCount, AnonymizationError> {
        self.count_subject_events(tenant_id, id_type, value, &mut { MAX_WHOLE_EVENT_READS }).await
    }

    /// [`Self::count_subject_events_for_tenant`] that takes its reads of whole events from
    /// `whole_reads_left`, so that the names of one tenant share one limit.
    async fn count_subject_events(
        &self,
        tenant_id: &str,
        id_type: IdentifierType,
        value: &str,
        whole_reads_left: &mut usize,
    ) -> Result<SubjectEventCount, AnonymizationError> {
        let has_cloud_count = !matches!(id_type, IdentifierType::Ip);
        let everything = ScopeSet::unrestricted();
        let found = self
            .nanostore_subject_events(tenant_id, value, &everything, usize::MAX, SubjectSearch::Preview { whole_reads_left })
            .await?;
        if found.complete {
            if !found.unclear_ids.is_empty() {
                warn!(event_ids = ?found.unclear_ids, "GDPR: these events may name the person, but it could be someone else; an erasure leaves them");
            }
            let is_cloud = |event: &&serde_json::Value| {
                event.get("class_uid").is_some_and(|c| c == 6003 || c == "6003")
            };
            return Ok(SubjectEventCount {
                total: i64::try_from(found.events.len()).unwrap_or(i64::MAX),
                cloud: if has_cloud_count {
                    i64::try_from(found.events.iter().filter(is_cloud).count()).unwrap_or(i64::MAX)
                } else {
                    0
                },
                unclear: i64::try_from(found.unclear_ids.len()).unwrap_or(i64::MAX),
                at_most: false,
            });
        }
        let matcher = SubjectMatcher::new(value)
            .map_err(|e| AnonymizationError::InvalidIdentifier(format!("cannot search for it: {e}")))?;
        let query = Self::nanostore_subject_query(&matcher);
        let mut total = 0i64;
        for dataset in ["logs", "deviations"] {
            total = total.saturating_add(
                self.nanostore_count_for_tenant(tenant_id, &format!("{query} | stats count"), dataset)
                    .await?,
            );
        }
        let cloud = if has_cloud_count {
            let query = format!("class_uid=6003 {query} | stats count");
            self.nanostore_count_for_tenant(tenant_id, &query, "logs").await?
        } else {
            0
        };
        Ok(SubjectEventCount { total, cloud, unclear: 0, at_most: true })
    }

    /// Export the events of `tenant_id` that an erasure of the subject selects (access request,
    /// GDPR Art. 15), at most `limit`.
    ///
    /// The search reads only segments of `tenant_id`, under every name that the preview and the
    /// erasure cover, so nothing of another tenant can come back.
    /// An event is not left out because it has no `tenant_id` field, or because a log source wrote
    /// its own value there: the erasure goes by the segment as well.
    pub async fn export_subject_data_for_tenant(
        &self,
        tenant_id: &str,
        identifier_type: IdentifierType,
        identifier_value: &str,
        scope: &ScopeSet,
        limit: usize,
    ) -> Result<Vec<serde_json::Value>, AnonymizationError> {
        let trimmed = identifier_value.trim();
        if trimmed.is_empty() {
            return Err(AnonymizationError::InvalidIdentifier(
                "Identifier cannot be empty".into(),
            ));
        }
        let subject = Self::standard_identifier(identifier_type, trimmed)?;
        let names = self.erasure_scope_for(tenant_id).await?;
        self.export_events(names.names(), &subject, scope, limit.clamp(1, 10_000)).await
    }

    /// At most `limit` events that an erasure of `subject` under the tenant names `names` selects.
    async fn export_events(
        &self,
        names: &[String],
        subject: &str,
        scope: &ScopeSet,
        limit: usize,
    ) -> Result<Vec<serde_json::Value>, AnonymizationError> {
        let mut events = Vec::new();
        for name in names {
            let left = limit - events.len();
            if left == 0 {
                break;
            }
            let found = self
                .nanostore_subject_events(name, subject, scope, left, SubjectSearch::Export)
                .await?;
            if !found.unclear_ids.is_empty() {
                warn!(event_ids = ?found.unclear_ids, "GDPR: these events may name the person, but it could be someone else; not in the export");
            }
            events.extend(found.events);
        }
        Ok(events)
    }

    /// Execute durable Art. 17 erasure for `nanostore` through `store`.
    ///
    /// Guarantees (`NAN-6063` / `W10-P1-3b`):
    /// - Refuses cross-tenant execution if a staged tombstone belongs to another tenant.
    /// - Persists and activates the tombstone in PostgreSQL and verifies `active = TRUE`
    ///   in the same transaction before transitioning `gdpr_anonymization_requests` to
    ///   `'completed'`.
    /// - Records `redaction_mode:read_time_tombstone`, `tenant_id`, and `matched_count`
    ///   in `mutation_ids` metadata.
    /// - Updates `self.redaction_cache` ONLY AFTER the durable PG commit succeeds.
    /// - On any DB error, marks the request `'failed'` and NEVER marks `'completed'`.
    async fn execute_nanostore_erasure_with_store(
        &self,
        store: &dyn NanostoreErasureStore,
        scope: &ErasureScope,
        request: &AnonymizationRequest,
        salt: &str,
        explicit_subject_identifier: Option<&str>,
    ) -> Result<AnonymizationRequest, AnonymizationError> {
        const NANOSTORE_GDPR_REDACTION_MODE: &str = "read_time_tombstone";

        let tenant = scope.tenant().to_string();
        let persist_result: Result<
            (AnonymizationRequest, Uuid, GdprTombstone, i64),
            AnonymizationError,
        > = async {
            store.ensure_tombstones_table().await?;
            let staged = store.find_staged_tombstone_any_tenant(request.id).await?;
            if let Some(ref existing) = staged {
                if !scope.covers(&existing.tenant_id) {
                    return Err(AnonymizationError::InvalidIdentifier(
                        "Cross-tenant GDPR erasure execution denied".to_string(),
                    ));
                }
            }

            let (tombstone_id, subject_identifier, subject_hash) = match staged {
                Some(existing) => {
                    let resolved_ident = if !existing.subject_identifier.trim().is_empty() {
                        existing.subject_identifier
                    } else {
                        explicit_subject_identifier
                            .map(str::trim)
                            .unwrap_or_default()
                            .to_string()
                    };
                    let resolved_hash = if existing.subject_hash.trim().is_empty() {
                        request.identifier_hash.clone()
                    } else {
                        existing.subject_hash
                    };
                    (existing.id, resolved_ident, resolved_hash)
                }
                None => (
                    Uuid::now_v7(),
                    explicit_subject_identifier
                        .map(str::trim)
                        .unwrap_or_default()
                        .to_string(),
                    request.identifier_hash.clone(),
                ),
            };

            let pg_user_registry_updated = store
                .anonymize_pg_user_registry(scope, salt, request)
                .await?;
            let baselines = store
                .erase_pg_baselines(scope, &subject_identifier, salt, &subject_hash)
                .await?;
            let gaps = ErasureGaps::new(
                scope,
                request.identifier_type,
                true,
                baselines,
            );

            let tombstone = GdprTombstone {
                tenant_id: tenant.clone(),
                subject_identifier,
                subject_type: request.identifier_type.to_string(),
                subject_hash: Some(subject_hash),
                request_id: request.id,
            };
            let matched_count = request
                .logs_affected
                .max(0)
                .saturating_add(request.cloud_activity_affected.max(0))
                .saturating_add(request.user_registry_affected.max(0));
            let mut mutation_entries = vec![
                serde_json::Value::String(format!("nanostore_gdpr_tombstone:{tombstone_id}")),
                serde_json::Value::String(format!("redaction_mode:{NANOSTORE_GDPR_REDACTION_MODE}")),
                serde_json::Value::String(format!("tenant_id:{tenant}")),
                serde_json::Value::String(format!("matched_count:{matched_count}")),
            ];
            if pg_user_registry_updated > 0 {
                mutation_entries.push(serde_json::Value::String(format!(
                    "pg_user_registry:{pg_user_registry_updated}"
                )));
            }
            if baselines.erased > 0 {
                mutation_entries.push(serde_json::Value::String(format!(
                    "pg_baseline_episodes:{}",
                    baselines.erased
                )));
            }
            mutation_entries.extend(gaps.markers().into_iter().map(serde_json::Value::String));
            let mutation_ids = serde_json::Value::Array(mutation_entries);

            let completed = store
                .persist_and_complete_erasure(
                    request,
                    scope,
                    tombstone_id,
                    &tombstone,
                    &mutation_ids,
                    gaps.note().as_deref(),
                )
                .await?;
            Ok((completed, tombstone_id, tombstone, matched_count))
        }
        .await;

        match persist_result {
            Ok((completed, tombstone_id, tombstone, matched_count)) => {
                // Activate in-process read-time redaction ONLY AFTER durable PG commit.
                let subject_masked = Self::mask_subject_for_log(
                    &tombstone.subject_identifier,
                    tombstone.subject_hash.as_deref().unwrap_or(&request.identifier_hash),
                );
                self.redaction_cache.set_salt(salt.to_string());
                for name in scope.names() {
                    self.redaction_cache.record_active_tombstone(GdprTombstone {
                        tenant_id: name.clone(),
                        ..tombstone.clone()
                    });
                }
                info!(
                    request_id = %request.id,
                    tenant_id = %tenant,
                    tombstone_id = %tombstone_id,
                    subject_masked = %subject_masked,
                    redaction_mode = NANOSTORE_GDPR_REDACTION_MODE,
                    matched_count,
                    "GDPR nanostore erasure tombstone persisted and read-time redaction activated"
                );
                Ok(completed)
            }
            Err(e) => {
                let raw_err = crate::db::pg_text::pg_safe_error_text(&e.to_string());
                let err_msg = match explicit_subject_identifier {
                    Some(ident) => Self::scrub_subject_from_error(&raw_err, ident),
                    None => raw_err,
                };
                error!(
                    request_id = %request.id,
                    tenant_id = %tenant,
                    subject_masked = %Self::mask_subject_for_log(
                        explicit_subject_identifier.unwrap_or(""),
                        &request.identifier_hash
                    ),
                    error = %err_msg,
                    "GDPR nanostore erasure tombstone persistence failed"
                );
                // Do not mutate the victim tenant's request row on cross-tenant denial.
                if !matches!(e, AnonymizationError::InvalidIdentifier(_)) {
                    if let Err(mark_err) = store
                        .mark_request_failed(request.id, &err_msg, &serde_json::json!([]))
                        .await
                    {
                        warn!(
                            request_id = %request.id,
                            error = %mark_err,
                            "Failed to record failed status after GDPR tombstone persistence error"
                        );
                    }
                }
                Err(e)
            }
        }
    }

    // =========================================================================
    // Row count estimation helpers
    // =========================================================================

    fn ocsf_ch_estimate_logs_where(id_type: IdentifierType, escaped: &str) -> String {
        // Mirror `ocsf_ch_user_delete_columns` + `build_hash_match_where` identically
        // (both lowercase every matched column, including IPv6 addresses, and exclude empty strings).
        let cols = Self::ocsf_ch_user_delete_columns(id_type);
        cols.iter()
            .map(|col| {
                let q = Self::quote_anon_col(col);
                format!("({q} != '' AND lower({q}) = '{escaped}')")
            })
            .collect::<Vec<_>>()
            .join(" OR ")
    }

    fn ocsf_ch_user_delete_columns(id_type: IdentifierType) -> &'static [&'static str] {
        match id_type {
            IdentifierType::Username => {
                &["user.name", "actor.user.name", "user.uid", "actor.user.uid"]
            }
            IdentifierType::Email => &[
                "user.email_addr",
                "actor.user.email_addr",
                "user.name",
                "actor.user.name",
            ],
            IdentifierType::Ip => &["src_endpoint.ip", "dst_endpoint.ip", "device.ip"],
        }
    }

    fn build_pg_user_registry_anonymize_sql(id_type: IdentifierType) -> Option<&'static str> {
        match id_type {
            IdentifierType::Username => Some(
                "UPDATE public.user_registry \
                 SET username = $1, \
                     upn = $1, \
                     display_name = $1, \
                     first_name = '', \
                     last_name = '', \
                     phone = NULL, \
                     account_status = 'anonymized', \
                     updated_at = NOW() \
                 WHERE (username IS NOT NULL AND username <> '' \
                        AND encode(sha256(convert_to($2 || lower(username), 'UTF8')), 'hex') = $1) \
                    OR (upn IS NOT NULL AND upn <> '' \
                        AND encode(sha256(convert_to($2 || lower(upn), 'UTF8')), 'hex') = $1)",
            ),
            IdentifierType::Email => Some(
                "UPDATE public.user_registry \
                 SET email = $1, \
                     display_name = $1, \
                     first_name = '', \
                     last_name = '', \
                     phone = NULL, \
                     account_status = 'anonymized', \
                     updated_at = NOW() \
                 WHERE email IS NOT NULL AND email <> '' \
                   AND encode(sha256(convert_to($2 || lower(email), 'UTF8')), 'hex') = $1",
            ),
            IdentifierType::Ip => None,
        }
    }

    /// Estimate matching `public.user_registry` rows in PostgreSQL (used in
    /// `nanostore` mode where `user_registry` lives directly in PostgreSQL).
    /// The table has no tenant column: it is the directory of the
    /// deployment's own tenant, so any other tenant matches nothing in it.
    async fn estimate_pg_user_registry(
        &self,
        scope: &ErasureScope,
        id_type: IdentifierType,
        value: &str,
    ) -> Result<i64, AnonymizationError> {
        if matches!(id_type, IdentifierType::Ip) || !scope.owns_deployment_data() {
            return Ok(0);
        }
        let table_exists: (Option<String>,) =
            sqlx::query_as("SELECT to_regclass('public.user_registry')::text")
                .fetch_one(&self.pool)
                .await?;
        if table_exists.0.is_none() {
            return Ok(0);
        }
        let needle = value.to_lowercase();
        let count: (i64,) = match id_type {
            IdentifierType::Username => {
                sqlx::query_as(
                    "SELECT COUNT(*)::bigint FROM public.user_registry \
                     WHERE lower(COALESCE(username, '')) = $1 \
                        OR lower(COALESCE(upn, '')) = $1",
                )
                .bind(&needle)
                .fetch_one(&self.pool)
                .await?
            }
            IdentifierType::Email => {
                sqlx::query_as(
                    "SELECT COUNT(*)::bigint FROM public.user_registry \
                     WHERE lower(COALESCE(email, '')) = $1",
                )
                .bind(&needle)
                .fetch_one(&self.pool)
                .await?
            }
            IdentifierType::Ip => (0,),
        };
        Ok(count.0.max(0))
    }

    async fn estimate_logs(
        &self,
        ch: &clickhouse::Client,
        id_type: IdentifierType,
        value: &str,
    ) -> Result<i64, AnonymizationError> {
        let escaped = Self::escape_ch_string(&value.to_lowercase());
        // NAN-1259: read the active ingested-events table; under OCSF match the
        // subject on the OCSF identity columns (dotted, double-quoted).
        let logs_table = self.table_names.read(self.logs_key());
        let sql = if self.profile.id() == SchemaId::Ocsf {
            let where_clause = Self::ocsf_ch_estimate_logs_where(id_type, &escaped);
            format!("SELECT count() FROM {logs_table} WHERE {where_clause}")
        } else {
            match id_type {
                IdentifierType::Username | IdentifierType::Email => format!(
                    "SELECT count() FROM {logs_table} WHERE \
                     lower(user) = '{escaped}' OR lower(src_user) = '{escaped}' OR lower(dest_user) = '{escaped}' \
                     OR lower(user_id) = '{escaped}' OR lower(user_name) = '{escaped}' \
                     OR lower(sender) = '{escaped}' OR lower(recipient) = '{escaped}'"
                ),
                IdentifierType::Ip => format!(
                    "SELECT count() FROM {logs_table} WHERE \
                     src_ip = '{escaped}' OR dest_ip = '{escaped}' OR dvc_ip = '{escaped}'"
                ),
            }
        };

        self.ch_count(ch, &sql).await
    }

    async fn estimate_identity_observations(
        &self,
        ch: &clickhouse::Client,
        id_type: IdentifierType,
        value: &str,
    ) -> Result<i64, AnonymizationError> {
        let escaped = Self::escape_ch_string(&value.to_lowercase());
        let identity_obs_table = self.table_names.read("identity_observations");
        let sql = match id_type {
            IdentifierType::Username | IdentifierType::Email => {
                format!("SELECT count() FROM {identity_obs_table} WHERE lower(user) = '{escaped}'")
            }
            IdentifierType::Ip => {
                format!("SELECT count() FROM {identity_obs_table} WHERE ip = '{escaped}'")
            }
        };

        self.ch_count(ch, &sql).await
    }

    async fn estimate_cloud_activity(
        &self,
        ch: &clickhouse::Client,
        id_type: IdentifierType,
        value: &str,
    ) -> Result<i64, AnonymizationError> {
        if matches!(id_type, IdentifierType::Ip) {
            return Ok(0); // cloud_user_activity_agg only has user field
        }
        let escaped = Self::escape_ch_string(&value.to_lowercase());
        let cloud_table = self.table_names.read("cloud_user_activity_agg");
        let sql = format!("SELECT count() FROM {cloud_table} WHERE lower(user) = '{escaped}'");
        self.ch_count(ch, &sql).await
    }

    async fn estimate_user_registry(
        &self,
        id_type: IdentifierType,
        value: &str,
    ) -> Result<i64, AnonymizationError> {
        // NAN-1117: user_registry payload moved PG -> ClickHouse. Count over the
        // deduped (FINAL) set using the materialized lowercase lookup columns.
        let ch = self.clickhouse();
        let escaped = Self::escape_ch_string(&value.to_lowercase());
        let sql = match id_type {
            IdentifierType::Username => format!(
                "SELECT count() FROM nanosiem.user_registry FINAL \
                 WHERE username_lc = '{escaped}' OR upn_lc = '{escaped}'"
            ),
            IdentifierType::Email => format!(
                "SELECT count() FROM nanosiem.user_registry FINAL WHERE email_lc = '{escaped}'"
            ),
            IdentifierType::Ip => {
                // user_registry doesn't contain IP addresses
                return Ok(0);
            }
        };
        self.ch_count(ch, &sql).await
    }

    async fn ch_count(
        &self,
        ch: &clickhouse::Client,
        sql: &str,
    ) -> Result<i64, AnonymizationError> {
        let row = ch
            .query(sql)
            .fetch_one::<CountRow>()
            .await
            .map_err(|e| AnonymizationError::ClickHouse(e.to_string()))?;
        Ok(row.count as i64)
    }

    // =========================================================================
    // Mutation execution
    // =========================================================================

    /// Build a SQL expression that replaces PII in a free-text field (`message` or `ext`).
    ///
    /// Uses `multiIf` to find which source column matches the salted hash, then
    /// `replaceRegexpAll` with `(?i)` for case-insensitive replacement. An outer
    /// `if` guard prevents empty-pattern regex (which would be destructive).
    ///
    /// For `ext` (JSON column), wraps the input in `toString(ext)` — ClickHouse
    /// casts the resulting String back to JSON on assignment.
    fn build_freetext_replace(
        target_field: &str,
        columns: &[&str],
        salt_escaped: &str,
        anon_hash: &str,
    ) -> String {
        // The read expression: toString(...) for the JSON columns (`ext` under
        // UDM, `event` under OCSF — CH casts the String result back to JSON on
        // assignment), plain field name otherwise.
        let read_expr = if target_field == "ext" || target_field == "event" {
            format!("toString({target_field})")
        } else {
            format!("`{target_field}`")
        };

        // Build the multiIf arms: each column checks if its hash matches, returns 1
        let mut match_arms = String::new();
        for col in columns {
            let quoted = Self::quote_anon_col(col);
            let arm = format!(
                "{quoted} != '' AND lower(hex(SHA256(concat('{salt_escaped}', lower({quoted}))))) = '{anon_hash}', 1, "
            );
            match_arms.push_str(&arm);
        }

        // multiIf that returns 1 if any column matches, 0 otherwise
        let match_check = format!("multiIf({match_arms}0)");

        // multiIf that returns the original plaintext value from the matching column
        let mut value_arms = String::new();
        for col in columns {
            let quoted = Self::quote_anon_col(col);
            let arm = format!(
                "{quoted} != '' AND lower(hex(SHA256(concat('{salt_escaped}', lower({quoted}))))) = '{anon_hash}', {quoted}, "
            );
            value_arms.push_str(&arm);
        }
        let value_expr = format!("multiIf({value_arms}'')");

        // Escape ALL RE2 regex metacharacters (`\`, `.`, `^`, `$`, `|`, `?`, `*`, `+`,
        // `(`, `)`, `[`, `]`, `{`, `}`) in the plaintext value before prefixing `(?i)`.
        // ClickHouse SQL string literals unescape `\\` -> `\`, so:
        //   SQL pattern `'([\\\\.^$|?*+()\\[\\]{}])'` -> RE2 `([\\.^$|?*+()\[\]{}])`
        //   SQL replacement `'\\\\\\1'`               -> replaceRegexpAll `\\\1` (`\` + group 1)
        const CH_RE2_META_PATTERN_SQL: &str = r"'([\\\\.^$|?*+()\\[\\]{}])'";
        const CH_RE2_ESCAPE_REPLACEMENT_SQL: &str = r"'\\\\\\1'";
        let escaped_value = format!(
            "replaceRegexpAll({value_expr}, {CH_RE2_META_PATTERN_SQL}, {CH_RE2_ESCAPE_REPLACEMENT_SQL})"
        );

        // Full expression: guarded replaceRegexpAll
        format!(
            "{target_field} = if(\
                {match_check} = 1, \
                replaceRegexpAll(\
                    {read_expr}, \
                    concat(char(40, 63, 105, 41), {escaped_value}), \
                    '{anon_hash}'\
                ), \
                {read_expr}\
            )"
        )
    }

    /// Anonymize user-related fields in ClickHouse logs table
    async fn anonymize_user_fields(
        &self,
        ch: &clickhouse::Client,
        id_type: IdentifierType,
        salt: &str,
        anon_hash: &str,
        mutation_ids: &mut Vec<String>,
    ) -> Result<(), AnonymizationError> {
        // At execute time we only have the salted hash (plaintext was discarded).
        // ClickHouse computes lower(hex(SHA256(concat(salt, lower(column)))) per row to
        // find matches — same function as Rust's salted_hash().
        let mutation_id = format!("gdpr_user_{}", Uuid::now_v7().simple());
        let salt_escaped = Self::escape_ch_string(salt);
        // NAN-1728 C1: mutations must fan out to every shard's LOCAL table on a
        // cluster (the Distributed engine can't take mutations). Empty string on
        // single-node → byte-identical to the pre-cluster SQL.
        let on_cluster = on_cluster_clause();
        let user_columns: &[&str] = &[
            "user",
            "src_user",
            "dest_user",
            "user_id",
            "user_name",
            "sender",
            "recipient",
        ];
        let sql = if self.profile.id() == SchemaId::Ocsf {
            // OCSF (NAN-1443): the full `event` column is EPHEMERAL (never
            // stored) and every PII-bearing column (`message`, `unmapped`, the
            // promoted identity columns) is MATERIALIZED from it — so there is no
            // stored `event` to rewrite, and a mutation cannot recompute the
            // derived columns. Erasure therefore DELETEs the subject's rows: the
            // strongest GDPR right-to-erasure outcome, and the same approach the
            // `cloud_user_activity_agg` rollup below already uses. Match the
            // subject on the OCSF user identity columns.
            let ocsf_user_cols = Self::ocsf_ch_user_delete_columns(id_type);
            let where_match =
                Self::build_hash_match_where(ocsf_user_cols, &salt_escaped, anon_hash);
            let ocsf_local = self.table_names.local(self.logs_key());
            format!(
                "ALTER TABLE {ocsf_local}{on_cluster} DELETE WHERE {where_match} SETTINGS mutations_sync = 0"
            )
        } else {
            let message_expr =
                Self::build_freetext_replace("message", user_columns, &salt_escaped, anon_hash);
            let ext_expr =
                Self::build_freetext_replace("ext", user_columns, &salt_escaped, anon_hash);
            let logs_local = self.table_names.local("logs");
            format!(
            "ALTER TABLE {logs_local}{on_cluster} \
             UPDATE \
                `user` = if(`user` != '' AND lower(hex(SHA256(concat('{salt_escaped}', lower(`user`))))) = '{anon_hash}', '{anon_hash}', `user`), \
                src_user = if(src_user != '' AND lower(hex(SHA256(concat('{salt_escaped}', lower(src_user))))) = '{anon_hash}', '{anon_hash}', src_user), \
                dest_user = if(dest_user != '' AND lower(hex(SHA256(concat('{salt_escaped}', lower(dest_user))))) = '{anon_hash}', '{anon_hash}', dest_user), \
                user_id = if(user_id != '' AND lower(hex(SHA256(concat('{salt_escaped}', lower(user_id))))) = '{anon_hash}', '{anon_hash}', user_id), \
                user_name = if(user_name != '' AND lower(hex(SHA256(concat('{salt_escaped}', lower(user_name))))) = '{anon_hash}', '{anon_hash}', user_name), \
                sender = if(sender != '' AND lower(hex(SHA256(concat('{salt_escaped}', lower(sender))))) = '{anon_hash}', '{anon_hash}', sender), \
                recipient = if(recipient != '' AND lower(hex(SHA256(concat('{salt_escaped}', lower(recipient))))) = '{anon_hash}', '{anon_hash}', recipient), \
                user_identity_department = '', \
                user_identity_title = '', \
                user_identity_groups = '', \
                user_identity_account_status = '', \
                user_identity_employee_type = '', \
                user_identity_mfa_enabled = 0, \
                user_identity_country = '', \
                user_identity_display_name = '', \
                src_user_identity_department = '', \
                src_user_identity_title = '', \
                src_user_identity_groups = '', \
                src_user_identity_account_status = '', \
                src_user_identity_employee_type = '', \
                src_user_identity_mfa_enabled = 0, \
                src_user_identity_country = '', \
                src_user_identity_display_name = '', \
                dest_user_identity_department = '', \
                dest_user_identity_title = '', \
                dest_user_identity_groups = '', \
                dest_user_identity_account_status = '', \
                dest_user_identity_employee_type = '', \
                dest_user_identity_mfa_enabled = 0, \
                dest_user_identity_country = '', \
                dest_user_identity_display_name = '', \
                {message_expr}, \
                {ext_expr} \
             WHERE lower(hex(SHA256(concat('{salt_escaped}', lower(`user`))))) = '{anon_hash}' \
                OR lower(hex(SHA256(concat('{salt_escaped}', lower(src_user))))) = '{anon_hash}' \
                OR lower(hex(SHA256(concat('{salt_escaped}', lower(dest_user))))) = '{anon_hash}' \
                OR lower(hex(SHA256(concat('{salt_escaped}', lower(user_id))))) = '{anon_hash}' \
                OR lower(hex(SHA256(concat('{salt_escaped}', lower(user_name))))) = '{anon_hash}' \
                OR lower(hex(SHA256(concat('{salt_escaped}', lower(sender))))) = '{anon_hash}' \
                OR lower(hex(SHA256(concat('{salt_escaped}', lower(recipient))))) = '{anon_hash}' \
             SETTINGS mutations_sync = 0",
            )
        };

        ch.query(&sql)
            .execute()
            .await
            .map_err(|e| AnonymizationError::ClickHouse(e.to_string()))?;
        mutation_ids.push(mutation_id.clone());

        // identity_observations — UPDATE user field
        let obs_mutation_id = format!("gdpr_obs_user_{}", Uuid::now_v7().simple());
        let identity_obs_local = self.table_names.local("identity_observations");
        let obs_sql = format!(
            "ALTER TABLE {identity_obs_local}{on_cluster} \
             UPDATE `user` = '{anon_hash}' \
             WHERE lower(hex(SHA256(concat('{salt_escaped}', lower(`user`))))) = '{anon_hash}' \
             SETTINGS mutations_sync = 0",
        );
        ch.query(&obs_sql)
            .execute()
            .await
            .map_err(|e| AnonymizationError::ClickHouse(e.to_string()))?;
        mutation_ids.push(obs_mutation_id);

        // cloud_user_activity_agg — DELETE (can't UPDATE sorting key columns)
        let cloud_mutation_id = format!("gdpr_cloud_user_{}", Uuid::now_v7().simple());
        let cloud_local = self.table_names.local("cloud_user_activity_agg");
        let cloud_sql = format!(
            "ALTER TABLE {cloud_local}{on_cluster} \
             DELETE WHERE lower(hex(SHA256(concat('{salt_escaped}', lower(`user`))))) = '{anon_hash}' \
             SETTINGS mutations_sync = 0",
        );
        ch.query(&cloud_sql)
            .execute()
            .await
            .map_err(|e| AnonymizationError::ClickHouse(e.to_string()))?;
        mutation_ids.push(cloud_mutation_id);

        Ok(())
    }

    /// Anonymize IP-related fields in ClickHouse logs table
    async fn anonymize_ip_fields(
        &self,
        ch: &clickhouse::Client,
        salt: &str,
        anon_hash: &str,
        mutation_ids: &mut Vec<String>,
    ) -> Result<(), AnonymizationError> {
        let mutation_id = format!("gdpr_ip_{}", Uuid::now_v7().simple());
        let salt_escaped = Self::escape_ch_string(salt);
        // NAN-1728 C1: fan the mutation to every shard's LOCAL table on a cluster;
        // empty on single-node (byte-identical to pre-cluster SQL).
        let on_cluster = on_cluster_clause();
        let ip_columns: &[&str] = &["src_ip", "dest_ip", "dvc_ip"];
        let sql = if self.profile.id() == SchemaId::Ocsf {
            // OCSF (NAN-1443): `event` is EPHEMERAL and the IP columns are
            // MATERIALIZED from it, so there is nothing to rewrite in place —
            // DELETE the subject's rows (see anonymize_user_fields for the full
            // rationale). Match on the OCSF endpoint IP columns.
            let ocsf_ip_cols = Self::ocsf_ch_user_delete_columns(IdentifierType::Ip);
            let where_match =
                Self::build_hash_match_where(ocsf_ip_cols, &salt_escaped, anon_hash);
            let ocsf_local = self.table_names.local(self.logs_key());
            format!(
                "ALTER TABLE {ocsf_local}{on_cluster} DELETE WHERE {where_match} SETTINGS mutations_sync = 0"
            )
        } else {
            let message_expr =
                Self::build_freetext_replace("message", ip_columns, &salt_escaped, anon_hash);
            let ext_expr =
                Self::build_freetext_replace("ext", ip_columns, &salt_escaped, anon_hash);
            let logs_local = self.table_names.local("logs");
            format!(
            "ALTER TABLE {logs_local}{on_cluster} \
             UPDATE \
                src_ip = if(src_ip != '' AND lower(hex(SHA256(concat('{salt_escaped}', lower(src_ip))))) = '{anon_hash}', '{anon_hash}', src_ip), \
                dest_ip = if(dest_ip != '' AND lower(hex(SHA256(concat('{salt_escaped}', lower(dest_ip))))) = '{anon_hash}', '{anon_hash}', dest_ip), \
                dvc_ip = if(dvc_ip != '' AND lower(hex(SHA256(concat('{salt_escaped}', lower(dvc_ip))))) = '{anon_hash}', '{anon_hash}', dvc_ip), \
                enriched_src_country = if(lower(hex(SHA256(concat('{salt_escaped}', lower(src_ip))))) = '{anon_hash}', '', enriched_src_country), \
                enriched_src_country_code = if(lower(hex(SHA256(concat('{salt_escaped}', lower(src_ip))))) = '{anon_hash}', '', enriched_src_country_code), \
                enriched_src_continent = if(lower(hex(SHA256(concat('{salt_escaped}', lower(src_ip))))) = '{anon_hash}', '', enriched_src_continent), \
                enriched_src_continent_code = if(lower(hex(SHA256(concat('{salt_escaped}', lower(src_ip))))) = '{anon_hash}', '', enriched_src_continent_code), \
                enriched_src_asn = if(lower(hex(SHA256(concat('{salt_escaped}', lower(src_ip))))) = '{anon_hash}', '', enriched_src_asn), \
                enriched_src_as_name = if(lower(hex(SHA256(concat('{salt_escaped}', lower(src_ip))))) = '{anon_hash}', '', enriched_src_as_name), \
                enriched_src_as_domain = if(lower(hex(SHA256(concat('{salt_escaped}', lower(src_ip))))) = '{anon_hash}', '', enriched_src_as_domain), \
                enriched_dest_country = if(lower(hex(SHA256(concat('{salt_escaped}', lower(dest_ip))))) = '{anon_hash}', '', enriched_dest_country), \
                enriched_dest_country_code = if(lower(hex(SHA256(concat('{salt_escaped}', lower(dest_ip))))) = '{anon_hash}', '', enriched_dest_country_code), \
                enriched_dest_continent = if(lower(hex(SHA256(concat('{salt_escaped}', lower(dest_ip))))) = '{anon_hash}', '', enriched_dest_continent), \
                enriched_dest_continent_code = if(lower(hex(SHA256(concat('{salt_escaped}', lower(dest_ip))))) = '{anon_hash}', '', enriched_dest_continent_code), \
                enriched_dest_asn = if(lower(hex(SHA256(concat('{salt_escaped}', lower(dest_ip))))) = '{anon_hash}', '', enriched_dest_asn), \
                enriched_dest_as_name = if(lower(hex(SHA256(concat('{salt_escaped}', lower(dest_ip))))) = '{anon_hash}', '', enriched_dest_as_name), \
                enriched_dest_as_domain = if(lower(hex(SHA256(concat('{salt_escaped}', lower(dest_ip))))) = '{anon_hash}', '', enriched_dest_as_domain), \
                ioc_src_ip_threat_type = if(lower(hex(SHA256(concat('{salt_escaped}', lower(src_ip))))) = '{anon_hash}', '', ioc_src_ip_threat_type), \
                ioc_src_ip_malware = if(lower(hex(SHA256(concat('{salt_escaped}', lower(src_ip))))) = '{anon_hash}', '', ioc_src_ip_malware), \
                ioc_src_ip_confidence = if(lower(hex(SHA256(concat('{salt_escaped}', lower(src_ip))))) = '{anon_hash}', toUInt8(0), ioc_src_ip_confidence), \
                ioc_dest_ip_threat_type = if(lower(hex(SHA256(concat('{salt_escaped}', lower(dest_ip))))) = '{anon_hash}', '', ioc_dest_ip_threat_type), \
                ioc_dest_ip_malware = if(lower(hex(SHA256(concat('{salt_escaped}', lower(dest_ip))))) = '{anon_hash}', '', ioc_dest_ip_malware), \
                ioc_dest_ip_confidence = if(lower(hex(SHA256(concat('{salt_escaped}', lower(dest_ip))))) = '{anon_hash}', toUInt8(0), ioc_dest_ip_confidence), \
                {message_expr}, \
                {ext_expr} \
             WHERE lower(hex(SHA256(concat('{salt_escaped}', lower(src_ip))))) = '{anon_hash}' \
                OR lower(hex(SHA256(concat('{salt_escaped}', lower(dest_ip))))) = '{anon_hash}' \
                OR lower(hex(SHA256(concat('{salt_escaped}', lower(dvc_ip))))) = '{anon_hash}' \
             SETTINGS mutations_sync = 0",
            )
        };

        ch.query(&sql)
            .execute()
            .await
            .map_err(|e| AnonymizationError::ClickHouse(e.to_string()))?;
        mutation_ids.push(mutation_id);

        // identity_observations — UPDATE ip field
        let obs_mutation_id = format!("gdpr_obs_ip_{}", Uuid::now_v7().simple());
        let identity_obs_local = self.table_names.local("identity_observations");
        let obs_sql = format!(
            "ALTER TABLE {identity_obs_local}{on_cluster} \
             UPDATE ip = '{anon_hash}' \
             WHERE lower(hex(SHA256(concat('{salt_escaped}', lower(ip))))) = '{anon_hash}' \
             SETTINGS mutations_sync = 0",
        );
        ch.query(&obs_sql)
            .execute()
            .await
            .map_err(|e| AnonymizationError::ClickHouse(e.to_string()))?;
        mutation_ids.push(obs_mutation_id);

        Ok(())
    }

    /// Anonymize user_registry entries in ClickHouse (NAN-1117: payload moved
    /// PG -> CH ReplacingMergeTree).
    ///
    /// At execute time we only have the salted hash (plaintext discarded). We
    /// reproduce the same salt-hash CH-side — lower(hex(SHA256(concat(salt,
    /// lower(field))))) — exactly as the logs/observations anonymizers do, so
    /// the WHERE matches the right rows. ReplacingMergeTree has no in-place
    /// UPDATE, so this is an `ALTER TABLE ... UPDATE` mutation: rare/low-volume
    /// for GDPR, acceptable per the same approach used for the logs table. The
    /// mutation rewrites every matching part (including any superseded
    /// versions), guaranteeing erasure regardless of merge state.
    async fn anonymize_user_registry(
        &self,
        ch: &clickhouse::Client,
        salt: &str,
        request: &AnonymizationRequest,
        mutation_ids: &mut Vec<String>,
    ) -> Result<(), AnonymizationError> {
        let anon = &request.identifier_hash;
        let salt_escaped = Self::escape_ch_string(salt);

        // Anonymized identifiers are hex SHA256 — safe to splice, but escape
        // defensively to be uniform with the rest of this module.
        let anon_escaped = Self::escape_ch_string(anon);

        let (set_clause, where_clause) = match request.identifier_type {
            IdentifierType::Username => (
                format!(
                    "username = '{anon_escaped}', upn = '{anon_escaped}', \
                     display_name = '{anon_escaped}', first_name = '', last_name = '', \
                     account_status = 'anonymized'"
                ),
                format!(
                    "lower(hex(SHA256(concat('{salt_escaped}', lower(username))))) = '{anon_escaped}' \
                     OR lower(hex(SHA256(concat('{salt_escaped}', lower(upn))))) = '{anon_escaped}'"
                ),
            ),
            IdentifierType::Email => (
                format!(
                    "email = '{anon_escaped}', display_name = '{anon_escaped}', \
                     first_name = '', last_name = '', account_status = 'anonymized'"
                ),
                format!(
                    "lower(hex(SHA256(concat('{salt_escaped}', lower(email))))) = '{anon_escaped}'"
                ),
            ),
            IdentifierType::Ip => return Ok(()),
        };

        let mutation_id = format!("gdpr_user_registry_{}", Uuid::now_v7().simple());
        // NAN-1728 C1: user_registry is cluster-wide replicated (complete on every
        // node), so the bare local name is correct for reads; the mutation still
        // needs ON CLUSTER to run on all nodes. Empty on single-node.
        let on_cluster = on_cluster_clause();
        let sql = format!(
            "ALTER TABLE nanosiem.user_registry{on_cluster} UPDATE {set_clause} \
             WHERE {where_clause} SETTINGS mutations_sync = 0"
        );
        ch.query(&sql)
            .execute()
            .await
            .map_err(|e| AnonymizationError::ClickHouse(e.to_string()))?;
        mutation_ids.push(mutation_id);

        Ok(())
    }
}

// =========================================================================
// Nanostore durable erasure store (`NAN-6063` / `W10-P1-3b`)
// =========================================================================

async fn ensure_gdpr_tombstones_table_on_pool(pool: &PgPool) -> Result<(), AnonymizationError> {
    // Fast lock-free check: once migration 410_gdpr_erasure_tombstones.sql has
    // run, skip all runtime DDL so least-privilege roles work and no ACCESS
    // EXCLUSIVE locks are ever taken during GDPR requests.
    let existing: (Option<String>,) =
        sqlx::query_as("SELECT to_regclass('public.gdpr_erasure_tombstones')::text")
            .fetch_one(pool)
            .await?;
    if existing.0.is_some() {
        return Ok(());
    }

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS gdpr_erasure_tombstones (
            id UUID PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            subject_identifier TEXT NOT NULL,
            subject_type TEXT NOT NULL,
            request_id UUID NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            subject_hash TEXT NOT NULL DEFAULT '',
            active BOOLEAN NOT NULL DEFAULT TRUE
        )
        "#,
    )
    .execute(pool)
    .await?;
    sqlx::query(
        r#"
        CREATE INDEX IF NOT EXISTS idx_gdpr_erasure_tombstones_tenant_created
            ON gdpr_erasure_tombstones (tenant_id, created_at)
        "#,
    )
    .execute(pool)
    .await?;
    sqlx::query(
        r#"
        CREATE UNIQUE INDEX IF NOT EXISTS idx_gdpr_erasure_tombstones_request_tenant
            ON gdpr_erasure_tombstones (request_id, tenant_id)
        "#,
    )
    .execute(pool)
    .await?;
    sqlx::query(
        r#"
        CREATE INDEX IF NOT EXISTS idx_gdpr_erasure_tombstones_tenant_active
            ON gdpr_erasure_tombstones (tenant_id, created_at ASC)
            WHERE active = TRUE
        "#,
    )
    .execute(pool)
    .await?;
    Ok(())
}

#[derive(Clone)]
struct StagedGdprTombstone {
    id: Uuid,
    tenant_id: String,
    subject_identifier: String,
    #[allow(dead_code)]
    subject_type: String,
    subject_hash: String,
}

impl std::fmt::Debug for StagedGdprTombstone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StagedGdprTombstone")
            .field("id", &self.id)
            .field("tenant_id", &self.tenant_id)
            .field(
                "subject_identifier",
                &AnonymizationService::mask_subject_for_log(
                    &self.subject_identifier,
                    &self.subject_hash,
                ),
            )
            .field("subject_type", &self.subject_type)
            .finish()
    }
}

#[async_trait::async_trait]
trait NanostoreErasureStore: Send + Sync {
    async fn ensure_tombstones_table(&self) -> Result<(), AnonymizationError>;
    async fn find_staged_tombstone_any_tenant(
        &self,
        request_id: Uuid,
    ) -> Result<Option<StagedGdprTombstone>, AnonymizationError>;
    async fn anonymize_pg_user_registry(
        &self,
        _scope: &ErasureScope,
        _salt: &str,
        _request: &AnonymizationRequest,
    ) -> Result<u64, AnonymizationError> {
        Ok(0)
    }
    async fn erase_pg_baselines(
        &self,
        _scope: &ErasureScope,
        _subject_identifier: &str,
        _salt: &str,
        _subject_hash: &str,
    ) -> Result<BaselineErasure, AnonymizationError> {
        Ok(BaselineErasure::default())
    }
    async fn persist_and_complete_erasure(
        &self,
        request: &AnonymizationRequest,
        scope: &ErasureScope,
        tombstone_id: Uuid,
        tombstone: &GdprTombstone,
        mutation_ids: &serde_json::Value,
        note: Option<&str>,
    ) -> Result<AnonymizationRequest, AnonymizationError>;
    async fn mark_request_failed(
        &self,
        request_id: Uuid,
        error_message: &str,
        mutation_ids: &serde_json::Value,
    ) -> Result<(), AnonymizationError>;
}

struct PgNanostoreErasureStore<'a> {
    pool: &'a PgPool,
}

#[async_trait::async_trait]
impl NanostoreErasureStore for PgNanostoreErasureStore<'_> {
    async fn ensure_tombstones_table(&self) -> Result<(), AnonymizationError> {
        ensure_gdpr_tombstones_table_on_pool(self.pool).await?;
        super::nanostore_jobs::ensure_jobs_table(self.pool).await?;
        Ok(())
    }

    async fn anonymize_pg_user_registry(
        &self,
        scope: &ErasureScope,
        salt: &str,
        request: &AnonymizationRequest,
    ) -> Result<u64, AnonymizationError> {
        // Same rule as the estimate: the directory belongs to the
        // deployment's own tenant.
        if !scope.owns_deployment_data() {
            return Ok(0);
        }
        let Some(sql) = AnonymizationService::build_pg_user_registry_anonymize_sql(
            request.identifier_type,
        ) else {
            return Ok(0);
        };
        let table_exists: (Option<String>,) =
            sqlx::query_as("SELECT to_regclass('public.user_registry')::text")
                .fetch_one(self.pool)
                .await?;
        if table_exists.0.is_none() {
            return Ok(0);
        }
        let res = sqlx::query(sql)
            .bind(&request.identifier_hash)
            .bind(salt)
            .execute(self.pool)
            .await?;
        Ok(res.rows_affected())
    }

    async fn erase_pg_baselines(
        &self,
        scope: &ErasureScope,
        subject_identifier: &str,
        salt: &str,
        subject_hash: &str,
    ) -> Result<BaselineErasure, AnonymizationError> {
        erase_pg_baselines_on_pool(self.pool, scope, subject_identifier, salt, subject_hash)
            .await
    }

    async fn find_staged_tombstone_any_tenant(
        &self,
        request_id: Uuid,
    ) -> Result<Option<StagedGdprTombstone>, AnonymizationError> {
        let row: Option<(Uuid, String, String, String, String)> = sqlx::query_as(
            r#"
            SELECT id, tenant_id, subject_identifier, subject_type, subject_hash
            FROM gdpr_erasure_tombstones
            WHERE request_id = $1
            ORDER BY created_at DESC
            LIMIT 1
            "#,
        )
        .bind(request_id)
        .fetch_optional(self.pool)
        .await?;

        Ok(row.map(
            |(id, tenant_id, subject_identifier, subject_type, subject_hash)| StagedGdprTombstone {
                id,
                tenant_id,
                subject_identifier,
                subject_type,
                subject_hash,
            },
        ))
    }

    async fn persist_and_complete_erasure(
        &self,
        request: &AnonymizationRequest,
        scope: &ErasureScope,
        tombstone_id: Uuid,
        tombstone: &GdprTombstone,
        mutation_ids: &serde_json::Value,
        note: Option<&str>,
    ) -> Result<AnonymizationRequest, AnonymizationError> {
        let mut tx = self.pool.begin().await?;

        // The name the request was staged under keeps the request's own id, also
        // when the request is run by a caller who uses the tenant's other name:
        // the staged row holds the subject and must become the active one.
        let staged: Option<String> =
            sqlx::query_scalar("SELECT tenant_id FROM gdpr_erasure_tombstones WHERE request_id = $1 LIMIT 1")
                .bind(request.id)
                .fetch_optional(&mut *tx)
                .await?;
        let main_name = staged
            .map(|name| normalize_gdpr_tenant_id(&name))
            .filter(|name| scope.covers(name))
            .unwrap_or_else(|| scope.tenant().to_string());

        for tenant_id in scope.names().iter().map(String::as_str) {
            let record_id = erasure_record_id(request.id, &main_name, tenant_id);
            sqlx::query(
                r#"
                INSERT INTO gdpr_erasure_tombstones
                    (id, tenant_id, subject_identifier, subject_type, request_id, subject_hash, active)
                VALUES ($1, $2, $3, $4, $5, $6, TRUE)
                ON CONFLICT (request_id, tenant_id) DO UPDATE SET
                    subject_identifier = CASE
                        WHEN EXCLUDED.subject_identifier <> '' THEN EXCLUDED.subject_identifier
                        ELSE gdpr_erasure_tombstones.subject_identifier
                    END,
                    subject_type = EXCLUDED.subject_type,
                    subject_hash = EXCLUDED.subject_hash,
                    active = TRUE
                "#,
            )
            .bind(if tenant_id == main_name { tombstone_id } else { Uuid::now_v7() })
            .bind(tenant_id)
            .bind(&tombstone.subject_identifier)
            .bind(&tombstone.subject_type)
            .bind(record_id)
            .bind(tombstone.subject_hash.as_deref().unwrap_or(""))
            .execute(&mut *tx)
            .await?;

            // Verify the active tombstone is durably persisted for this exact
            // `(request_id, tenant_id)` before allowing status -> 'completed'.
            let active_count: (i64,) = sqlx::query_as(
                r#"
                SELECT COUNT(*)
                FROM gdpr_erasure_tombstones
                WHERE request_id = $1 AND tenant_id = $2 AND active = TRUE
                "#,
            )
            .bind(record_id)
            .bind(tenant_id)
            .fetch_one(&mut *tx)
            .await?;
            if active_count.0 < 1 {
                return Err(AnonymizationError::ClickHouse(
                    "GDPR erasure tombstone verification failed: tombstone is not active".to_string(),
                ));
            }

            // Round 3 #7: queue the physical erasure in the same transaction, so a completed
            // request always has one. The job holds only the subject's digest and length.
            let subject = tombstone.subject_identifier.trim();
            if subject.is_empty() {
                warn!(request_id = %request.id, "GDPR nanostore erasure has no subject; physical erasure not queued");
            } else {
                super::nanostore_jobs::enqueue_in_tx(&mut tx, record_id, tenant_id, subject, "redact_fields")
                    .await?;
            }
        }

        // `mark_done` takes the second sentence away when the last job is done.
        let is_running = !tombstone.subject_identifier.trim().is_empty();
        let notes: Vec<&str> = note
            .into_iter()
            .chain(is_running.then_some(super::nanostore_jobs::ERASURE_RUNNING_NOTE))
            .collect();
        let completed_row = sqlx::query_as::<_, AnonymizationRow>(
            r#"
            UPDATE gdpr_anonymization_requests
            SET status = 'completed', completed_at = NOW(), mutation_ids = $2,
                error_message = $3
            WHERE id = $1 AND status = 'running'
            RETURNING id, identifier_type, identifier_hash, status,
                      logs_affected, identity_observations_affected,
                      cloud_activity_affected, user_registry_affected,
                      mutation_ids, justification, error_message,
                      requested_by, created_at, started_at, completed_at
            "#,
        )
        .bind(request.id)
        .bind(mutation_ids)
        .bind((!notes.is_empty()).then(|| notes.join(". ")))
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| {
            AnonymizationError::ClickHouse(format!(
                "GDPR request {} was not in running state during completion",
                request.id
            ))
        })?;

        tx.commit().await?;
        Ok(completed_row.into())
    }

    async fn mark_request_failed(
        &self,
        request_id: Uuid,
        error_message: &str,
        mutation_ids: &serde_json::Value,
    ) -> Result<(), AnonymizationError> {
        sqlx::query(
            r#"
            UPDATE gdpr_anonymization_requests
            SET status = 'failed', error_message = $2, mutation_ids = $3
            WHERE id = $1
            "#,
        )
        .bind(request_id)
        .bind(error_message)
        .bind(mutation_ids)
        .execute(self.pool)
        .await?;
        Ok(())
    }
}

/// SQL statements for GDPR Art. 17 erasure of PostgreSQL continuous-baseline
/// tables (`baseline_episodes`, `baseline_episode_rulings`, `baseline_triage_trips`,
/// `baseline_definitions`, `baseline_entity_tags`, `baseline_change_windows`,
/// `hunt_suppressions`, and `cases.baseline_packet_json`), strictly scoped to
/// `tenant_id` (or tenant-namespaced `fingerprint` on `hunt_suppressions`) and
/// using token-boundary matching to avoid false-positive substring scrubs.
const PG_GDPR_DELETE_BASELINE_EPISODES_SQL: &str = "\
    DELETE FROM public.baseline_episodes \
     WHERE lower(btrim(tenant_id)) = $1 \
       AND ( \
           ($2 <> '' AND lower(btrim(primary_subject)) = $2) \
           OR ($4 <> '' AND encode(sha256(convert_to($3 || lower(btrim(primary_subject)), 'UTF8')), 'hex') = $4) \
           OR ($2 <> '' AND jsonb_typeof(measurements_json) = 'array' AND EXISTS ( \
               SELECT 1 FROM jsonb_array_elements(measurements_json) AS elem \
                WHERE lower(btrim(COALESCE(elem->>'subject', ''))) = $2 \
                   OR lower(btrim(COALESCE(elem->>'object', ''))) = $2 \
           )) \
           OR ($2 <> '' AND front_door_attribution_json IS NOT NULL AND EXISTS ( \
               SELECT 1 FROM jsonb_array_elements_text( \
                   COALESCE(front_door_attribution_json->'attackerIps', '[]'::jsonb) \
               ) AS ip \
                WHERE lower(btrim(ip)) = $2 \
           )) \
       )";

const PG_GDPR_SCRUB_REMAINING_BASELINE_EPISODES_SQL: &str = "\
    UPDATE public.baseline_episodes \
       SET title = CASE \
               WHEN lower(COALESCE(title, '')) ~ $2 THEN '[REDACTED:GDPR]' \
               ELSE title \
           END, \
           triage_summary = CASE \
               WHEN lower(COALESCE(triage_summary, '')) ~ $2 THEN NULL \
               ELSE triage_summary \
           END, \
           triage_packet_json = CASE \
               WHEN triage_packet_json IS NOT NULL AND regexp_replace(replace(lower(triage_packet_json::text), '\\\\', chr(1)), '\\\\(u00[01][0-9a-f]|[nrtbf\"])', ' ', 'g') ~ $2 THEN NULL \
               ELSE triage_packet_json \
           END, \
           front_door_attribution_json = CASE \
               WHEN front_door_attribution_json IS NOT NULL AND regexp_replace(replace(lower(front_door_attribution_json::text), '\\\\', chr(1)), '\\\\(u00[01][0-9a-f]|[nrtbf\"])', ' ', 'g') ~ $2 THEN NULL \
               ELSE front_door_attribution_json \
           END, \
           benign_checks_json = CASE \
               WHEN regexp_replace(replace(lower(benign_checks_json::text), '\\\\', chr(1)), '\\\\(u00[01][0-9a-f]|[nrtbf\"])', ' ', 'g') ~ $2 THEN '[]'::jsonb \
               ELSE benign_checks_json \
           END, \
           measurements_json = CASE \
               WHEN jsonb_typeof(measurements_json) = 'array' AND regexp_replace(replace(lower(measurements_json::text), '\\\\', chr(1)), '\\\\(u00[01][0-9a-f]|[nrtbf\"])', ' ', 'g') ~ $2 THEN COALESCE( \
                   (SELECT jsonb_agg(elem) FROM jsonb_array_elements(measurements_json) AS elem \
                     WHERE NOT (regexp_replace(replace(lower(elem::text), '\\\\', chr(1)), '\\\\(u00[01][0-9a-f]|[nrtbf\"])', ' ', 'g') ~ $2)), \
                   '[]'::jsonb \
               ) \
               ELSE measurements_json \
           END, \
           updated_at = NOW() \
     WHERE lower(btrim(tenant_id)) = $1 \
       AND $2 <> '' \
       AND ( \
           lower(COALESCE(title, '')) ~ $2 \
           OR lower(COALESCE(triage_summary, '')) ~ $2 \
           OR (triage_packet_json IS NOT NULL AND regexp_replace(replace(lower(triage_packet_json::text), '\\\\', chr(1)), '\\\\(u00[01][0-9a-f]|[nrtbf\"])', ' ', 'g') ~ $2) \
           OR (front_door_attribution_json IS NOT NULL AND regexp_replace(replace(lower(front_door_attribution_json::text), '\\\\', chr(1)), '\\\\(u00[01][0-9a-f]|[nrtbf\"])', ' ', 'g') ~ $2) \
           OR regexp_replace(replace(lower(benign_checks_json::text), '\\\\', chr(1)), '\\\\(u00[01][0-9a-f]|[nrtbf\"])', ' ', 'g') ~ $2 \
           OR regexp_replace(replace(lower(measurements_json::text), '\\\\', chr(1)), '\\\\(u00[01][0-9a-f]|[nrtbf\"])', ' ', 'g') ~ $2 \
       )";

const PG_GDPR_DELETE_BASELINE_RULINGS_SQL: &str = "\
    DELETE FROM public.baseline_episode_rulings \
     WHERE lower(btrim(tenant_id)) = $1 \
       AND ( \
           ($2 <> '' AND lower(btrim(primary_subject)) = $2) \
           OR ($4 <> '' AND encode(sha256(convert_to($3 || lower(btrim(primary_subject)), 'UTF8')), 'hex') = $4) \
           OR ($5 <> '' AND reason IS NOT NULL AND lower(reason) ~ $5) \
       )";

const PG_GDPR_DELETE_BASELINE_RULINGS_SNAPSHOT_SQL: &str = "\
    DELETE FROM public.baseline_episode_rulings \
     WHERE lower(btrim(tenant_id)) = $1 \
       AND $2 <> '' \
       AND ruled_behaviors_json IS NOT NULL \
       AND regexp_replace(replace(lower(ruled_behaviors_json::text), '\\\\', chr(1)), '\\\\(u00[01][0-9a-f]|[nrtbf\"])', ' ', 'g') ~ $2";

const PG_GDPR_DELETE_BASELINE_TRIPS_SQL: &str = "\
    DELETE FROM public.baseline_triage_trips \
     WHERE lower(btrim(tenant_id)) = $1 \
       AND ( \
           ($2 <> '' AND last_error IS NOT NULL AND lower(last_error) ~ $2) \
           OR NOT EXISTS ( \
               SELECT 1 FROM public.baseline_episodes e WHERE e.id = baseline_triage_trips.episode_id \
           ) \
       )";

/// `cases` has no tenant column. The owner of an attached packet is the tenant
/// written into it when the episode was promoted, and for an older packet the
/// tenant of the episode it names. NULL when that episode is gone too.
#[cfg(feature = "enterprise")]
macro_rules! packet_owner_sql {
    () => {
        "COALESCE( \
             NULLIF(lower(btrim(baseline_packet_json->>'tenant_id')), ''), \
             (SELECT NULLIF(lower(btrim(other_ep.tenant_id)), '') FROM public.baseline_episodes other_ep \
               WHERE other_ep.id::text = baseline_packet_json->>'episode_id'))"
    };
}

/// Whether a packet names the subject (`$1`, salt `$2`, hash `$3`, regex `$4`).
#[cfg(feature = "enterprise")]
macro_rules! packet_names_subject_sql {
    () => {
        "(($1 <> '' AND lower(btrim(COALESCE(baseline_packet_json->'packet'->>'subject', ''))) = $1) \
          OR ($3 <> '' AND COALESCE(baseline_packet_json->'packet'->>'subject', '') <> '' \
              AND encode(sha256(convert_to($2 || lower(btrim(baseline_packet_json->'packet'->>'subject')), 'UTF8')), 'hex') = $3) \
          OR ($1 <> '' AND jsonb_typeof(baseline_packet_json->'packet'->'measurements') = 'array' AND EXISTS ( \
              SELECT 1 FROM jsonb_array_elements(baseline_packet_json->'packet'->'measurements') AS m \
               WHERE lower(btrim(COALESCE(m->>'object', ''))) = $1)) \
          OR ($4 <> '' AND regexp_replace(replace(lower(baseline_packet_json::text), '\\\\', chr(1)), '\\\\(u00[01][0-9a-f]|[nrtbf\"])', ' ', 'g') ~ $4))"
    };
}

/// Erase the packets of the tenant names in `$5`, and with `$6` also those
/// whose owner is unknown.
#[cfg(feature = "enterprise")]
const PG_GDPR_SCRUB_CASES_BASELINE_PACKET_SQL: &str = concat!(
    "UPDATE public.cases SET baseline_packet_json = NULL, updated_at = NOW() \
      WHERE baseline_packet_json IS NOT NULL AND COALESCE(",
    packet_owner_sql!(),
    " = ANY($5), $6) AND ",
    packet_names_subject_sql!()
);

#[cfg(feature = "enterprise")]
const PG_GDPR_CASE_PACKETS_WITHOUT_OWNER_SQL: &str = concat!(
    "SELECT id::text FROM public.cases WHERE baseline_packet_json IS NOT NULL AND ",
    packet_owner_sql!(),
    " IS NULL AND ",
    packet_names_subject_sql!(),
    " ORDER BY 1"
);

/// Write the owner into packets that do not name it, while their episode is
/// still there to tell.
#[cfg(feature = "enterprise")]
const PG_GDPR_STAMP_CASE_PACKET_OWNERS_SQL: &str = "\
    UPDATE public.cases c \
       SET baseline_packet_json = jsonb_set(c.baseline_packet_json, '{tenant_id}', to_jsonb(lower(btrim(ep.tenant_id)))) \
      FROM public.baseline_episodes ep \
     WHERE jsonb_typeof(c.baseline_packet_json) = 'object' \
       AND COALESCE(btrim(c.baseline_packet_json->>'tenant_id'), '') = '' \
       AND ep.id::text = c.baseline_packet_json->>'episode_id' \
       AND btrim(ep.tenant_id) <> ''";

/// Write the owning tenant into every case packet that does not name one yet
/// and whose episode still exists. Call it before episodes are deleted: later,
/// nothing tells whose packet it is.
pub async fn stamp_case_packet_owners(pool: &PgPool) -> Result<u64, AnonymizationError> {
    #[cfg(feature = "enterprise")]
    if cases_baseline_packet_col_exists(pool).await? {
        let stamped = sqlx::query(PG_GDPR_STAMP_CASE_PACKET_OWNERS_SQL).execute(pool).await?;
        return Ok(stamped.rows_affected());
    }
    let _ = pool;
    Ok(0)
}

/// Events read per search page for a preview or an export.
const SUBJECT_PAGE_ROWS: usize = 5_000;

/// The first page of a preview is small: its total already tells whether there are too many.
const FIRST_PREVIEW_PAGE_ROWS: usize = 200;

/// With this many candidate events a preview settles for an upper limit.
const MAX_SUBJECT_CANDIDATES: usize = 20_000;

/// One preview reads at most this many whole events to be certain, over all datasets and names.
const MAX_WHOLE_EVENT_READS: usize = 200;
const WHOLE_EVENT_READS_AT_ONCE: usize = 8;

/// What [`AnonymizationService::nanostore_subject_events`] is for.
enum SubjectSearch<'a> {
    /// Only counts, and may stop early.
    Preview { whole_reads_left: &'a mut usize },
    /// Returns whole events and reads every candidate until its limit.
    Export,
}

/// Result of [`AnonymizationService::nanostore_subject_events`].
struct SubjectEvents {
    events: Vec<serde_json::Value>,
    /// Events that an erasure leaves because they could name someone else.
    unclear_ids: Vec<String>,
    /// Whether every candidate was read.
    complete: bool,
}

/// How many events an erasure selects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubjectEventCount {
    pub total: i64,
    /// Those of class API Activity (6003), part of `total`.
    pub cloud: i64,
    /// Events that an erasure leaves because they could name someone else. 0 with `at_most`,
    /// where they are part of `total`.
    pub unclear: i64,
    /// The numbers are an upper limit.
    pub at_most: bool,
}

/// What [`erase_pg_baselines_on_pool`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct BaselineErasure {
    erased: u64,
    /// Matching case packets that were left alone: nobody knows their owner.
    packets_without_owner: usize,
    /// The same for findings that wait for delivery.
    findings_without_owner: usize,
    /// Records left because the text could be about someone else.
    unclear: usize,
}

/// What a request leaves alone, to be told in the preview, the result and the
/// stored record.
struct ErasureGaps {
    directory_skipped: bool,
    left: BaselineErasure,
}

impl ErasureGaps {
    fn new(
        scope: &ErasureScope,
        id_type: IdentifierType,
        nanostore_mode: bool,
        left: BaselineErasure,
    ) -> Self {
        Self {
            directory_skipped: nanostore_mode
                && !scope.owns_deployment_data()
                && !matches!(id_type, IdentifierType::Ip),
            left,
        }
    }

    /// For people.
    fn notes(&self) -> Vec<String> {
        let mut notes = Vec::new();
        if self.directory_skipped {
            notes.push(
                "Not changed: the user directory (PostgreSQL user_registry). It belongs to the deployment's own tenant, not to this one".into(),
            );
        }
        if self.left.packets_without_owner > 0 {
            notes.push(format!(
                "Not erased: {} matching baseline packet(s) attached to cases. nano cannot tell which tenant they belong to. The case IDs are in the server log",
                self.left.packets_without_owner
            ));
        }
        if self.left.findings_without_owner > 0 {
            notes.push(format!(
                "Not erased: {} finding(s) that wait for delivery and may name this person. They have no tenant, so nano cannot tell whose they are. Their IDs are in the server log",
                self.left.findings_without_owner
            ));
        }
        if self.left.unclear > 0 {
            notes.push(format!(
                "Not erased: {} baseline record(s) with a longer name or an encoded text that has this one in it. It could be another person. The record IDs are in the server log",
                self.left.unclear
            ));
        }
        notes
    }

    fn note(&self) -> Option<String> {
        Some(self.notes().join(". ")).filter(|note| !note.is_empty())
    }

    /// For the stored `mutation_ids`.
    fn markers(&self) -> Vec<String> {
        let mut markers = Vec::new();
        if self.directory_skipped {
            markers.push("pg_user_registry_skipped:not_this_tenant".into());
        }
        for (marker, count) in [
            ("case_packets_skipped_unknown_owner", self.left.packets_without_owner),
            ("findings_skipped_unknown_owner", self.left.findings_without_owner),
            ("pg_baseline_records_unclear", self.left.unclear),
        ] {
            if count > 0 {
                markers.push(format!("{marker}:{count}"));
            }
        }
        markers
    }
}

#[cfg(feature = "enterprise")]
const OTHER_TENANTS_CASES_CHECK: Option<(&str, &str)> = Some((
    "public.cases",
    "SELECT EXISTS (SELECT 1 FROM public.cases WHERE baseline_packet_json IS NOT NULL \
        AND lower(btrim(COALESCE(baseline_packet_json->>'tenant_id', ''))) \
            <> ALL($1 || ARRAY['default', '']))",
));

#[cfg(not(feature = "enterprise"))]
const OTHER_TENANTS_CASES_CHECK: Option<(&str, &str)> = None;

/// Whether the installation has data or roles of a tenant that is not one of `deployment`. Rows
/// named `default` do not count: an installation that got its name later still has them.
///
/// The answer decides whether data without a tenant may be erased. So a check that fails, or a
/// table that a migration should have made and that is missing, counts as another tenant.
pub(crate) async fn other_tenants_exist(pool: &PgPool, deployment: &[String]) -> bool {
    const CHECKS: &[(&str, &str)] = &[
        (
            "public.roles",
            "SELECT EXISTS (SELECT 1 FROM public.roles WHERE lower(btrim(name)) LIKE 'tenant:%' \
                AND btrim(substr(lower(btrim(name)), 8)) <> ALL($1))",
        ),
        (
            "public.baseline_definitions",
            "SELECT EXISTS (SELECT 1 FROM public.baseline_definitions \
              WHERE lower(btrim(tenant_id)) <> ALL($1 || ARRAY['default', '']))",
        ),
        (
            "public.baseline_episodes",
            "SELECT EXISTS (SELECT 1 FROM public.baseline_episodes \
              WHERE lower(btrim(tenant_id)) <> ALL($1 || ARRAY['default', '']))",
        ),
        (
            "public.nanostore_findings_outbox",
            "SELECT EXISTS (SELECT 1 FROM public.nanostore_findings_outbox \
              WHERE lower(btrim(COALESCE(tenant_hdr, ''))) <> ALL($1 || ARRAY['default', '']))",
        ),
        (
            "public.nanostore_gdpr_erase_jobs",
            "SELECT EXISTS (SELECT 1 FROM public.nanostore_gdpr_erase_jobs \
              WHERE lower(btrim(tenant_id)) <> ALL($1 || ARRAY['default', '']))",
        ),
    ];
    // nano-spool makes this table itself, and only when it keeps its catalog in PostgreSQL. A
    // single node has no such table, so a missing one says nothing.
    const SEGMENTS: &str = "SELECT EXISTS (SELECT 1 FROM public.nanostore_segments s, unnest(s.tenant_ids) AS t(name) \
              WHERE lower(btrim(t.name)) <> ALL($1 || ARRAY['default', '']))";
    let segments: Result<bool, sqlx::Error> =
        sqlx::query_scalar("SELECT to_regclass('public.nanostore_segments') IS NOT NULL")
            .fetch_one(pool)
            .await;
    let segments = (!matches!(segments, Ok(false))).then_some(("public.nanostore_segments", SEGMENTS));
    for (table, sql) in CHECKS.iter().copied().chain(OTHER_TENANTS_CASES_CHECK).chain(segments) {
        match sqlx::query_scalar::<_, bool>(sql).bind(deployment).fetch_one(pool).await {
            Ok(false) => {}
            Ok(true) => return true,
            Err(e) => {
                warn!(table, error = %e, "GDPR: cannot tell whether other tenants exist; assuming that they do");
                return true;
            }
        }
    }
    false
}

/// The cases whose packet names the subject but not its owner, when the scope
/// may not erase those. Their IDs go to the log for the operator.
async fn case_packets_without_owner(
    pool: &PgPool,
    scope: &ErasureScope,
    subject_identifier: &str,
    salt: &str,
    subject_hash: &str,
) -> Result<Vec<String>, AnonymizationError> {
    #[cfg(feature = "enterprise")]
    {
        let episodes: bool =
            sqlx::query_scalar("SELECT to_regclass('public.baseline_episodes') IS NOT NULL")
                .fetch_one(pool)
                .await?;
        if !scope.owns_unknown_data() && episodes && cases_baseline_packet_col_exists(pool).await? {
            let subject = subject_identifier.trim().to_ascii_lowercase();
            let cases: Vec<String> = sqlx::query_scalar(PG_GDPR_CASE_PACKETS_WITHOUT_OWNER_SQL)
                .bind(&subject)
                .bind(salt)
                .bind(subject_hash.trim().to_ascii_lowercase())
                .bind(build_gdpr_token_boundary_regex(&subject))
                .fetch_all(pool)
                .await?;
            if !cases.is_empty() {
                warn!(case_ids = ?cases, "GDPR: baseline packets of these cases match, but their tenant is unknown; not erased");
            }
            return Ok(cases);
        }
    }
    let _ = (pool, scope, subject_identifier, salt, subject_hash);
    Ok(Vec::new())
}

/// Findings that wait for delivery, name the subject and have no tenant, when nano cannot tell
/// whose they are. The detection engine writes no tenant for signals of the tenant `default`.
/// With one tenant they are its own and the scope covers `default`, so the erasure job of that
/// name takes them.
const PG_GDPR_FINDINGS_WITHOUT_OWNER_SQL: &str = concat!(
    "SELECT id::text FROM public.nanostore_findings_outbox \
      WHERE delivered_at IS NULL AND COALESCE(btrim(tenant_hdr), '') = '' AND ",
    json_text_sql!("finding"),
    " ~ $1 ORDER BY id"
);

async fn findings_without_owner(
    pool: &PgPool,
    scope: &ErasureScope,
    subject_identifier: &str,
) -> Result<Vec<String>, AnonymizationError> {
    let possible = build_possible_match_regex(&subject_identifier.to_ascii_lowercase());
    let present: bool =
        sqlx::query_scalar("SELECT to_regclass('public.nanostore_findings_outbox') IS NOT NULL")
            .fetch_one(pool)
            .await?;
    if possible.is_empty() || !present || scope.owns_unknown_data() {
        return Ok(Vec::new());
    }
    let ids: Vec<String> =
        sqlx::query_scalar(PG_GDPR_FINDINGS_WITHOUT_OWNER_SQL).bind(&possible).fetch_all(pool).await?;
    if !ids.is_empty() {
        warn!(finding_ids = ?ids, "GDPR: these findings wait for delivery and may match, but they have no tenant; not erased");
    }
    Ok(ids)
}

/// `(table, SQL)` for the records of the tenant names in `$1` where the regex `$2` still finds
/// the subject after the erasure.
macro_rules! unclear_sql {
    ($table:literal, $owner:literal) => {
        (
            concat!("public.", $table),
            concat!(
                "SELECT to_jsonb(t)->>'id' FROM public.", $table, " t WHERE ", $owner, " AND ",
                json_text_sql!("to_jsonb(t) - 'id' - 'tenant_id'"),
                " ~ $2 ORDER BY 1"
            ),
        )
    };
}

const PG_GDPR_UNCLEAR_BASELINE_SQL: &[(&str, &str)] = &[
    unclear_sql!("baseline_episodes", "lower(btrim(tenant_id)) = ANY($1)"),
    unclear_sql!("baseline_episode_rulings", "lower(btrim(tenant_id)) = ANY($1)"),
    unclear_sql!("baseline_triage_trips", "lower(btrim(tenant_id)) = ANY($1)"),
    // The text of a built-in definition is nano's own.
    unclear_sql!("baseline_definitions", "lower(btrim(tenant_id)) = ANY($1) AND origin = 'custom'"),
    unclear_sql!("baseline_entity_tags", "lower(btrim(tenant_id)) = ANY($1)"),
    unclear_sql!("baseline_change_windows", "lower(btrim(tenant_id)) = ANY($1)"),
    unclear_sql!("risk_signal_outbox", "lower(btrim(tenant_id)) = ANY($1)"),
    #[cfg(feature = "enterprise")]
    unclear_sql!(
        "hunt_suppressions",
        "EXISTS (SELECT 1 FROM unnest($1) AS n(name) \
           WHERE starts_with(lower(COALESCE(fingerprint, '')), 'baseline_noise:t:' || n.name || ':') \
              OR (n.name = 'default' AND NOT starts_with(lower(COALESCE(fingerprint, '')), 'baseline_noise:t:')))"
    ),
];

#[cfg(feature = "enterprise")]
const PG_GDPR_UNCLEAR_CASE_PACKETS_SQL: &str = concat!(
    "SELECT id::text FROM public.cases WHERE baseline_packet_json IS NOT NULL AND ",
    packet_owner_sql!(),
    " = ANY($1) AND ",
    json_text_sql!("baseline_packet_json - 'tenant_id' - 'episode_id'"),
    " ~ $2 ORDER BY 1"
);

/// Counts the baseline records that an erasure left because the text could be about someone
/// else. Only their IDs go to the log.
async fn unclear_baseline_records(
    pool: &PgPool,
    scope: &ErasureScope,
    subject_identifier: &str,
) -> Result<usize, AnonymizationError> {
    let possible = build_possible_match_regex(&subject_identifier.to_ascii_lowercase());
    if possible.is_empty() {
        return Ok(0);
    }
    let mut checks = PG_GDPR_UNCLEAR_BASELINE_SQL.to_vec();
    #[cfg(feature = "enterprise")]
    if cases_baseline_packet_col_exists(pool).await? {
        let episodes: bool =
            sqlx::query_scalar("SELECT to_regclass('public.baseline_episodes') IS NOT NULL")
                .fetch_one(pool)
                .await?;
        if episodes {
            checks.push(("public.cases", PG_GDPR_UNCLEAR_CASE_PACKETS_SQL));
        }
    }
    let mut count = 0;
    for (table, sql) in checks {
        let present: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
            .bind(table)
            .fetch_one(pool)
            .await?;
        if !present {
            continue;
        }
        let ids: Vec<Option<String>> =
            sqlx::query_scalar(sql).bind(scope.names()).bind(&possible).fetch_all(pool).await?;
        if !ids.is_empty() {
            warn!(table, ids = ?ids, "GDPR: these records may match, but they could be about another person; not erased");
            count += ids.len();
        }
    }
    Ok(count)
}

#[cfg(feature = "enterprise")]
async fn cases_baseline_packet_col_exists(pool: &PgPool) -> Result<bool, AnonymizationError> {
    let exists: (bool,) = sqlx::query_as(
        "SELECT EXISTS ( \
             SELECT 1 FROM information_schema.columns \
              WHERE table_schema = 'public' \
                AND table_name = 'cases' \
                AND column_name = 'baseline_packet_json' \
         )",
    )
    .fetch_one(pool)
    .await?;
    Ok(exists.0)
}

#[cfg(not(feature = "enterprise"))]
async fn cases_baseline_packet_col_exists(_pool: &PgPool) -> Result<bool, AnonymizationError> {
    Ok(false)
}

#[cfg(feature = "enterprise")]
async fn scrub_cases_baseline_packet_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    scope: &ErasureScope,
    subject_lower: &str,
    salt: &str,
    hash_lower: &str,
    token_regex: &str,
) -> Result<u64, AnonymizationError> {
    // The packets this request does not touch must keep their owner when their
    // episode is deleted below.
    sqlx::query(PG_GDPR_STAMP_CASE_PACKET_OWNERS_SQL).execute(&mut **tx).await?;
    let scrubbed = sqlx::query(PG_GDPR_SCRUB_CASES_BASELINE_PACKET_SQL)
        .bind(subject_lower)
        .bind(salt)
        .bind(hash_lower)
        .bind(token_regex)
        .bind(scope.names())
        .bind(scope.owns_unknown_data())
        .execute(&mut **tx)
        .await?
        .rows_affected();
    Ok(scrubbed)
}

#[cfg(not(feature = "enterprise"))]
async fn scrub_cases_baseline_packet_in_tx(
    _tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    _scope: &ErasureScope,
    _subject_lower: &str,
    _salt: &str,
    _hash_lower: &str,
    _token_regex: &str,
) -> Result<u64, AnonymizationError> {
    Ok(0)
}

const PG_GDPR_SCRUB_BASELINE_DEFINITIONS_SQL: &str = "\
    UPDATE public.baseline_definitions \
       SET name = CASE \
               WHEN origin = 'custom' AND lower(COALESCE(name, '')) ~ $2 THEN '[REDACTED:GDPR]' \
               ELSE name \
           END, \
           description = CASE \
               WHEN origin = 'custom' AND lower(COALESCE(description, '')) ~ $2 THEN '[REDACTED:GDPR]' \
               ELSE description \
           END, \
           updated_by = CASE \
               WHEN updated_by IS NOT NULL AND lower(updated_by) ~ $2 THEN '[REDACTED:GDPR]' \
               ELSE updated_by \
           END, \
           enabled = CASE \
               WHEN origin = 'custom' AND spec_json IS NOT NULL AND regexp_replace(replace(lower(spec_json::text), '\\\\', chr(1)), '\\\\(u00[01][0-9a-f]|[nrtbf\"])', ' ', 'g') ~ $2 THEN FALSE \
               ELSE enabled \
           END, \
           spec_json = CASE \
               WHEN origin = 'custom' AND spec_json IS NOT NULL AND regexp_replace(replace(lower(spec_json::text), '\\\\', chr(1)), '\\\\(u00[01][0-9a-f]|[nrtbf\"])', ' ', 'g') ~ $2 THEN NULL \
               ELSE spec_json \
           END, \
           updated_at = NOW() \
     WHERE lower(btrim(tenant_id)) = $1 \
       AND $2 <> '' \
       AND ( \
           (origin = 'custom' AND ( \
               lower(COALESCE(name, '')) ~ $2 \
               OR lower(COALESCE(description, '')) ~ $2 \
               OR (spec_json IS NOT NULL AND regexp_replace(replace(lower(spec_json::text), '\\\\', chr(1)), '\\\\(u00[01][0-9a-f]|[nrtbf\"])', ' ', 'g') ~ $2) \
           )) \
           OR (updated_by IS NOT NULL AND lower(updated_by) ~ $2) \
       )";

const PG_GDPR_DELETE_BASELINE_ENTITY_TAGS_SQL: &str = "\
    DELETE FROM public.baseline_entity_tags \
     WHERE lower(btrim(tenant_id)) = $1 \
       AND ( \
           ($2 <> '' AND lower(btrim(entity_value)) = $2) \
           OR ($4 <> '' AND encode(sha256(convert_to($3 || lower(btrim(entity_value)), 'UTF8')), 'hex') = $4) \
       )";

const PG_GDPR_SCRUB_BASELINE_ENTITY_TAGS_NOTES_SQL: &str = "\
    UPDATE public.baseline_entity_tags \
       SET notes = '[REDACTED:GDPR]', \
           updated_at = NOW() \
     WHERE lower(btrim(tenant_id)) = $1 \
       AND $2 <> '' \
       AND notes IS NOT NULL \
       AND lower(notes) ~ $2";

const PG_GDPR_DELETE_BASELINE_CHANGE_WINDOWS_SQL: &str = "\
    DELETE FROM public.baseline_change_windows \
     WHERE lower(btrim(tenant_id)) = $1 \
       AND scope_kind = 'entity' \
       AND ( \
           ($2 <> '' AND lower(btrim(scope_value)) = $2) \
           OR ($4 <> '' AND encode(sha256(convert_to($3 || lower(btrim(scope_value)), 'UTF8')), 'hex') = $4) \
       )";

const PG_GDPR_SCRUB_BASELINE_CHANGE_WINDOWS_SQL: &str = "\
    UPDATE public.baseline_change_windows \
       SET title = CASE \
               WHEN lower(COALESCE(title, '')) ~ $2 THEN '[REDACTED:GDPR]' \
               ELSE title \
           END, \
           reason = CASE \
               WHEN reason IS NOT NULL AND lower(reason) ~ $2 THEN '[REDACTED:GDPR]' \
               ELSE reason \
           END, \
           scope_value = CASE \
               WHEN scope_kind = 'relation' AND lower(COALESCE(scope_value, '')) ~ $2 THEN '[REDACTED:GDPR]' \
               ELSE scope_value \
           END, \
           cancelled_at = CASE \
               WHEN scope_kind = 'relation' AND lower(COALESCE(scope_value, '')) ~ $2 AND cancelled_at IS NULL THEN NOW() \
               ELSE cancelled_at \
           END \
     WHERE lower(btrim(tenant_id)) = $1 \
       AND $2 <> '' \
       AND ( \
           lower(COALESCE(title, '')) ~ $2 \
           OR (reason IS NOT NULL AND lower(reason) ~ $2) \
           OR (scope_kind = 'relation' AND lower(COALESCE(scope_value, '')) ~ $2) \
       )";

#[cfg(feature = "enterprise")]
const PG_GDPR_DELETE_HUNT_SUPPRESSIONS_SQL: &str = "\
    DELETE FROM public.hunt_suppressions \
     WHERE ( \
           starts_with(lower(COALESCE(fingerprint, '')), 'baseline_noise:t:' || $1 || ':') \
           OR ($6 AND NOT starts_with(lower(COALESCE(fingerprint, '')), 'baseline_noise:t:')) \
       ) \
       AND ( \
           ($2 <> '' AND lower(btrim(COALESCE(entity_value, ''))) = $2) \
           OR ($4 <> '' AND COALESCE(entity_value, '') <> '' \
               AND encode(sha256(convert_to($3 || lower(btrim(entity_value)), 'UTF8')), 'hex') = $4) \
           OR ($5 <> '' AND starts_with(lower(COALESCE(fingerprint, '')), 'baseline_noise:') \
               AND substr(lower(fingerprint), 1 + length(CASE \
                       WHEN starts_with(lower(fingerprint), 'baseline_noise:t:' || $1 || ':') \
                       THEN 'baseline_noise:t:' || $1 || ':' ELSE 'baseline_noise:' END)) ~ $5) \
       )";

#[cfg(feature = "enterprise")]
const PG_GDPR_DELETE_HUNT_SUPPRESSIONS_BEHAVIORS_SQL: &str = "\
    DELETE FROM public.hunt_suppressions \
     WHERE ( \
           starts_with(lower(COALESCE(fingerprint, '')), 'baseline_noise:t:' || $1 || ':') \
           OR ($3 AND NOT starts_with(lower(COALESCE(fingerprint, '')), 'baseline_noise:t:')) \
       ) \
       AND $2 <> '' \
       AND suppressed_behaviors_json IS NOT NULL \
       AND regexp_replace(replace(lower(suppressed_behaviors_json::text), '\\\\', chr(1)), '\\\\(u00[01][0-9a-f]|[nrtbf\"])', ' ', 'g') ~ $2";

#[cfg(feature = "enterprise")]
const PG_GDPR_SCRUB_HUNT_SUPPRESSIONS_REASON_SQL: &str = "\
    UPDATE public.hunt_suppressions \
       SET reason = '[REDACTED:GDPR]' \
     WHERE ( \
           starts_with(lower(COALESCE(fingerprint, '')), 'baseline_noise:t:' || $1 || ':') \
           OR ($3 AND NOT starts_with(lower(COALESCE(fingerprint, '')), 'baseline_noise:t:')) \
       ) \
       AND $2 <> '' \
       AND reason IS NOT NULL \
       AND lower(reason) ~ $2";

#[cfg(feature = "enterprise")]
async fn hunt_suppressions_probe(pool: &PgPool) -> Result<(bool, bool), AnonymizationError> {
    let table_exists: (Option<String>,) =
        sqlx::query_as("SELECT to_regclass('public.hunt_suppressions')::text")
            .fetch_one(pool)
            .await?;
    if table_exists.0.is_none() {
        return Ok((false, false));
    }
    let behaviors_col_exists: (bool,) = sqlx::query_as(
        "SELECT EXISTS ( \
             SELECT 1 FROM information_schema.columns \
              WHERE table_schema = 'public' \
                AND table_name = 'hunt_suppressions' \
                AND column_name = 'suppressed_behaviors_json' \
         )",
    )
    .fetch_one(pool)
    .await?;
    Ok((true, behaviors_col_exists.0))
}

#[cfg(not(feature = "enterprise"))]
async fn hunt_suppressions_probe(_pool: &PgPool) -> Result<(bool, bool), AnonymizationError> {
    Ok((false, false))
}

#[cfg(feature = "enterprise")]
async fn scrub_hunt_suppressions_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    behaviors_col_exists: bool,
    tenant: &str,
    owns_unknown_data: bool,
    subject_lower: &str,
    salt: &str,
    hash_lower: &str,
    token_regex: &str,
) -> Result<u64, AnonymizationError> {
    let mut affected = sqlx::query(PG_GDPR_DELETE_HUNT_SUPPRESSIONS_SQL)
        .bind(tenant)
        .bind(subject_lower)
        .bind(salt)
        .bind(hash_lower)
        .bind(token_regex)
        .bind(owns_unknown_data)
        .execute(&mut **tx)
        .await?
        .rows_affected();

    if behaviors_col_exists && !token_regex.is_empty() {
        let deleted_behavior_supps =
            sqlx::query(PG_GDPR_DELETE_HUNT_SUPPRESSIONS_BEHAVIORS_SQL)
                .bind(tenant)
                .bind(token_regex)
                .bind(owns_unknown_data)
                .execute(&mut **tx)
                .await?
                .rows_affected();
        affected = affected.saturating_add(deleted_behavior_supps);
    }

    if !token_regex.is_empty() {
        let scrubbed_supp_reasons = sqlx::query(PG_GDPR_SCRUB_HUNT_SUPPRESSIONS_REASON_SQL)
            .bind(tenant)
            .bind(token_regex)
            .bind(owns_unknown_data)
            .execute(&mut **tx)
            .await?
            .rows_affected();
        affected = affected.saturating_add(scrubbed_supp_reasons);
    }

    Ok(affected)
}

#[cfg(not(feature = "enterprise"))]
async fn scrub_hunt_suppressions_in_tx(
    _tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    _behaviors_col_exists: bool,
    _tenant: &str,
    _owns_unknown_data: bool,
    _subject_lower: &str,
    _salt: &str,
    _hash_lower: &str,
    _token_regex: &str,
) -> Result<u64, AnonymizationError> {
    Ok(0)
}

const PG_GDPR_DELETE_RISK_SIGNAL_OUTBOX_SQL: &str = "\
    DELETE FROM public.risk_signal_outbox \
     WHERE lower(btrim(tenant_id)) = $1 \
       AND ( \
           ($2 <> '' AND lower(btrim(entity)) = $2) \
           OR ($4 <> '' AND encode(sha256(convert_to($3 || lower(btrim(entity)), 'UTF8')), 'hex') = $4) \
           OR ($5 <> '' AND regexp_replace(replace(lower(payload_json::text), '\\\\', chr(1)), '\\\\(u00[01][0-9a-f]|[nrtbf\"])', ' ', 'g') ~ $5) \
       )";

/// The request id that the tombstone and the physical job of one tenant name
/// carry. The tenant's main name has the request's own id. The job table takes
/// one row per id, so any other name gets an id worked out from the request and
/// the name: always the same one, so a retry adds nothing.
fn erasure_record_id(request_id: Uuid, main_name: &str, name: &str) -> Uuid {
    if name == main_name {
        return request_id;
    }
    let digest = Sha256::new()
        .chain_update(b"gdpr-erasure-name:")
        .chain_update(request_id.as_bytes())
        .chain_update(name.as_bytes())
        .finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    uuid::Builder::from_custom_bytes(bytes).into_uuid()
}

/// Erase / scrub all PostgreSQL continuous-baseline records (`baseline_episodes`,
/// `baseline_episode_rulings`, `baseline_triage_trips`, `baseline_definitions`,
/// `baseline_entity_tags`, `baseline_change_windows`, `hunt_suppressions`,
/// `risk_signal_outbox`, and `cases.baseline_packet_json`) matching the erased
/// `(tenant_id, subject_identifier / subject_hash)` inside a single transaction.
/// Uses lock-free `to_regclass` / `information_schema` probes so older or open-core
/// databases without migrations 436/439/440/441/9000200/9000203 remain clean no-ops.
async fn erase_pg_baselines_on_pool(
    pool: &PgPool,
    scope: &ErasureScope,
    subject_identifier: &str,
    salt: &str,
    subject_hash: &str,
) -> Result<BaselineErasure, AnonymizationError> {
    let episodes_exists: (Option<String>,) =
        sqlx::query_as("SELECT to_regclass('public.baseline_episodes')::text")
            .fetch_one(pool)
            .await?;
    let rulings_exists: (Option<String>,) =
        sqlx::query_as("SELECT to_regclass('public.baseline_episode_rulings')::text")
            .fetch_one(pool)
            .await?;
    let trips_exists: (Option<String>,) =
        sqlx::query_as("SELECT to_regclass('public.baseline_triage_trips')::text")
            .fetch_one(pool)
            .await?;
    let definitions_exists: (Option<String>,) =
        sqlx::query_as("SELECT to_regclass('public.baseline_definitions')::text")
            .fetch_one(pool)
            .await?;
    let entity_tags_exists: (Option<String>,) =
        sqlx::query_as("SELECT to_regclass('public.baseline_entity_tags')::text")
            .fetch_one(pool)
            .await?;
    let change_windows_exists: (Option<String>,) =
        sqlx::query_as("SELECT to_regclass('public.baseline_change_windows')::text")
            .fetch_one(pool)
            .await?;
    let (hunt_suppressions_exists, hunt_supp_behaviors_col_exists) =
        hunt_suppressions_probe(pool).await?;
    let risk_outbox_exists: (Option<String>,) =
        sqlx::query_as("SELECT to_regclass('public.risk_signal_outbox')::text")
            .fetch_one(pool)
            .await?;
    let cases_packet_col_exists = cases_baseline_packet_col_exists(pool).await?;
    let rulings_snapshot_col_exists: (bool,) = if rulings_exists.0.is_some() {
        sqlx::query_as(
            "SELECT EXISTS ( \
                 SELECT 1 FROM information_schema.columns \
                  WHERE table_schema = 'public' \
                    AND table_name = 'baseline_episode_rulings' \
                    AND column_name = 'ruled_behaviors_json' \
             )",
        )
        .fetch_one(pool)
        .await?
    } else {
        (false,)
    };

    if episodes_exists.0.is_none()
        && rulings_exists.0.is_none()
        && trips_exists.0.is_none()
        && definitions_exists.0.is_none()
        && entity_tags_exists.0.is_none()
        && change_windows_exists.0.is_none()
        && !hunt_suppressions_exists
        && risk_outbox_exists.0.is_none()
        && !cases_packet_col_exists
    {
        return Ok(BaselineErasure {
            findings_without_owner: findings_without_owner(pool, scope, subject_identifier).await?.len(),
            ..BaselineErasure::default()
        });
    }

    let subject_lower = subject_identifier.trim().to_ascii_lowercase();
    let hash_lower = subject_hash.trim().to_ascii_lowercase();
    let token_regex = build_gdpr_token_boundary_regex(&subject_lower);
    let mut total_affected = 0u64;

    let mut tx = pool.begin().await?;

    // First: an older packet names its owner only through its episode.
    if cases_packet_col_exists && episodes_exists.0.is_some() {
        let scrubbed_cases = scrub_cases_baseline_packet_in_tx(
            &mut tx,
            scope,
            &subject_lower,
            salt,
            &hash_lower,
            &token_regex,
        )
        .await?;
        total_affected = total_affected.saturating_add(scrubbed_cases);
    }

    for tenant in scope.names().iter().cloned() {
        if episodes_exists.0.is_some() {
            // ON DELETE CASCADE on `baseline_episode_rulings` and `baseline_triage_trips`
            // deletes child rows for every deleted episode in the same transaction.
            let deleted = sqlx::query(PG_GDPR_DELETE_BASELINE_EPISODES_SQL)
                .bind(&tenant)
                .bind(&subject_lower)
                .bind(salt)
                .bind(&hash_lower)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            total_affected = total_affected.saturating_add(deleted);

            if !token_regex.is_empty() {
                let scrubbed = sqlx::query(PG_GDPR_SCRUB_REMAINING_BASELINE_EPISODES_SQL)
                    .bind(&tenant)
                    .bind(&token_regex)
                    .execute(&mut *tx)
                    .await?
                    .rows_affected();
                total_affected = total_affected.saturating_add(scrubbed);
            }
        }

        if rulings_exists.0.is_some() {
            let deleted_rulings = sqlx::query(PG_GDPR_DELETE_BASELINE_RULINGS_SQL)
                .bind(&tenant)
                .bind(&subject_lower)
                .bind(salt)
                .bind(&hash_lower)
                .bind(&token_regex)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            total_affected = total_affected.saturating_add(deleted_rulings);

            if rulings_snapshot_col_exists.0 && !token_regex.is_empty() {
                let deleted_snapshot_rulings = sqlx::query(PG_GDPR_DELETE_BASELINE_RULINGS_SNAPSHOT_SQL)
                    .bind(&tenant)
                    .bind(&token_regex)
                    .execute(&mut *tx)
                    .await?
                    .rows_affected();
                total_affected = total_affected.saturating_add(deleted_snapshot_rulings);
            }
        }

        if trips_exists.0.is_some() {
            let deleted_trips = sqlx::query(PG_GDPR_DELETE_BASELINE_TRIPS_SQL)
                .bind(&tenant)
                .bind(&token_regex)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            total_affected = total_affected.saturating_add(deleted_trips);
        }

        if definitions_exists.0.is_some() && !token_regex.is_empty() {
            let scrubbed_defs = sqlx::query(PG_GDPR_SCRUB_BASELINE_DEFINITIONS_SQL)
                .bind(&tenant)
                .bind(&token_regex)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            total_affected = total_affected.saturating_add(scrubbed_defs);
        }

        if entity_tags_exists.0.is_some() {
            let deleted_tags = sqlx::query(PG_GDPR_DELETE_BASELINE_ENTITY_TAGS_SQL)
                .bind(&tenant)
                .bind(&subject_lower)
                .bind(salt)
                .bind(&hash_lower)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            total_affected = total_affected.saturating_add(deleted_tags);

            if !token_regex.is_empty() {
                let scrubbed_tag_notes = sqlx::query(PG_GDPR_SCRUB_BASELINE_ENTITY_TAGS_NOTES_SQL)
                    .bind(&tenant)
                    .bind(&token_regex)
                    .execute(&mut *tx)
                    .await?
                    .rows_affected();
                total_affected = total_affected.saturating_add(scrubbed_tag_notes);
            }
        }

        if change_windows_exists.0.is_some() {
            let deleted_windows = sqlx::query(PG_GDPR_DELETE_BASELINE_CHANGE_WINDOWS_SQL)
                .bind(&tenant)
                .bind(&subject_lower)
                .bind(salt)
                .bind(&hash_lower)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            total_affected = total_affected.saturating_add(deleted_windows);

            if !token_regex.is_empty() {
                let scrubbed_windows = sqlx::query(PG_GDPR_SCRUB_BASELINE_CHANGE_WINDOWS_SQL)
                    .bind(&tenant)
                    .bind(&token_regex)
                    .execute(&mut *tx)
                    .await?
                    .rows_affected();
                total_affected = total_affected.saturating_add(scrubbed_windows);
            }
        }

        if hunt_suppressions_exists {
            let hunt_supp_affected = scrub_hunt_suppressions_in_tx(
                &mut tx,
                hunt_supp_behaviors_col_exists,
                &tenant,
                scope.owns_unknown_data(),
                &subject_lower,
                salt,
                &hash_lower,
                &token_regex,
            )
            .await?;
            total_affected = total_affected.saturating_add(hunt_supp_affected);
        }

        if risk_outbox_exists.0.is_some() {
            let deleted_outbox = sqlx::query(PG_GDPR_DELETE_RISK_SIGNAL_OUTBOX_SQL)
                .bind(&tenant)
                .bind(&subject_lower)
                .bind(salt)
                .bind(&hash_lower)
                .bind(&token_regex)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            total_affected = total_affected.saturating_add(deleted_outbox);
        }
    }

    tx.commit().await?;
    let without_owner =
        case_packets_without_owner(pool, scope, subject_identifier, salt, subject_hash).await?;
    Ok(BaselineErasure {
        erased: total_affected,
        packets_without_owner: without_owner.len(),
        findings_without_owner: findings_without_owner(pool, scope, subject_identifier).await?.len(),
        unclear: unclear_baseline_records(pool, scope, subject_identifier).await?,
    })
}

// =========================================================================
// Internal row types
// =========================================================================

#[derive(Debug, clickhouse::Row, serde::Deserialize)]
struct CountRow {
    #[serde(rename = "count()")]
    count: u64,
}

#[derive(Debug, sqlx::FromRow)]
struct AnonymizationRow {
    id: Uuid,
    identifier_type: String,
    identifier_hash: String,
    status: String,
    logs_affected: i64,
    identity_observations_affected: i64,
    cloud_activity_affected: i64,
    user_registry_affected: i64,
    mutation_ids: serde_json::Value,
    justification: Option<String>,
    error_message: Option<String>,
    requested_by: Option<Uuid>,
    created_at: chrono::DateTime<chrono::Utc>,
    started_at: Option<chrono::DateTime<chrono::Utc>>,
    completed_at: Option<chrono::DateTime<chrono::Utc>>,
}

impl From<AnonymizationRow> for AnonymizationRequest {
    fn from(row: AnonymizationRow) -> Self {
        Self {
            id: row.id,
            identifier_type: match row.identifier_type.as_str() {
                "username" => IdentifierType::Username,
                "email" => IdentifierType::Email,
                "ip" => IdentifierType::Ip,
                _ => IdentifierType::Username,
            },
            identifier_hash: row.identifier_hash,
            status: match row.status.as_str() {
                "pending" => AnonymizationStatus::Pending,
                "running" => AnonymizationStatus::Running,
                "completed" => AnonymizationStatus::Completed,
                "failed" => AnonymizationStatus::Failed,
                _ => AnonymizationStatus::Pending,
            },
            logs_affected: row.logs_affected,
            identity_observations_affected: row.identity_observations_affected,
            cloud_activity_affected: row.cloud_activity_affected,
            user_registry_affected: row.user_registry_affected,
            mutation_ids: row.mutation_ids,
            justification: row.justification,
            error_message: row.error_message,
            requested_by: row.requested_by,
            created_at: row.created_at,
            started_at: row.started_at,
            completed_at: row.completed_at,
        }
    }
}

/// NAN-1262: regression coverage for the OCSF erasure SQL generation (NAN-1259).
/// The full mutation (event scrub + materialized-column recompute) is validated
/// against live CH by hand; these lock the *generated SQL shape* so the OCSF
/// branch can't silently regress, and assert the UDM branch stays byte-identical.
#[cfg(test)]
mod ocsf_anonymization_tests {
    use super::AnonymizationService as A;

    use crate::gdpr::ErasureScope;

    /// A tenant that is not the deployment's own.
    fn tenant_only(tenant: &str) -> ErasureScope {
        ErasureScope::new(tenant, true, &["deployment".to_string()], true)
    }

    #[test]
    fn quote_anon_col_dotted_vs_reserved_vs_bare() {
        // dotted OCSF columns are double-quoted (else CH reads `a.b` as table.col)
        assert_eq!(A::quote_anon_col("user.name"), "\"user.name\"");
        assert_eq!(A::quote_anon_col("src_endpoint.ip"), "\"src_endpoint.ip\"");
        // the UDM `user` reserved word keeps its backticks (byte-identical)
        assert_eq!(A::quote_anon_col("user"), "`user`");
        // plain UDM columns stay bare
        assert_eq!(A::quote_anon_col("src_ip"), "src_ip");
    }

    #[test]
    fn hash_match_where_joins_columns_with_salted_hash() {
        let w = A::build_hash_match_where(&["user.name", "actor.user.name"], "SALT", "HASH");
        assert!(w.contains("lower(hex(SHA256(concat('SALT', lower(\"user.name\"))))) = 'HASH'"));
        assert!(w.contains("lower(hex(SHA256(concat('SALT', lower(\"actor.user.name\"))))) = 'HASH'"));
        assert!(w.contains(" OR "));
    }

    #[test]
    fn ocsf_erasure_matches_subject_on_dotted_identity_columns() {
        // NAN-1443: OCSF erasure no longer rewrites the `event` JSON — `event` is
        // EPHEMERAL and every PII column is MATERIALIZED from it, so a mutation
        // can neither rewrite nor re-derive it. Erasure now DELETEs the subject's
        // rows, matched by the dotted OCSF identity columns via
        // `build_hash_match_where`. Lock that match shape here.
        let w = A::build_hash_match_where(&["user.name", "actor.user.name"], "SALT", "HASH");
        assert!(
            w.contains("lower(hex(SHA256(concat('SALT', lower(\"user.name\"))))) = 'HASH'"),
            "must match the dotted OCSF user column: {w}"
        );
        assert!(w.contains("\"actor.user.name\""), "got: {w}");
        // The generic free-text rewrite helper is unchanged and still serves the
        // UDM message/ext path (see `freetext_replace_udm_unchanged`).
        let e = A::build_freetext_replace("message", &["user"], "SALT", "HASH");
        assert!(e.starts_with("message = if("), "got: {e}");
    }

    #[test]
    fn freetext_replace_udm_unchanged() {
        // UDM `ext` path: reads/writes `ext`, backticks the `user` column, never
        // references `event` — byte-identical to pre-OCSF behavior.
        let ext = A::build_freetext_replace("ext", &["user", "src_user"], "SALT", "HASH");
        assert!(ext.starts_with("ext = if("));
        assert!(ext.contains("toString(ext)"));
        assert!(ext.contains("`user`"));
        assert!(!ext.contains("event"));
        // UDM `message` path reads the bare column.
        let msg = A::build_freetext_replace("message", &["user"], "SALT", "HASH");
        assert!(msg.starts_with("message = if("));
        assert!(msg.contains("`message`"));
        assert!(!msg.contains("toString(ext)") && !msg.contains("event"));
    }

    #[tokio::test]
    async fn nanostore_gdpr_estimation_routes_through_search_service_without_clickhouse() {
        use crate::gdpr::SubjectEventCount;
        use crate::auth::ScopeSet;
        use crate::db::DualPool;
        use crate::gdpr::IdentifierType;
        use crate::search::service::{
            sql_only_service_for_tests, DynamicFieldBucket, DynamicFieldInventory, FieldStatsOutcome,
            RawSqlAuditAccess,
        };
        use crate::search::{
            ExternalSearchExecutor, FieldValueInfo, RawSqlRequest, SearchError, SearchRequest,
            SearchResponse, TimeRangeInput,
        };
        use async_trait::async_trait;
        use std::sync::{Arc, Mutex};

        #[derive(Default)]
        struct RecordingExecutor {
            queries: Mutex<Vec<(String, String)>>,
            whole_reads: std::sync::atomic::AtomicUsize,
        }

        #[async_trait]
        impl ExternalSearchExecutor for RecordingExecutor {
            async fn execute_search(
                &self,
                request: SearchRequest,
                _scope: &ScopeSet,
            ) -> Result<SearchResponse, SearchError> {
                let tenant = crate::search::external_executor::current_gdpr_tenant();
                self.queries.lock().unwrap().push((tenant.unwrap_or_default(), request.query.clone()));
                let tenant = self.queries.lock().unwrap().last().unwrap().0.clone();
                // `busy` has far too many candidates. The rows of `hidden` do not show the subject.
                let total = if tenant == "busy" { 500_000 } else { 0 };
                // One cloud event, one other event, and one of another person.
                let results = if tenant == "busy" || tenant == "hidden" {
                    let rows = if request.dataset.as_deref() == Some("logs") { 150 } else { 0 };
                    (0..rows).map(|n| serde_json::json!({"id": format!("e{n}"), "class_uid": 3002})).collect()
                } else if request.dataset.as_deref() == Some("logs") {
                    vec![
                        serde_json::json!({"id": "p1", "class_uid": 6003, "actor": {"user": {"name": "Alice", "email_addr": "alice@example.com"}}}),
                        serde_json::json!({"id": "p2", "class_uid": 3002, "message": "alice, alice@example.com, 203.0.113.5"}),
                        serde_json::json!({"id": "p3", "class_uid": 3002, "message": "mary.alice@example.com.au 203.0.113.50"}),
                    ]
                } else {
                    Vec::new()
                };
                Ok(SearchResponse {
                    total_count: total.max(results.len() as u64),
                    results,
                    execution_time_ms: 1,
                    server_wall_ms: Some(1),
                    queue_wait_ms: None,
                    fields: Vec::new(),
                    generated_sql: None,
                    histogram: None,
                    warnings: None,
                    cost_score: None,
                    display_type: None,
                    column_order: None,
                    truncated: false,
                    deep_scan: None,
                })
            }

            async fn get_field_stats(
                &self,
                _query: &str,
                _time_range: &TimeRangeInput,
                _requested_columns: Option<&[String]>,
                _dataset: Option<&str>,
                _scope: &ScopeSet,
            ) -> Result<FieldStatsOutcome, SearchError> {
                unimplemented!()
            }

            async fn get_field_values(
                &self,
                _field: &str,
                _query: &str,
                _time_range: &TimeRangeInput,
                _limit: usize,
                _dataset: Option<&str>,
                _scope: &ScopeSet,
            ) -> Result<Vec<FieldValueInfo>, SearchError> {
                unimplemented!()
            }

            async fn fetch_log_by_id(
                &self,
                id: &str,
                _time_range: Option<&TimeRangeInput>,
                _source_type: Option<&str>,
                _scope: &ScopeSet,
            ) -> Result<Option<serde_json::Value>, SearchError> {
                self.whole_reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                // The events of `hidden` cannot be read any more.
                Ok(match id {
                    "p1" => Some(serde_json::json!({"class_uid": 6003, "actor": {"user": {"name": "Alice", "email_addr": "alice@example.com"}}})),
                    "p2" => Some(serde_json::json!({"class_uid": 3002, "message": "alice, alice@example.com, 203.0.113.5"})),
                    "p3" => Some(serde_json::json!({"class_uid": 3002, "message": "mary.alice@example.com.au 203.0.113.50"})),
                    _ => None,
                })
            }

            async fn get_dynamic_field_inventory(
                &self,
                _bucket: DynamicFieldBucket,
                _query: Option<&str>,
                _time_range: Option<&TimeRangeInput>,
                _scope: &ScopeSet,
            ) -> Result<DynamicFieldInventory, SearchError> {
                unimplemented!()
            }

            async fn explain(
                &self,
                _query: &str,
                _time_range: &TimeRangeInput,
                _table_view: bool,
                _dataset: Option<&str>,
                _scope: &ScopeSet,
            ) -> Result<String, SearchError> {
                unimplemented!()
            }

            async fn execute_raw_sql(
                &self,
                _request: RawSqlRequest,
                _scope: &ScopeSet,
                _audit: RawSqlAuditAccess,
            ) -> Result<SearchResponse, SearchError> {
                unimplemented!()
            }
        }

        let stub = Arc::new(RecordingExecutor::default());
        let search_svc = sql_only_service_for_tests("ocsf").with_external_executor(stub.clone());
        let dual = DualPool::new_lazy_standalone("postgres://127.0.0.1:1/unused").unwrap();
        let pg = dual.postgres().clone();

        let svc = A::new(pg, dual).with_search_service(search_svc);
        assert!(svc.is_nanostore_mode());

        for (id_type, value, total, cloud, unclear) in [
            (IdentifierType::Username, "Alice", 2, 1, 1),
            (IdentifierType::Email, "Alice@Example.com", 2, 1, 1),
            (IdentifierType::Ip, "203.0.113.5", 1, 0, 0),
        ] {
            let count = svc
                .count_subject_events_for_tenant(" Acme ", id_type, value)
                .await
                .expect("nanostore count must succeed without ClickHouse");
            assert_eq!(count, SubjectEventCount { total, cloud, unclear, at_most: false }, "{value}");
        }

        let recorded = stub.queries.lock().unwrap().clone();
        assert!(!recorded.is_empty());
        for (tenant, query) in &recorded {
            assert_eq!(tenant, "acme", "the search is bound to the tenant");
            assert!(!query.contains("tenant_id"), "events without the field count too: {query}");
        }
        assert!(recorded[0].1.contains("\"alice\""));
        assert!(recorded[2].1.contains("\"alice@example.com\""));
        assert!(recorded[2].1.contains("\"alice%40example.com\""));

        // Far too many candidates: the first page tells, and no event is read.
        let reads = || stub.whole_reads.load(std::sync::atomic::Ordering::SeqCst);
        let before = reads();
        let busy = svc.count_subject_events_for_tenant("busy", IdentifierType::Username, "alice").await.unwrap();
        assert!(busy.at_most);
        assert_eq!(reads(), before);

        // An event that cannot be read is unclear. Both names of a tenant share one limit.
        let mut left = super::MAX_WHOLE_EVENT_READS;
        let mut count = async || {
            svc.count_subject_events("hidden", IdentifierType::Username, "alice", &mut left).await.unwrap()
        };
        assert_eq!(count().await, SubjectEventCount { total: 0, cloud: 0, unclear: 150, at_most: false });
        assert!(count().await.at_most);
        assert_eq!(reads(), before + 150);

        // The export covers every name of the tenant, as the preview and the erasure do.
        let everything = ScopeSet::unrestricted();
        let names = ["acme".to_string(), "default".to_string()];
        assert_eq!(svc.export_events(&names, "alice", &everything, 50).await.unwrap().len(), 4);
        assert_eq!(svc.export_events(&names, "alice", &everything, 3).await.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn gdpr_nanostore_erasure_redacts_erased_tenant_and_leaves_other_tenants_untouched() {
        use super::{NanostoreErasureStore, StagedGdprTombstone};
        use crate::auth::ScopeSet;
        use crate::db::DualPool;
        use crate::gdpr::{AnonymizationError, AnonymizationRequest, AnonymizationStatus, IdentifierType};
        use crate::search::external_executor::{
            with_gdpr_tenant, GdprRedactingExternalExecutor, GdprRedactionCache, GdprTombstone,
            GDPR_REDACTED_PLACEHOLDER,
        };
        use crate::search::service::{
            sql_only_service_for_tests, DynamicFieldBucket, DynamicFieldInventory, FieldStatsOutcome,
            RawSqlAuditAccess,
        };
        use crate::search::{
            ExternalSearchExecutor, FieldValueInfo, RawSqlRequest, SearchError, SearchRequest,
            SearchResponse, TimeRangeInput,
        };
        use async_trait::async_trait;
        use chrono::Utc;
        use std::collections::HashMap;
        use std::sync::{Arc, Mutex};
        use uuid::Uuid;

        struct InMemoryErasureStore {
            staged: Mutex<HashMap<Uuid, StagedGdprTombstone>>,
            active: Mutex<Vec<GdprTombstone>>,
            statuses: Mutex<HashMap<Uuid, AnonymizationStatus>>,
        }

        impl InMemoryErasureStore {
            fn with_staged(staged: StagedGdprTombstone, req_id: Uuid) -> Self {
                let mut map = HashMap::new();
                map.insert(req_id, staged);
                Self {
                    staged: Mutex::new(map),
                    active: Mutex::new(Vec::new()),
                    statuses: Mutex::new(HashMap::new()),
                }
            }
        }

        #[async_trait]
        impl NanostoreErasureStore for InMemoryErasureStore {
            async fn ensure_tombstones_table(&self) -> Result<(), AnonymizationError> {
                Ok(())
            }
            async fn find_staged_tombstone_any_tenant(
                &self,
                request_id: Uuid,
            ) -> Result<Option<StagedGdprTombstone>, AnonymizationError> {
                Ok(self.staged.lock().unwrap().get(&request_id).cloned())
            }
            async fn persist_and_complete_erasure(
                &self,
                request: &AnonymizationRequest,
                _scope: &ErasureScope,
                _tombstone_id: Uuid,
                tombstone: &GdprTombstone,
                mutation_ids: &serde_json::Value,
                _note: Option<&str>,
            ) -> Result<AnonymizationRequest, AnonymizationError> {
                self.active.lock().unwrap().push(tombstone.clone());
                self.statuses
                    .lock()
                    .unwrap()
                    .insert(request.id, AnonymizationStatus::Completed);
                let mut done = request.clone();
                done.status = AnonymizationStatus::Completed;
                done.completed_at = Some(Utc::now());
                done.mutation_ids = mutation_ids.clone();
                Ok(done)
            }
            async fn mark_request_failed(
                &self,
                request_id: Uuid,
                _error_message: &str,
                _mutation_ids: &serde_json::Value,
            ) -> Result<(), AnonymizationError> {
                self.statuses
                    .lock()
                    .unwrap()
                    .insert(request_id, AnonymizationStatus::Failed);
                Ok(())
            }
        }

        struct MultiTenantStubExecutor {
            recorded_queries: Mutex<Vec<String>>,
        }

        #[async_trait]
        impl ExternalSearchExecutor for MultiTenantStubExecutor {
            async fn execute_search(
                &self,
                request: SearchRequest,
                _scope: &ScopeSet,
            ) -> Result<SearchResponse, SearchError> {
                self.recorded_queries.lock().unwrap().push(request.query.clone());
                let rows = vec![
                    serde_json::json!({
                        "tenant_id": "tenant-a",
                        "user": { "name": "alice", "email_addr": "alice@example.com" },
                        "message": "Login by alice@example.com from 198.51.100.7"
                    }),
                    serde_json::json!({
                        "tenant_id": "tenant-b",
                        "user": { "name": "alice", "email_addr": "alice@example.com" },
                        "message": "Login by alice@example.com from 198.51.100.7"
                    }),
                ];
                // The real executor reads only the bound tenant's segments.
                let tenant = crate::search::external_executor::current_gdpr_tenant().unwrap_or_default();
                let filtered: Vec<serde_json::Value> = rows
                    .into_iter()
                    .filter(|r| r["tenant_id"] == tenant && request.dataset.as_deref() == Some("logs"))
                    .collect();
                Ok(SearchResponse {
                    total_count: filtered.len() as u64,
                    results: filtered,
                    execution_time_ms: 1,
                    server_wall_ms: Some(1),
                    queue_wait_ms: None,
                    fields: Vec::new(),
                    generated_sql: None,
                    histogram: None,
                    warnings: None,
                    cost_score: None,
                    display_type: None,
                    column_order: None,
                    truncated: false,
                    deep_scan: None,
                })
            }
            async fn get_field_stats(&self, _: &str, _: &TimeRangeInput, _: Option<&[String]>, _: Option<&str>, _: &ScopeSet) -> Result<FieldStatsOutcome, SearchError> { unimplemented!() }
            async fn get_field_values(&self, _: &str, _: &str, _: &TimeRangeInput, _: usize, _: Option<&str>, _: &ScopeSet) -> Result<Vec<FieldValueInfo>, SearchError> { unimplemented!() }
            async fn fetch_log_by_id(&self, _: &str, _: Option<&TimeRangeInput>, _: Option<&str>, _: &ScopeSet) -> Result<Option<serde_json::Value>, SearchError> { unimplemented!() }
            async fn get_dynamic_field_inventory(&self, _: DynamicFieldBucket, _: Option<&str>, _: Option<&TimeRangeInput>, _: &ScopeSet) -> Result<DynamicFieldInventory, SearchError> { unimplemented!() }
            async fn explain(&self, _: &str, _: &TimeRangeInput, _: bool, _: Option<&str>, _: &ScopeSet) -> Result<String, SearchError> { unimplemented!() }
            async fn execute_raw_sql(&self, _: RawSqlRequest, _: &ScopeSet, _: RawSqlAuditAccess) -> Result<SearchResponse, SearchError> { unimplemented!() }
        }

        let cache = Arc::new(GdprRedactionCache::new(std::time::Duration::from_secs(30)));
        let raw_exec = Arc::new(MultiTenantStubExecutor {
            recorded_queries: Mutex::new(Vec::new()),
        });
        let redacting_exec: Arc<dyn ExternalSearchExecutor> =
            Arc::new(GdprRedactingExternalExecutor::new(raw_exec.clone(), Arc::clone(&cache)));
        let search_svc =
            sql_only_service_for_tests("ocsf").with_external_executor(redacting_exec.clone());

        let dual = DualPool::new_lazy_standalone("postgres://127.0.0.1:1/unused").unwrap();
        let pg = dual.postgres().clone();
        let svc = A::new(pg, dual)
            .with_search_service(search_svc.clone())
            .with_redaction_cache(Arc::clone(&cache));

        let req_id = Uuid::now_v7();
        let salt = "test-gdpr-salt";
        let hash = A::salted_hash("alice@example.com", salt);
        let req = AnonymizationRequest {
            id: req_id,
            identifier_type: IdentifierType::Email,
            identifier_hash: hash.clone(),
            status: AnonymizationStatus::Running,
            logs_affected: 12,
            identity_observations_affected: 0,
            cloud_activity_affected: 3,
            user_registry_affected: 0,
            mutation_ids: serde_json::json!([]),
            justification: Some("Art. 17 test".to_string()),
            error_message: None,
            requested_by: None,
            created_at: Utc::now(),
            started_at: Some(Utc::now()),
            completed_at: None,
        };
        let store = InMemoryErasureStore::with_staged(
            StagedGdprTombstone {
                id: Uuid::now_v7(),
                tenant_id: "tenant-a".to_string(),
                subject_identifier: "alice@example.com".to_string(),
                subject_type: "email".to_string(),
                subject_hash: hash,
            },
            req_id,
        );

        let completed = svc
            .execute_nanostore_erasure_with_store(&store, &tenant_only("tenant-a"), &req, salt, None)
            .await
            .expect("erasure must persist tombstone and complete");
        assert_eq!(completed.status, AnonymizationStatus::Completed);
        assert_eq!(store.active.lock().unwrap().len(), 1);
        let meta = completed.mutation_ids.as_array().unwrap();
        assert!(meta.iter().any(|v| v == "redaction_mode:read_time_tombstone"));
        assert!(meta.iter().any(|v| v == "tenant_id:tenant-a"));
        assert!(meta.iter().any(|v| v == "matched_count:15"));

        // (a) Subsequent reads for tenant-a MUST redact alice@example.com.
        let now = Utc::now();
        let tenant_a_resp = with_gdpr_tenant(
            "tenant-a",
            search_svc.search(
                SearchRequest {
                    query: "tenant_id=\"tenant-a\"".to_string(),
                    time_range: TimeRangeInput::new(now - chrono::Duration::hours(1), now),
                    limit: Some(10),
                    offset: Some(0),
                    include_sql: Some(false),
                    skip_histogram: true,
                    skip_field_stats: true,
                    use_cache: false,
                    table_view: false,
                    request_id: None,
                    async_mode: false,
                    priority: None,
                    dataset: Some("logs".to_string()),
                    deep_scan: None,
                },
                &ScopeSet::unrestricted(),
            ),
        )
        .await
        .unwrap();
        assert_eq!(tenant_a_resp.results.len(), 1);
        assert_eq!(
            tenant_a_resp.results[0]["user"]["email_addr"],
            GDPR_REDACTED_PLACEHOLDER
        );
        assert!(
            tenant_a_resp.results[0]["message"]
                .as_str()
                .unwrap()
                .contains(GDPR_REDACTED_PLACEHOLDER)
        );
        assert!(
            !tenant_a_resp.results[0]["message"]
                .as_str()
                .unwrap()
                .contains("alice@example.com")
        );

        // (b) Identical PII string in tenant-b MUST remain completely untouched,
        // and DSAR export for tenant-b MUST strictly scope to tenant-b.
        let tenant_b_dsar = svc
            .export_subject_data_for_tenant(
                "tenant-b",
                IdentifierType::Email,
                "alice@example.com",
                &ScopeSet::unrestricted(),
                50,
            )
            .await
            .unwrap();
        assert_eq!(tenant_b_dsar.len(), 1);
        assert_eq!(tenant_b_dsar[0]["tenant_id"], "tenant-b");
        assert_eq!(tenant_b_dsar[0]["user"]["email_addr"], "alice@example.com");
        assert!(
            tenant_b_dsar[0]["message"]
                .as_str()
                .unwrap()
                .contains("alice@example.com")
        );
    }

    #[tokio::test]
    async fn gdpr_nanostore_erasure_db_failure_never_marks_completed_or_activates_tombstone() {
        use super::{NanostoreErasureStore, PgNanostoreErasureStore, StagedGdprTombstone};
        use crate::db::DualPool;
        use crate::gdpr::{AnonymizationError, AnonymizationRequest, AnonymizationStatus, IdentifierType};
        use crate::search::external_executor::{GdprRedactionCache, GdprTombstone};
        use async_trait::async_trait;
        use chrono::Utc;
        use std::sync::{Arc, Mutex};
        use uuid::Uuid;

        struct FailingErasureStore {
            staged: Option<StagedGdprTombstone>,
            failed_calls: Mutex<Vec<(Uuid, String)>>,
        }

        #[async_trait]
        impl NanostoreErasureStore for FailingErasureStore {
            async fn ensure_tombstones_table(&self) -> Result<(), AnonymizationError> {
                Ok(())
            }
            async fn find_staged_tombstone_any_tenant(
                &self,
                _request_id: Uuid,
            ) -> Result<Option<StagedGdprTombstone>, AnonymizationError> {
                Ok(self.staged.clone())
            }
            async fn persist_and_complete_erasure(
                &self,
                _request: &AnonymizationRequest,
                _scope: &ErasureScope,
                _tombstone_id: Uuid,
                _tombstone: &GdprTombstone,
                _mutation_ids: &serde_json::Value,
                _note: Option<&str>,
            ) -> Result<AnonymizationRequest, AnonymizationError> {
                Err(AnonymizationError::ClickHouse(
                    "simulated PG tombstone write failure".to_string(),
                ))
            }
            async fn mark_request_failed(
                &self,
                request_id: Uuid,
                error_message: &str,
                _mutation_ids: &serde_json::Value,
            ) -> Result<(), AnonymizationError> {
                self.failed_calls
                    .lock()
                    .unwrap()
                    .push((request_id, error_message.to_string()));
                Ok(())
            }
        }

        let cache = Arc::new(GdprRedactionCache::new(std::time::Duration::from_secs(30)));
        let dual = DualPool::new_lazy_standalone("postgres://127.0.0.1:1/unused").unwrap();
        let pg = dual.postgres().clone();
        let svc = A::new(pg.clone(), dual).with_redaction_cache(Arc::clone(&cache));

        let req_id = Uuid::now_v7();
        let salt = "fail-salt";
        let hash = A::salted_hash("bob@example.com", salt);
        let req = AnonymizationRequest {
            id: req_id,
            identifier_type: IdentifierType::Email,
            identifier_hash: hash.clone(),
            status: AnonymizationStatus::Running,
            logs_affected: 5,
            identity_observations_affected: 0,
            cloud_activity_affected: 0,
            user_registry_affected: 0,
            mutation_ids: serde_json::json!([]),
            justification: None,
            error_message: None,
            requested_by: None,
            created_at: Utc::now(),
            started_at: Some(Utc::now()),
            completed_at: None,
        };

        // 1. DB persistence error -> MUST return Err, record failed status, and NOT activate cache.
        let store = FailingErasureStore {
            staged: Some(StagedGdprTombstone {
                id: Uuid::now_v7(),
                tenant_id: "tenant-a".to_string(),
                subject_identifier: "bob@example.com".to_string(),
                subject_type: "email".to_string(),
                subject_hash: hash.clone(),
            }),
            failed_calls: Mutex::new(Vec::new()),
        };
        let err = svc
            .execute_nanostore_erasure_with_store(&store, &tenant_only("tenant-a"), &req, salt, None)
            .await
            .expect_err("DB write failure must NOT falsely mark request completed");
        assert!(err.to_string().contains("simulated PG tombstone write failure"));
        assert_eq!(store.failed_calls.lock().unwrap().len(), 1);
        assert!(
            cache.tombstones_for_tenant("tenant-a").await.is_empty(),
            "unpersisted tombstone must never be activated in read-time redaction cache"
        );

        // 2. Cross-tenant execution attempt -> MUST be denied fail-closed WITHOUT
        //    mutating the victim tenant's request status to `'failed'`.
        let cross_err = svc
            .execute_nanostore_erasure_with_store(&store, &tenant_only("tenant-b"), &req, salt, None)
            .await
            .expect_err("cross-tenant erasure execution must be rejected");
        assert!(cross_err.to_string().contains("Cross-tenant"));
        assert_eq!(
            store.failed_calls.lock().unwrap().len(),
            1,
            "cross-tenant denial must not mark the victim tenant's request failed"
        );
        assert!(cache.tombstones_for_tenant("tenant-b").await.is_empty());

        // 3. Real PgNanostoreErasureStore against unreachable PG pool fails closed.
        let fast_dead_pg = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(250))
            .connect_lazy("postgres://127.0.0.1:1/unused")
            .unwrap();
        let pg_store = PgNanostoreErasureStore { pool: &fast_dead_pg };
        assert!(
            svc.execute_nanostore_erasure_with_store(
                &pg_store,
                &tenant_only("tenant-a"),
                &req,
                salt,
                Some("bob@example.com"),
            )
            .await
            .is_err(),
            "unreachable PG pool must prevent marking completed"
        );
        assert!(cache.tombstones_for_tenant("tenant-a").await.is_empty());
    }

    #[test]
    fn gdpr_subject_identifier_is_masked_in_debug_and_error_logs() {
        use super::StagedGdprTombstone;
        use uuid::Uuid;

        let staged = StagedGdprTombstone {
            id: Uuid::now_v7(),
            tenant_id: "tenant-a".to_string(),
            subject_identifier: "secret.person@example.com".to_string(),
            subject_type: "email".to_string(),
            subject_hash: "0123456789abcdef0123456789abcdef".to_string(),
        };
        let dbg = format!("{staged:?}");
        assert!(
            !dbg.contains("secret.person@example.com"),
            "StagedGdprTombstone Debug must never leak raw PII: {dbg}"
        );
        assert!(dbg.contains("sha256:0123456789ab..."), "got: {dbg}");

        let scrubbed = A::scrub_subject_from_error(
            "PG constraint violation for SECRET.PERSON@EXAMPLE.COM on row 1",
            "secret.person@example.com",
        );
        assert!(!scrubbed.to_ascii_lowercase().contains("secret.person@example.com"));
        assert!(scrubbed.contains("[REDACTED:GDPR]"));

        let masked = A::mask_subject_for_log("alice@example.com", "");
        assert!(masked.starts_with("sha256:"));
        assert!(!masked.contains("alice"));
    }

    #[test]
    fn rc16_gdpr_ocsf_predicates_include_uid_device_ip_and_email_addr() {
        use crate::gdpr::IdentifierType;

        // Nanostore searches the whole event, so `user.uid` and `device.ip` need no list
        // (`the_preview_the_export_and_the_erasure_select_the_same_events` in nanosiem-api).
        // ClickHouse OCSF Email estimation and DELETE match user.email_addr + actor.user.email_addr
        let ch_email_where = A::ocsf_ch_estimate_logs_where(IdentifierType::Email, "alice@example.com");
        assert!(ch_email_where.contains("lower(\"user.email_addr\") = 'alice@example.com'"));
        assert!(ch_email_where.contains("lower(\"actor.user.email_addr\") = 'alice@example.com'"));
        let ch_email_cols = A::ocsf_ch_user_delete_columns(IdentifierType::Email);
        assert!(ch_email_cols.contains(&"user.email_addr"));
        assert!(ch_email_cols.contains(&"actor.user.email_addr"));

        let ch_user_cols = A::ocsf_ch_user_delete_columns(IdentifierType::Username);
        assert!(ch_user_cols.contains(&"user.uid"));
        assert!(ch_user_cols.contains(&"actor.user.uid"));

        let ch_ip_cols = A::ocsf_ch_user_delete_columns(IdentifierType::Ip);
        assert!(ch_ip_cols.contains(&"device.ip"));
    }

    #[test]
    fn rc16_gdpr_splits_nanostore_cloud_counts_without_double_counting() {
        // 17 total matching OCSF logs including 4 class_uid=6003 cloud events -> 13 non-cloud + 4 cloud = 17
        let (logs, cloud) = A::split_nanostore_log_and_cloud_counts(17, 4);
        assert_eq!(logs, 13);
        assert_eq!(cloud, 4);
        assert_eq!(logs + cloud, 17);

        // Edge case: cloud > total due to concurrent ingest window saturates cleanly at 0
        let (logs2, cloud2) = A::split_nanostore_log_and_cloud_counts(2, 5);
        assert_eq!(logs2, 0);
        assert_eq!(cloud2, 5);
    }

    #[test]
    fn rc16_gdpr_pg_user_registry_anonymize_sql_covers_username_and_email() {
        use crate::gdpr::IdentifierType;

        let user_sql = A::build_pg_user_registry_anonymize_sql(IdentifierType::Username)
            .expect("username must produce PG UPDATE");
        assert!(user_sql.contains("UPDATE public.user_registry"));
        assert!(user_sql.contains("username = $1"));
        assert!(user_sql.contains("upn = $1"));
        assert!(user_sql.contains("account_status = 'anonymized'"));
        assert!(user_sql.contains("sha256(convert_to($2 || lower(username), 'UTF8'))"));

        let email_sql = A::build_pg_user_registry_anonymize_sql(IdentifierType::Email)
            .expect("email must produce PG UPDATE");
        assert!(email_sql.contains("email = $1"));
        assert!(email_sql.contains("sha256(convert_to($2 || lower(email), 'UTF8'))"));

        assert!(A::build_pg_user_registry_anonymize_sql(IdentifierType::Ip).is_none());
    }

    #[tokio::test]
    async fn rc16_gdpr_nanostore_erasure_anonymizes_pg_user_registry_and_records_count() {
        use super::{NanostoreErasureStore, StagedGdprTombstone};
        use crate::db::DualPool;
        use crate::gdpr::{AnonymizationError, AnonymizationRequest, AnonymizationStatus, IdentifierType};
        use crate::search::external_executor::{GdprRedactionCache, GdprTombstone};
        use async_trait::async_trait;
        use chrono::Utc;
        use std::sync::{Arc, Mutex};
        use uuid::Uuid;

        struct UserRegistryRecordingStore {
            staged: StagedGdprTombstone,
            pg_anonymized_calls: Mutex<Vec<(String, String, IdentifierType)>>,
        }

        #[async_trait]
        impl NanostoreErasureStore for UserRegistryRecordingStore {
            async fn ensure_tombstones_table(&self) -> Result<(), AnonymizationError> {
                Ok(())
            }
            async fn find_staged_tombstone_any_tenant(
                &self,
                _request_id: Uuid,
            ) -> Result<Option<StagedGdprTombstone>, AnonymizationError> {
                Ok(Some(self.staged.clone()))
            }
            async fn anonymize_pg_user_registry(
                &self,
                scope: &ErasureScope,
                salt: &str,
                request: &AnonymizationRequest,
            ) -> Result<u64, AnonymizationError> {
                self.pg_anonymized_calls
                    .lock()
                    .unwrap()
                    .push((scope.tenant().to_string(), salt.to_string(), request.identifier_type));
                Ok(2)
            }
            async fn persist_and_complete_erasure(
                &self,
                request: &AnonymizationRequest,
                _scope: &ErasureScope,
                _tombstone_id: Uuid,
                _tombstone: &GdprTombstone,
                mutation_ids: &serde_json::Value,
                _note: Option<&str>,
            ) -> Result<AnonymizationRequest, AnonymizationError> {
                let mut done = request.clone();
                done.status = AnonymizationStatus::Completed;
                done.completed_at = Some(Utc::now());
                done.mutation_ids = mutation_ids.clone();
                Ok(done)
            }
            async fn mark_request_failed(
                &self,
                _request_id: Uuid,
                _error_message: &str,
                _mutation_ids: &serde_json::Value,
            ) -> Result<(), AnonymizationError> {
                Ok(())
            }
        }

        let cache = Arc::new(GdprRedactionCache::new(std::time::Duration::from_secs(30)));
        let dual = DualPool::new_lazy_standalone("postgres://127.0.0.1:1/unused").unwrap();
        let pg = dual.postgres().clone();
        let svc = A::new(pg, dual).with_redaction_cache(Arc::clone(&cache));

        let req_id = Uuid::now_v7();
        let salt = "rc16-salt";
        let hash = A::salted_hash("carol@example.com", salt);
        let req = AnonymizationRequest {
            id: req_id,
            identifier_type: IdentifierType::Email,
            identifier_hash: hash.clone(),
            status: AnonymizationStatus::Running,
            logs_affected: 10,
            identity_observations_affected: 0,
            cloud_activity_affected: 3,
            user_registry_affected: 2,
            mutation_ids: serde_json::json!([]),
            justification: None,
            error_message: None,
            requested_by: None,
            created_at: Utc::now(),
            started_at: Some(Utc::now()),
            completed_at: None,
        };
        let store = UserRegistryRecordingStore {
            staged: StagedGdprTombstone {
                id: Uuid::now_v7(),
                tenant_id: "tenant-a".to_string(),
                subject_identifier: "carol@example.com".to_string(),
                subject_type: "email".to_string(),
                subject_hash: hash,
            },
            pg_anonymized_calls: Mutex::new(Vec::new()),
        };

        let completed = svc
            .execute_nanostore_erasure_with_store(&store, &tenant_only("tenant-a"), &req, salt, None)
            .await
            .expect("nanostore erasure must anonymize PG user_registry and complete");

        let calls = store.pg_anonymized_calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0],
            ("tenant-a".to_string(), "rc16-salt".to_string(), IdentifierType::Email)
        );
        let meta = completed.mutation_ids.as_array().unwrap();
        assert!(meta.iter().any(|v| v == "pg_user_registry:2"), "got: {meta:?}");
        assert!(meta.iter().any(|v| v == "matched_count:15"), "got: {meta:?}");
    }

    /// Every store has to look for the same subject, and nano-spool only gets a hash of the
    /// decoded one (NAN-6332).
    #[test]
    fn a_subject_has_one_spelling_in_every_store() {
        use crate::gdpr::{nanostore_jobs::gdpr_fold, IdentifierType};
        for (id_type, typed, stored) in [
            (IdentifierType::Ip, "2001:0DB8:0:0:0:0:0:1", "2001:db8::1"),
            (IdentifierType::Ip, "0:0:0:0:0:ffff:10.0.0.1", "::ffff:10.0.0.1"),
            (IdentifierType::Ip, "10.0.0.1", "10.0.0.1"),
            (IdentifierType::Email, "50%off@corp.local", "50%off@corp.local"),
            (IdentifierType::Username, " John Doe ", "John Doe"),
        ] {
            let got = A::standard_identifier(id_type, typed).unwrap();
            assert_eq!(got, stored);
            assert_eq!(gdpr_fold(&got), got.to_ascii_lowercase(), "decoding does not change it");
        }
        for (id_type, bad) in [
            (IdentifierType::Email, "a%20b@corp.local"),
            (IdentifierType::Email, "user%2f1@corp.local"),
            (IdentifierType::Username, "john  doe"),
        ] {
            let err = A::standard_identifier(id_type, bad).unwrap_err().to_string();
            assert!(err.contains("%20") && err.contains("two spaces"), "{bad}: {err}");
        }
    }

    #[test]
    fn gdpr_email_validation_accepts_rfc5322_local_part_chars_and_rejects_unsafe_input() {
        use crate::gdpr::IdentifierType;

        // Legitimate RFC 5322 emails (including `$ * ? ^ { } |` local-part chars) stay accepted
        // because ClickHouse free-text erasure escapes all RE2 metacharacters.
        for ok in [
            "alice@example.com",
            "alice+tag.1_2-3@sub.example.co.uk",
            "user!#%&=~/@example.org",
            "admin$@example.com",
            "^ops@example.com",
            "user{a}@example.com",
            "user}1@example.com",
            "ops|sec@example.com",
        ] {
            assert!(
                A::validate_identifier(IdentifierType::Email, ok).is_ok(),
                "expected valid RFC 5322 email `{ok}` to be accepted"
            );
        }

        // nPL glob wildcards (`*`, `?`), control chars, whitespace, quotes, backslashes,
        // angle brackets, parens, and SQL delimiters remain strictly rejected.
        for bad in [
            "user*ops@example.com",
            "a*@example.com",
            "user?1@example.com",
            "user\\@example.com",
            "user'@example.com",
            "user\"@example.com",
            "user`@example.com",
            "user name@example.com",
            "user\n@example.com",
            "user\r@example.com",
            "user\t@example.com",
            "user\0@example.com",
            "<alice@example.com>",
            "user(a)@example.com",
            "user[a]@example.com",
            "user;drop@example.com",
            "user,bob@example.com",
        ] {
            assert!(
                A::validate_identifier(IdentifierType::Email, bad).is_err(),
                "expected unsafe email `{bad}` to be rejected"
            );
        }
    }

    #[test]
    fn build_freetext_replace_escapes_all_re2_metacharacters() {
        let sql = A::build_freetext_replace("message", &["user"], "SALT", "HASH");
        // Uses ClickHouse replaceRegexpAll metacharacter escaping instead of partial replaceAll('.', '+').
        assert!(
            sql.contains(r"replaceRegexpAll(multiIf("),
            "expected replaceRegexpAll escaping helper in SQL: {sql}"
        );
        assert!(
            sql.contains(r"'([\\\\.^$|?*+()\\[\\]{}])', '\\\\\\1'"),
            "expected complete RE2 metacharacter class and replacement in SQL: {sql}"
        );

        // Simulate ClickHouse SQL string-literal unescaping (`\\` -> `\`) and verify
        // the resulting RE2 regex safely escapes EVERY RE2 metacharacter (including all
        // newly allowed RFC 5322 email local-part chars `$ * ? ^ { } |`) without
        // corrupting unrelated text or failing regex compilation.
        let runtime_meta_re = regex::Regex::new(r"([\\.\^$|?*+()\[\]{}])")
            .expect("RE2 metacharacter class must compile");
        for payload in [
            "|@example.com",
            "a|.*@example.com",
            "admin$@example.com",
            "user*ops@example.com",
            "user?1@example.com",
            "^ops@example.com",
            "user{1}@example.com",
            "ops|sec@example.com",
            r"evil\user+(test)[0]^$?*",
        ] {
            let escaped = runtime_meta_re.replace_all(payload, r"\$1");
            let compiled = regex::Regex::new(&format!("(?i){escaped}"))
                .expect("escaped identifier must compile cleanly in RE2");
            let log_line = format!(r#"{{"other":"keep-me","target":"{}"}}"#, payload.to_uppercase());
            let rewritten = compiled.replace_all(&log_line, "ANON_HASH");
            assert!(
                rewritten.contains(r#""other":"keep-me""#),
                "unrelated JSON content must never be corrupted for `{payload}`: {rewritten}"
            );
            assert!(
                rewritten.contains(r#""target":"ANON_HASH""#),
                "literal subject `{payload}` must be replaced case-insensitively: {rewritten}"
            );
        }
    }

    #[test]
    fn gdpr_pg_baseline_erasure_sql_covers_all_tables_and_token_boundary_matching() {
        assert!(super::PG_GDPR_DELETE_BASELINE_EPISODES_SQL.contains("DELETE FROM public.baseline_episodes"));
        assert!(super::PG_GDPR_DELETE_BASELINE_EPISODES_SQL.contains("lower(btrim(tenant_id)) = $1"));
        assert!(super::PG_GDPR_DELETE_BASELINE_EPISODES_SQL.contains("measurements_json"));
        assert!(super::PG_GDPR_DELETE_BASELINE_EPISODES_SQL.contains("attackerIps"));
        assert!(super::PG_GDPR_DELETE_BASELINE_EPISODES_SQL.contains("sha256("));

        assert!(super::PG_GDPR_SCRUB_REMAINING_BASELINE_EPISODES_SQL.contains("UPDATE public.baseline_episodes"));
        assert!(super::PG_GDPR_SCRUB_REMAINING_BASELINE_EPISODES_SQL.contains("triage_packet_json"));
        assert!(super::PG_GDPR_SCRUB_REMAINING_BASELINE_EPISODES_SQL.contains("front_door_attribution_json"));
        assert!(
            !super::PG_GDPR_SCRUB_REMAINING_BASELINE_EPISODES_SQL.contains("strpos("),
            "must use token-boundary regex instead of overly broad strpos()"
        );

        assert!(super::PG_GDPR_DELETE_BASELINE_RULINGS_SQL.contains("DELETE FROM public.baseline_episode_rulings"));
        assert!(super::PG_GDPR_DELETE_BASELINE_RULINGS_SQL.contains("lower(btrim(tenant_id)) = $1"));
        assert!(super::PG_GDPR_DELETE_BASELINE_RULINGS_SNAPSHOT_SQL.contains("ruled_behaviors_json"));

        assert!(super::PG_GDPR_DELETE_BASELINE_TRIPS_SQL.contains("DELETE FROM public.baseline_triage_trips"));
        assert!(super::PG_GDPR_DELETE_BASELINE_TRIPS_SQL.contains("lower(btrim(tenant_id)) = $1"));

        #[cfg(feature = "enterprise")]
        {
            assert!(super::PG_GDPR_SCRUB_CASES_BASELINE_PACKET_SQL.contains("UPDATE public.cases"));
            assert!(super::PG_GDPR_SCRUB_CASES_BASELINE_PACKET_SQL.contains("baseline_packet_json = NULL"));
            assert!(super::PG_GDPR_SCRUB_CASES_BASELINE_PACKET_SQL.contains("other_ep.tenant_id"));
        }

        assert!(super::PG_GDPR_SCRUB_BASELINE_DEFINITIONS_SQL.contains("UPDATE public.baseline_definitions"));
        assert!(super::PG_GDPR_SCRUB_BASELINE_DEFINITIONS_SQL.contains("origin = 'custom'"));
        assert!(super::PG_GDPR_SCRUB_BASELINE_DEFINITIONS_SQL.contains("spec_json"));

        // Migration 441 + 9000203 tables: baseline_entity_tags, baseline_change_windows, hunt_suppressions.
        assert!(super::PG_GDPR_DELETE_BASELINE_ENTITY_TAGS_SQL.contains("DELETE FROM public.baseline_entity_tags"));
        assert!(super::PG_GDPR_DELETE_BASELINE_ENTITY_TAGS_SQL.contains("lower(btrim(tenant_id)) = $1"));
        assert!(super::PG_GDPR_DELETE_BASELINE_ENTITY_TAGS_SQL.contains("lower(btrim(entity_value)) = $2"));
        assert!(super::PG_GDPR_DELETE_BASELINE_ENTITY_TAGS_SQL.contains("sha256("));
        assert!(super::PG_GDPR_SCRUB_BASELINE_ENTITY_TAGS_NOTES_SQL.contains("UPDATE public.baseline_entity_tags"));
        assert!(super::PG_GDPR_SCRUB_BASELINE_ENTITY_TAGS_NOTES_SQL.contains("notes = '[REDACTED:GDPR]'"));

        assert!(super::PG_GDPR_DELETE_BASELINE_CHANGE_WINDOWS_SQL.contains("DELETE FROM public.baseline_change_windows"));
        assert!(super::PG_GDPR_DELETE_BASELINE_CHANGE_WINDOWS_SQL.contains("lower(btrim(tenant_id)) = $1"));
        assert!(super::PG_GDPR_DELETE_BASELINE_CHANGE_WINDOWS_SQL.contains("scope_kind = 'entity'"));
        assert!(super::PG_GDPR_DELETE_BASELINE_CHANGE_WINDOWS_SQL.contains("lower(btrim(scope_value)) = $2"));
        assert!(super::PG_GDPR_SCRUB_BASELINE_CHANGE_WINDOWS_SQL.contains("UPDATE public.baseline_change_windows"));
        assert!(super::PG_GDPR_SCRUB_BASELINE_CHANGE_WINDOWS_SQL.contains("WHEN lower(COALESCE(title, '')) ~ $2"));
        assert!(super::PG_GDPR_SCRUB_BASELINE_CHANGE_WINDOWS_SQL.contains("WHEN reason IS NOT NULL AND lower(reason) ~ $2"));

        #[cfg(feature = "enterprise")]
        {
            assert!(super::PG_GDPR_DELETE_HUNT_SUPPRESSIONS_SQL.contains("DELETE FROM public.hunt_suppressions"));
            assert!(super::PG_GDPR_DELETE_HUNT_SUPPRESSIONS_SQL.contains("baseline_noise:t:"));
            assert!(super::PG_GDPR_DELETE_HUNT_SUPPRESSIONS_SQL.contains("lower(btrim(COALESCE(entity_value, ''))) = $2"));
            assert!(super::PG_GDPR_DELETE_HUNT_SUPPRESSIONS_SQL.contains("sha256("));
            assert!(
                !super::PG_GDPR_DELETE_HUNT_SUPPRESSIONS_SQL.contains("tenant_id"),
                "hunt_suppressions has no tenant_id column; tenant isolation must use fingerprint namespace"
            );
            assert!(super::PG_GDPR_DELETE_HUNT_SUPPRESSIONS_BEHAVIORS_SQL.contains("DELETE FROM public.hunt_suppressions"));
            assert!(super::PG_GDPR_DELETE_HUNT_SUPPRESSIONS_BEHAVIORS_SQL.contains("suppressed_behaviors_json::text"));
            assert!(super::PG_GDPR_SCRUB_HUNT_SUPPRESSIONS_REASON_SQL.contains("UPDATE public.hunt_suppressions"));
            assert!(super::PG_GDPR_SCRUB_HUNT_SUPPRESSIONS_REASON_SQL.contains("reason = '[REDACTED:GDPR]'"));
        }

        // Verify token-boundary regex avoids false-positive substring scrubs while catching exact tokens.
        let al_re = regex::Regex::new(&super::build_gdpr_token_boundary_regex("al")).unwrap();
        assert!(!al_re.is_match("alert on global escalated episode for alice"));
        assert!(al_re.is_match(r#"{"subject":"al","reason":"approved"}"#));
        assert!(al_re.is_match("custom_slug::v1::al"));
        // NAN-6332: this is another person's address, or at least not certainly the user `al`.
        assert!(!al_re.is_match("user al@corp.example signed in"));

        let ip_re = regex::Regex::new(&super::build_gdpr_token_boundary_regex("10.0.0.1")).unwrap();
        assert!(!ip_re.is_match(r#"{"ip":"10.0.0.100"}"#));
        assert!(!ip_re.is_match(r#"{"ip":"110.0.0.1"}"#));
        assert!(ip_re.is_match(r#"{"ip":"10.0.0.1"}"#));
        assert!(ip_re.is_match("egress 10.0.0.1:443"));

        let v6_re = regex::Regex::new(&super::build_gdpr_token_boundary_regex("2001:db8::1")).unwrap();
        assert!(!v6_re.is_match(r#"{"ip":"2001:db8::10"}"#));
        assert!(!v6_re.is_match(r#"{"ip":"2001:db8::1:2"}"#));
        assert!(v6_re.is_match(r#"{"ip":"2001:db8::1"}"#));
    }
}

#[cfg(test)]
#[path = "tenant_scope_db_tests.rs"]
mod tenant_scope_db_tests;
