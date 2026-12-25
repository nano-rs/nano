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

use super::{
    AnonymizationError, AnonymizationPreview, AnonymizationRequest, AnonymizationStatus,
    IdentifierType,
};
use std::sync::{Arc, RwLock};

use chrono::{Duration, Utc};

use crate::auth::ScopeSet;
use crate::db::dual_pool::{on_cluster_clause, TableNames};
use crate::db::DualPool;
use crate::schema::{SchemaId, SchemaProfile};
use crate::search::external_executor::{
    extract_row_tenant_id, global_gdpr_redaction_cache, install_gdpr_redaction_pool,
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
        let tenant = normalize_gdpr_tenant_id(tenant_id);
        let trimmed = identifier_value.trim();
        if trimmed.is_empty() {
            return Err(AnonymizationError::InvalidIdentifier(
                "Identifier cannot be empty".into(),
            ));
        }
        Self::validate_identifier(identifier_type, trimmed)?;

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
            limitations,
        ) = if nanostore_mode {
            let total_logs = self
                .estimate_logs_nanostore_for_tenant(&tenant, identifier_type, trimmed)
                .await?;
            let cloud = self
                .estimate_cloud_activity_nanostore_for_tenant(&tenant, identifier_type, trimmed)
                .await?;
            let (logs, cloud) = Self::split_nanostore_log_and_cloud_counts(total_logs, cloud);
            let user_reg = self
                .estimate_pg_user_registry(identifier_type, trimmed)
                .await?;
            (
                logs,
                0,
                cloud,
                user_reg,
                vec![
                    "Process GUIDs are derived from host+pid, not user data — unaffected".into(),
                    "nanostore segments are immutable; execution activates a durable tenant-scoped GDPR erasure tombstone for immediate read-time PII redaction ([REDACTED:GDPR]) and queues background physical segment rewrite, after which the tombstone identifier is scrubbed; PostgreSQL user_registry entries are anonymized directly".into(),
                ],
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
        let tenant = normalize_gdpr_tenant_id(tenant_id);
        let salt = self.load_salt().await?;
        self.redaction_cache.set_salt(salt.clone());

        // In nanostore mode, verify tenant ownership before transitioning
        // pending -> running so a cross-tenant caller cannot mutate another
        // tenant's request row.
        if self.is_nanostore_mode() {
            self.ensure_tombstones_table().await?;
            let store = PgNanostoreErasureStore { pool: &self.pool };
            if let Some(staged) = store.find_staged_tombstone_any_tenant(request_id).await? {
                if normalize_gdpr_tenant_id(&staged.tenant_id) != tenant {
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

        if self.is_nanostore_mode() {
            let store = PgNanostoreErasureStore { pool: &self.pool };
            return self
                .execute_nanostore_erasure_with_store(
                    &store,
                    &tenant,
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
            match erase_pg_baselines_on_pool(&self.pool, &tenant, "", &salt, anon_value).await {
                Ok(erased) if erased > 0 => {
                    mutation_ids.push(format!("pg_baseline_episodes:{erased}"));
                }
                Ok(_) => {}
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
                    SET status = 'completed', completed_at = NOW(), mutation_ids = $2
                    WHERE id = $1
                    "#,
                )
                .bind(request_id)
                .bind(serde_json::json!(mutation_ids))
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

    /// Validate identifier value to prevent SQL injection in ClickHouse queries.
    /// Since estimation queries use string interpolation (ClickHouse client
    /// limitations), we enforce strict character whitelists per identifier type.
    fn validate_identifier(id_type: IdentifierType, value: &str) -> Result<(), AnonymizationError> {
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

    /// Build a tenant-scoped OCSF nPL predicate matching a data subject in nanostore mode.
    fn build_nanostore_subject_predicate_for_tenant(
        tenant_id: &str,
        id_type: IdentifierType,
        value: &str,
    ) -> String {
        let escaped_tenant = Self::escape_npl_string(&normalize_gdpr_tenant_id(tenant_id));
        let escaped = Self::escape_npl_string(&value.to_lowercase());
        match id_type {
            IdentifierType::Username => format!(
                "tenant_id=\"{escaped_tenant}\" (user.name=\"{escaped}\" OR actor.user.name=\"{escaped}\" OR user.uid=\"{escaped}\" OR actor.user.uid=\"{escaped}\")"
            ),
            IdentifierType::Email => format!(
                "tenant_id=\"{escaped_tenant}\" (user.email_addr=\"{escaped}\" OR actor.user.email_addr=\"{escaped}\" OR user.name=\"{escaped}\" OR actor.user.name=\"{escaped}\")"
            ),
            IdentifierType::Ip => format!(
                "tenant_id=\"{escaped_tenant}\" (src_endpoint.ip=\"{escaped}\" OR dst_endpoint.ip=\"{escaped}\" OR device.ip=\"{escaped}\")"
            ),
        }
    }

    /// Build a tenant-scoped OCSF nPL count query for GDPR log estimation in nanostore mode.
    fn build_nanostore_logs_count_query_for_tenant(
        tenant_id: &str,
        id_type: IdentifierType,
        value: &str,
    ) -> String {
        format!(
            "{} | stats count",
            Self::build_nanostore_subject_predicate_for_tenant(tenant_id, id_type, value)
        )
    }

    /// Build a tenant-scoped OCSF nPL count query for cloud/API activity estimation in nanostore mode.
    fn build_nanostore_cloud_count_query_for_tenant(
        tenant_id: &str,
        id_type: IdentifierType,
        value: &str,
    ) -> Option<String> {
        match id_type {
            IdentifierType::Username | IdentifierType::Email => Some(format!(
                "class_uid=6003 {} | stats count",
                Self::build_nanostore_subject_predicate_for_tenant(tenant_id, id_type, value)
            )),
            IdentifierType::Ip => None,
        }
    }

    async fn nanostore_count_for_tenant(
        &self,
        tenant_id: &str,
        query: &str,
    ) -> Result<i64, AnonymizationError> {
        let tenant = normalize_gdpr_tenant_id(tenant_id);
        let Some(svc) = self.effective_search_service() else {
            return Err(AnonymizationError::ClickHouse(
                "nanostore SearchService is not wired for GDPR estimation".to_string(),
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
            time_range: TimeRangeInput::new(
                now - Duration::days(3650),
                now + Duration::minutes(5),
            ),
            limit: Some(1),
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
        };
        let resp = with_gdpr_tenant(tenant, svc.search(req, &ScopeSet::unrestricted()))
            .await
            .map_err(|e| AnonymizationError::ClickHouse(format!("nanostore search: {e}")))?;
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

    async fn estimate_logs_nanostore_for_tenant(
        &self,
        tenant_id: &str,
        id_type: IdentifierType,
        value: &str,
    ) -> Result<i64, AnonymizationError> {
        let query = Self::build_nanostore_logs_count_query_for_tenant(tenant_id, id_type, value);
        self.nanostore_count_for_tenant(tenant_id, &query).await
    }

    async fn estimate_cloud_activity_nanostore_for_tenant(
        &self,
        tenant_id: &str,
        id_type: IdentifierType,
        value: &str,
    ) -> Result<i64, AnonymizationError> {
        let Some(query) =
            Self::build_nanostore_cloud_count_query_for_tenant(tenant_id, id_type, value)
        else {
            return Ok(0);
        };
        self.nanostore_count_for_tenant(tenant_id, &query).await
    }

    #[cfg_attr(not(test), allow(dead_code))]
    async fn estimate_logs_nanostore(
        &self,
        id_type: IdentifierType,
        value: &str,
    ) -> Result<i64, AnonymizationError> {
        let tenant_id = self.effective_tenant_id();
        self.estimate_logs_nanostore_for_tenant(&tenant_id, id_type, value)
            .await
    }

    #[cfg_attr(not(test), allow(dead_code))]
    async fn estimate_cloud_activity_nanostore(
        &self,
        id_type: IdentifierType,
        value: &str,
    ) -> Result<i64, AnonymizationError> {
        let tenant_id = self.effective_tenant_id();
        self.estimate_cloud_activity_nanostore_for_tenant(&tenant_id, id_type, value)
            .await
    }

    /// Execute a strictly tenant-scoped GDPR DSAR export over `SearchService`.
    ///
    /// Both the nPL query (`tenant_id="..."`) and the active GDPR redaction
    /// context are bound to `tenant_id`, and any returned row carrying a
    /// mismatched tenant identifier is dropped fail-closed (never cross-tenant).
    pub async fn export_subject_data_for_tenant(
        &self,
        tenant_id: &str,
        identifier_type: IdentifierType,
        identifier_value: &str,
        scope: &ScopeSet,
        limit: usize,
    ) -> Result<Vec<serde_json::Value>, AnonymizationError> {
        let tenant = normalize_gdpr_tenant_id(tenant_id);
        let trimmed = identifier_value.trim();
        if trimmed.is_empty() {
            return Err(AnonymizationError::InvalidIdentifier(
                "Identifier cannot be empty".into(),
            ));
        }
        Self::validate_identifier(identifier_type, trimmed)?;

        let Some(svc) = self.effective_search_service() else {
            return Err(AnonymizationError::ClickHouse(
                "nanostore SearchService is not wired for GDPR DSAR export".to_string(),
            ));
        };
        if !svc.has_external_executor() {
            return Err(AnonymizationError::ClickHouse(
                "nanostore external search executor is not attached to SearchService".to_string(),
            ));
        }

        let query =
            Self::build_nanostore_subject_predicate_for_tenant(&tenant, identifier_type, trimmed);
        let now = Utc::now();
        let req = SearchRequest {
            query,
            time_range: TimeRangeInput::new(
                now - Duration::days(3650),
                now + Duration::minutes(5),
            ),
            limit: Some(limit.clamp(1, 10_000)),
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
        };

        let resp = with_gdpr_tenant(tenant.clone(), svc.search(req, scope))
            .await
            .map_err(|e| AnonymizationError::ClickHouse(format!("nanostore DSAR export: {e}")))?;

        Ok(resp
            .results
            .into_iter()
            .filter(|row| {
                extract_row_tenant_id(row)
                    .map(|row_tenant| normalize_gdpr_tenant_id(&row_tenant) == tenant)
                    .unwrap_or(true)
            })
            .collect())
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
        tenant_id: &str,
        request: &AnonymizationRequest,
        salt: &str,
        explicit_subject_identifier: Option<&str>,
    ) -> Result<AnonymizationRequest, AnonymizationError> {
        const NANOSTORE_GDPR_REDACTION_MODE: &str = "read_time_tombstone";

        let tenant = normalize_gdpr_tenant_id(tenant_id);
        let persist_result: Result<
            (AnonymizationRequest, Uuid, GdprTombstone, i64),
            AnonymizationError,
        > = async {
            store.ensure_tombstones_table().await?;
            let staged = store.find_staged_tombstone_any_tenant(request.id).await?;
            if let Some(ref existing) = staged {
                if normalize_gdpr_tenant_id(&existing.tenant_id) != tenant {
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
                .anonymize_pg_user_registry(salt, request)
                .await?;
            let pg_baselines_erased = store
                .erase_pg_baselines(&tenant, &subject_identifier, salt, &subject_hash)
                .await?;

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
            if pg_baselines_erased > 0 {
                mutation_entries.push(serde_json::Value::String(format!(
                    "pg_baseline_episodes:{pg_baselines_erased}"
                )));
            }
            let mutation_ids = serde_json::Value::Array(mutation_entries);

            let completed = store
                .persist_and_complete_erasure(
                    request,
                    &tenant,
                    tombstone_id,
                    &tombstone,
                    &mutation_ids,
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
                self.redaction_cache.record_active_tombstone(tombstone);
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
    async fn estimate_pg_user_registry(
        &self,
        id_type: IdentifierType,
        value: &str,
    ) -> Result<i64, AnonymizationError> {
        if matches!(id_type, IdentifierType::Ip) {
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
        _salt: &str,
        _request: &AnonymizationRequest,
    ) -> Result<u64, AnonymizationError> {
        Ok(0)
    }
    async fn erase_pg_baselines(
        &self,
        _tenant_id: &str,
        _subject_identifier: &str,
        _salt: &str,
        _subject_hash: &str,
    ) -> Result<u64, AnonymizationError> {
        Ok(0)
    }
    async fn persist_and_complete_erasure(
        &self,
        request: &AnonymizationRequest,
        tenant_id: &str,
        tombstone_id: Uuid,
        tombstone: &GdprTombstone,
        mutation_ids: &serde_json::Value,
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
        salt: &str,
        request: &AnonymizationRequest,
    ) -> Result<u64, AnonymizationError> {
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
        tenant_id: &str,
        subject_identifier: &str,
        salt: &str,
        subject_hash: &str,
    ) -> Result<u64, AnonymizationError> {
        erase_pg_baselines_on_pool(self.pool, tenant_id, subject_identifier, salt, subject_hash)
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
        tenant_id: &str,
        tombstone_id: Uuid,
        tombstone: &GdprTombstone,
        mutation_ids: &serde_json::Value,
    ) -> Result<AnonymizationRequest, AnonymizationError> {
        let mut tx = self.pool.begin().await?;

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
        .bind(tombstone_id)
        .bind(tenant_id)
        .bind(&tombstone.subject_identifier)
        .bind(&tombstone.subject_type)
        .bind(request.id)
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
        .bind(request.id)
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
            super::nanostore_jobs::enqueue_in_tx(&mut tx, request.id, tenant_id, subject, "redact_fields")
                .await?;
        }

        let completed_row = sqlx::query_as::<_, AnonymizationRow>(
            r#"
            UPDATE gdpr_anonymization_requests
            SET status = 'completed', completed_at = NOW(), mutation_ids = $2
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

/// Build a PostgreSQL POSIX ERE token-boundary regex matching `subject_lower` as an
/// exact identifier token rather than an unconstrained substring (so erasing `"al"`
/// does NOT scrub `"alert"` / `"global"`, and erasing `"10.0.0.1"` does NOT scrub
/// `"10.0.0.100"`).
///
/// Returns `""` when `subject_lower` is blank.
pub(crate) fn build_gdpr_token_boundary_regex(subject_lower: &str) -> String {
    let trimmed = subject_lower.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let mut escaped = String::with_capacity(trimmed.len() + 8);
    for ch in trimmed.chars() {
        if matches!(
            ch,
            '\\' | '.' | '^' | '$' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|'
        ) {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    // IPv6 literals contain `:`, so keep `:` inside the non-delimiter boundary class for IPv6
    // (`2001:db8::1` will not match `2001:db8::10` or `2001:db8::1:2`). For all other
    // identifiers (usernames, emails, IPv4), `:` acts as a token delimiter (`slug::v1::alice`,
    // `10.0.0.1:443`).
    let boundary_class = if trimmed.contains(':') {
        "[^a-z0-9_.:-]"
    } else {
        "[^a-z0-9_.-]"
    };
    format!("(^|{boundary_class}){escaped}($|{boundary_class})")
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
               WHEN triage_packet_json IS NOT NULL AND lower(triage_packet_json::text) ~ $2 THEN NULL \
               ELSE triage_packet_json \
           END, \
           front_door_attribution_json = CASE \
               WHEN front_door_attribution_json IS NOT NULL AND lower(front_door_attribution_json::text) ~ $2 THEN NULL \
               ELSE front_door_attribution_json \
           END, \
           benign_checks_json = CASE \
               WHEN lower(benign_checks_json::text) ~ $2 THEN '[]'::jsonb \
               ELSE benign_checks_json \
           END, \
           measurements_json = CASE \
               WHEN jsonb_typeof(measurements_json) = 'array' AND lower(measurements_json::text) ~ $2 THEN COALESCE( \
                   (SELECT jsonb_agg(elem) FROM jsonb_array_elements(measurements_json) AS elem \
                     WHERE NOT (lower(elem::text) ~ $2)), \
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
           OR (triage_packet_json IS NOT NULL AND lower(triage_packet_json::text) ~ $2) \
           OR (front_door_attribution_json IS NOT NULL AND lower(front_door_attribution_json::text) ~ $2) \
           OR lower(benign_checks_json::text) ~ $2 \
           OR lower(measurements_json::text) ~ $2 \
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
       AND lower(ruled_behaviors_json::text) ~ $2";

const PG_GDPR_DELETE_BASELINE_TRIPS_SQL: &str = "\
    DELETE FROM public.baseline_triage_trips \
     WHERE lower(btrim(tenant_id)) = $1 \
       AND ( \
           ($2 <> '' AND last_error IS NOT NULL AND lower(last_error) ~ $2) \
           OR NOT EXISTS ( \
               SELECT 1 FROM public.baseline_episodes e WHERE e.id = baseline_triage_trips.episode_id \
           ) \
       )";

#[cfg(feature = "enterprise")]
const PG_GDPR_SCRUB_CASES_BASELINE_PACKET_SQL: &str = "\
    UPDATE public.cases \
       SET baseline_packet_json = NULL, \
           updated_at = NOW() \
     WHERE baseline_packet_json IS NOT NULL \
       AND NOT EXISTS ( \
           SELECT 1 FROM public.baseline_episodes other_ep \
            WHERE other_ep.id::text = COALESCE(baseline_packet_json->>'episode_id', '') \
              AND lower(btrim(other_ep.tenant_id)) <> $1 \
       ) \
       AND ( \
           ($2 <> '' AND lower(btrim(COALESCE(baseline_packet_json->'packet'->>'subject', ''))) = $2) \
           OR ($4 <> '' AND COALESCE(baseline_packet_json->'packet'->>'subject', '') <> '' \
               AND encode(sha256(convert_to($3 || lower(btrim(baseline_packet_json->'packet'->>'subject')), 'UTF8')), 'hex') = $4) \
           OR ($2 <> '' AND jsonb_typeof(baseline_packet_json->'packet'->'measurements') = 'array' AND EXISTS ( \
               SELECT 1 FROM jsonb_array_elements(baseline_packet_json->'packet'->'measurements') AS m \
                WHERE lower(btrim(COALESCE(m->>'object', ''))) = $2 \
           )) \
           OR ($5 <> '' AND lower(baseline_packet_json::text) ~ $5) \
       )";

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
    tenant: &str,
    subject_lower: &str,
    salt: &str,
    hash_lower: &str,
    token_regex: &str,
) -> Result<u64, AnonymizationError> {
    let scrubbed = sqlx::query(PG_GDPR_SCRUB_CASES_BASELINE_PACKET_SQL)
        .bind(tenant)
        .bind(subject_lower)
        .bind(salt)
        .bind(hash_lower)
        .bind(token_regex)
        .execute(&mut **tx)
        .await?
        .rows_affected();
    Ok(scrubbed)
}

#[cfg(not(feature = "enterprise"))]
async fn scrub_cases_baseline_packet_in_tx(
    _tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    _tenant: &str,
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
               WHEN origin = 'custom' AND spec_json IS NOT NULL AND lower(spec_json::text) ~ $2 THEN FALSE \
               ELSE enabled \
           END, \
           spec_json = CASE \
               WHEN origin = 'custom' AND spec_json IS NOT NULL AND lower(spec_json::text) ~ $2 THEN NULL \
               ELSE spec_json \
           END, \
           updated_at = NOW() \
     WHERE lower(btrim(tenant_id)) = $1 \
       AND $2 <> '' \
       AND ( \
           (origin = 'custom' AND ( \
               lower(COALESCE(name, '')) ~ $2 \
               OR lower(COALESCE(description, '')) ~ $2 \
               OR (spec_json IS NOT NULL AND lower(spec_json::text) ~ $2) \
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
           OR ($1 = 'default' AND NOT starts_with(lower(COALESCE(fingerprint, '')), 'baseline_noise:t:')) \
       ) \
       AND ( \
           ($2 <> '' AND lower(btrim(COALESCE(entity_value, ''))) = $2) \
           OR ($4 <> '' AND COALESCE(entity_value, '') <> '' \
               AND encode(sha256(convert_to($3 || lower(btrim(entity_value)), 'UTF8')), 'hex') = $4) \
           OR ($5 <> '' AND starts_with(lower(COALESCE(fingerprint, '')), 'baseline_noise:') \
               AND lower(fingerprint) ~ $5) \
       )";

#[cfg(feature = "enterprise")]
const PG_GDPR_DELETE_HUNT_SUPPRESSIONS_BEHAVIORS_SQL: &str = "\
    DELETE FROM public.hunt_suppressions \
     WHERE ( \
           starts_with(lower(COALESCE(fingerprint, '')), 'baseline_noise:t:' || $1 || ':') \
           OR ($1 = 'default' AND NOT starts_with(lower(COALESCE(fingerprint, '')), 'baseline_noise:t:')) \
       ) \
       AND $2 <> '' \
       AND suppressed_behaviors_json IS NOT NULL \
       AND lower(suppressed_behaviors_json::text) ~ $2";

#[cfg(feature = "enterprise")]
const PG_GDPR_SCRUB_HUNT_SUPPRESSIONS_REASON_SQL: &str = "\
    UPDATE public.hunt_suppressions \
       SET reason = '[REDACTED:GDPR]' \
     WHERE ( \
           starts_with(lower(COALESCE(fingerprint, '')), 'baseline_noise:t:' || $1 || ':') \
           OR ($1 = 'default' AND NOT starts_with(lower(COALESCE(fingerprint, '')), 'baseline_noise:t:')) \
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
        .execute(&mut **tx)
        .await?
        .rows_affected();

    if behaviors_col_exists && !token_regex.is_empty() {
        let deleted_behavior_supps =
            sqlx::query(PG_GDPR_DELETE_HUNT_SUPPRESSIONS_BEHAVIORS_SQL)
                .bind(tenant)
                .bind(token_regex)
                .execute(&mut **tx)
                .await?
                .rows_affected();
        affected = affected.saturating_add(deleted_behavior_supps);
    }

    if !token_regex.is_empty() {
        let scrubbed_supp_reasons = sqlx::query(PG_GDPR_SCRUB_HUNT_SUPPRESSIONS_REASON_SQL)
            .bind(tenant)
            .bind(token_regex)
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
           OR ($5 <> '' AND lower(payload_json::text) ~ $5) \
       )";

/// Erase / scrub all PostgreSQL continuous-baseline records (`baseline_episodes`,
/// `baseline_episode_rulings`, `baseline_triage_trips`, `baseline_definitions`,
/// `baseline_entity_tags`, `baseline_change_windows`, `hunt_suppressions`,
/// `risk_signal_outbox`, and `cases.baseline_packet_json`) matching the erased
/// `(tenant_id, subject_identifier / subject_hash)` inside a single transaction.
/// Uses lock-free `to_regclass` / `information_schema` probes so older or open-core
/// databases without migrations 436/439/440/441/9000200/9000203 remain clean no-ops.
async fn erase_pg_baselines_on_pool(
    pool: &PgPool,
    tenant_id: &str,
    subject_identifier: &str,
    salt: &str,
    subject_hash: &str,
) -> Result<u64, AnonymizationError> {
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
        return Ok(0);
    }

    let tenant = normalize_gdpr_tenant_id(tenant_id);
    let subject_lower = subject_identifier.trim().to_ascii_lowercase();
    let hash_lower = subject_hash.trim().to_ascii_lowercase();
    let token_regex = build_gdpr_token_boundary_regex(&subject_lower);
    let mut total_affected = 0u64;

    let mut tx = pool.begin().await?;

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

    if cases_packet_col_exists && episodes_exists.0.is_some() {
        let scrubbed_cases = scrub_cases_baseline_packet_in_tx(
            &mut tx,
            &tenant,
            &subject_lower,
            salt,
            &hash_lower,
            &token_regex,
        )
        .await?;
        total_affected = total_affected.saturating_add(scrubbed_cases);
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

    tx.commit().await?;
    Ok(total_affected)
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
            queries: Mutex<Vec<String>>,
        }

        #[async_trait]
        impl ExternalSearchExecutor for RecordingExecutor {
            async fn execute_search(
                &self,
                request: SearchRequest,
                _scope: &ScopeSet,
            ) -> Result<SearchResponse, SearchError> {
                self.queries.lock().unwrap().push(request.query.clone());
                let count = if request.query.contains("class_uid=6003") {
                    4
                } else {
                    17
                };
                Ok(SearchResponse {
                    results: vec![serde_json::json!({ "count": count })],
                    total_count: 1,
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
                _id: &str,
                _time_range: Option<&TimeRangeInput>,
                _source_type: Option<&str>,
                _scope: &ScopeSet,
            ) -> Result<Option<serde_json::Value>, SearchError> {
                unimplemented!()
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

        let logs_user = svc
            .estimate_logs_nanostore(IdentifierType::Username, "Alice")
            .await
            .expect("nanostore username log count must succeed without ClickHouse");
        assert_eq!(logs_user, 17);

        let logs_email = svc
            .estimate_logs_nanostore(IdentifierType::Email, "Alice@Example.com")
            .await
            .expect("nanostore email log count must succeed");
        assert_eq!(logs_email, 17);

        let logs_ip = svc
            .estimate_logs_nanostore(IdentifierType::Ip, "203.0.113.5")
            .await
            .expect("nanostore IP log count must succeed");
        assert_eq!(logs_ip, 17);

        let cloud_user = svc
            .estimate_cloud_activity_nanostore(IdentifierType::Username, "Alice")
            .await
            .expect("nanostore cloud count must succeed");
        assert_eq!(cloud_user, 4);

        let cloud_ip = svc
            .estimate_cloud_activity_nanostore(IdentifierType::Ip, "203.0.113.5")
            .await
            .expect("IP cloud count must return 0 without querying");
        assert_eq!(cloud_ip, 0);

        let recorded = stub.queries.lock().unwrap().clone();
        assert_eq!(recorded.len(), 4);
        assert!(recorded[0].contains("tenant_id=\"default\""));
        assert!(recorded[0].contains("user.name=\"alice\""));
        assert!(recorded[1].contains("user.email_addr=\"alice@example.com\""));
        assert!(recorded[2].contains("src_endpoint.ip=\"203.0.113.5\""));
        assert!(recorded[3].contains("class_uid=6003"));
        assert!(recorded[3].contains("tenant_id=\"default\""));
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
                _tenant_id: &str,
                _tombstone_id: Uuid,
                tombstone: &GdprTombstone,
                mutation_ids: &serde_json::Value,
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
                let filtered: Vec<serde_json::Value> = if request.query.contains("tenant_id=\"tenant-a\"") {
                    rows.into_iter().filter(|r| r["tenant_id"] == "tenant-a").collect()
                } else if request.query.contains("tenant_id=\"tenant-b\"") {
                    rows.into_iter().filter(|r| r["tenant_id"] == "tenant-b").collect()
                } else {
                    rows
                };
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
            .execute_nanostore_erasure_with_store(&store, "tenant-a", &req, salt, None)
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
        assert!(
            raw_exec
                .recorded_queries
                .lock()
                .unwrap()
                .last()
                .unwrap()
                .contains("tenant_id=\"tenant-b\"")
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
                _tenant_id: &str,
                _tombstone_id: Uuid,
                _tombstone: &GdprTombstone,
                _mutation_ids: &serde_json::Value,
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
            .execute_nanostore_erasure_with_store(&store, "tenant-a", &req, salt, None)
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
            .execute_nanostore_erasure_with_store(&store, "tenant-b", &req, salt, None)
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
                "tenant-a",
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

        // Nanostore nPL predicates include OCSF 1.x user.uid / actor.user.uid and device.ip
        let user_pred = A::build_nanostore_subject_predicate_for_tenant(
            "acme",
            IdentifierType::Username,
            "jdoe",
        );
        assert!(user_pred.contains("user.uid=\"jdoe\""), "got: {user_pred}");
        assert!(
            user_pred.contains("actor.user.uid=\"jdoe\""),
            "got: {user_pred}"
        );

        let ip_pred = A::build_nanostore_subject_predicate_for_tenant(
            "acme",
            IdentifierType::Ip,
            "10.0.0.42",
        );
        assert!(ip_pred.contains("device.ip=\"10.0.0.42\""), "got: {ip_pred}");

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
            pg_anonymized_calls: Mutex<Vec<(String, IdentifierType)>>,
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
                salt: &str,
                request: &AnonymizationRequest,
            ) -> Result<u64, AnonymizationError> {
                self.pg_anonymized_calls
                    .lock()
                    .unwrap()
                    .push((salt.to_string(), request.identifier_type));
                Ok(2)
            }
            async fn persist_and_complete_erasure(
                &self,
                request: &AnonymizationRequest,
                _tenant_id: &str,
                _tombstone_id: Uuid,
                _tombstone: &GdprTombstone,
                mutation_ids: &serde_json::Value,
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
            .execute_nanostore_erasure_with_store(&store, "tenant-a", &req, salt, None)
            .await
            .expect("nanostore erasure must anonymize PG user_registry and complete");

        let calls = store.pg_anonymized_calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0], ("rc16-salt".to_string(), IdentifierType::Email));
        let meta = completed.mutation_ids.as_array().unwrap();
        assert!(meta.iter().any(|v| v == "pg_user_registry:2"), "got: {meta:?}");
        assert!(meta.iter().any(|v| v == "matched_count:15"), "got: {meta:?}");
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
        assert!(al_re.is_match("user al@corp.example signed in"));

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
