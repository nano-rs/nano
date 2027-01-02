// SPDX-License-Identifier: AGPL-3.0-or-later

//! Pluggable external search execution seam for [`SearchService`](super::SearchService).
//!
//! Enables `nanosiem-api` and `nanosiem-jobs` to attach a non-ClickHouse search engine
//! (such as `nanosiem_search::NanoOcsfBackend`) directly onto [`SearchService`](super::SearchService)
//! so every internal consumer (`ReportService`, `ShadowInvestigationService`, `MelodService`,
//! `SoarExecutor`, `TuningOrchestrator`, `EvidencePackService`, `NotebookChat`) dispatches
//! natively without attempting to reach ClickHouse.
//!
//! Also provides deterministic, tenant-scoped **read-time GDPR Art. 17 PII redaction**
//! ([`GdprRedactingExternalExecutor`] + [`GdprRedactionCache`]) so erased data subjects
//! recorded in PostgreSQL `gdpr_erasure_tombstones` are scrubbed to `"[REDACTED:GDPR]"`
//! across search hits, raw/OCSF JSON fields, single-event fetches, and field value stats
//! strictly for the erased tenant (`NAN-6063` / `W10-P1-3b`).
//!
//! `SearchService::with_external_executor` and `SearchService::set_external_executor`
//! automatically wrap incoming executors with [`wrap_with_gdpr_redaction`].

use std::collections::HashMap;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use uuid::Uuid;

use super::service::{
    DynamicFieldBucket, DynamicFieldInventory, FieldStatsOutcome, RawSqlAuditAccess,
};
use super::types::{
    FieldInfo, FieldValueInfo, RawSqlRequest, SearchError, SearchRequest, SearchResponse,
    TimeRangeInput,
};
use crate::auth::ScopeSet;
pub use crate::gdpr::subject_text::GdprRedactor;

/// Result of zero-I/O segment-metadata source-type provenance resolution (`nano/spool`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataProvenanceResolution {
    /// Complete upper-bound set of non-reserved `source_type` values overlapping `(query, time_range, scope)`.
    pub source_types: std::collections::BTreeSet<String>,
    /// `true` when the query contains only `*` and/or exact `class_uid`/`source_type`
    /// constraints with no selective row predicates (`host=...`, `NOT`, `| where`, etc.).
    /// When `false`, `source_types` is a sound over-approximation and `ReportService`
    /// falls back to the exact companion provenance scan whenever `source_types`
    /// intersects the restricted-source registry so restricted viewers never get false 403s.
    pub exact_for_filters: bool,
}

/// Async backend contract plugged into [`SearchService`](super::SearchService) when log search
/// executes on an external engine (for example, stateless `nano-ocsf` / DuckDB) instead of
/// ClickHouse.
#[async_trait]
pub trait ExternalSearchExecutor: Send + Sync {
    /// Execute a normalized nPL search request under the caller's [`ScopeSet`].
    async fn execute_search(
        &self,
        request: SearchRequest,
        scope: &ScopeSet,
    ) -> Result<SearchResponse, SearchError>;

    /// Compute per-field cardinality and top-value statistics for `query` over `time_range`.
    async fn get_field_stats(
        &self,
        query: &str,
        time_range: &TimeRangeInput,
        requested_columns: Option<&[String]>,
        dataset: Option<&str>,
        scope: &ScopeSet,
    ) -> Result<FieldStatsOutcome, SearchError>;

    /// Compute top values for a single field over `query` and `time_range`.
    async fn get_field_values(
        &self,
        field: &str,
        query: &str,
        time_range: &TimeRangeInput,
        limit: usize,
        dataset: Option<&str>,
        scope: &ScopeSet,
    ) -> Result<Vec<FieldValueInfo>, SearchError>;

    /// Fetch a single log event by canonical ID under the caller's [`ScopeSet`].
    async fn fetch_log_by_id(
        &self,
        id: &str,
        time_range: Option<&TimeRangeInput>,
        source_type: Option<&str>,
        scope: &ScopeSet,
    ) -> Result<Option<serde_json::Value>, SearchError>;

    /// Enumerate dynamic/extended JSON field names for a query or recent window.
    async fn get_dynamic_field_inventory(
        &self,
        bucket: DynamicFieldBucket,
        query: Option<&str>,
        time_range: Option<&TimeRangeInput>,
        scope: &ScopeSet,
    ) -> Result<DynamicFieldInventory, SearchError>;

    /// Explain a piped query without running a full scan.
    async fn explain(
        &self,
        query: &str,
        time_range: &TimeRangeInput,
        table_view: bool,
        dataset: Option<&str>,
        scope: &ScopeSet,
    ) -> Result<String, SearchError>;

    /// Execute a validated read-only raw SQL query under the caller's [`ScopeSet`] and
    /// [`RawSqlAuditAccess`] policy.
    async fn execute_raw_sql(
        &self,
        request: RawSqlRequest,
        scope: &ScopeSet,
        audit: RawSqlAuditAccess,
    ) -> Result<SearchResponse, SearchError>;

    /// Best-effort cancellation of in-flight queries by ID.
    async fn cancel_queries(&self, _query_ids: &[String]) -> Result<bool, SearchError> {
        Ok(false)
    }

    /// Zero-I/O segment-metadata source-type provenance for `(query, time_range, scope)`.
    ///
    /// Segment-indexed backends (`nano/spool`) may return `Some(MetadataProvenanceResolution)`
    /// directly from in-memory catalog metadata so `ReportService` can skip redundant
    /// companion provenance scans per panel. Returns `Ok(None)` when metadata alone cannot
    /// prove completeness (causing the caller to fall back cleanly to the companion scan).
    async fn resolve_window_source_types_from_metadata(
        &self,
        _query: &str,
        _time_range: &TimeRangeInput,
        _scope: &ScopeSet,
    ) -> Result<Option<MetadataProvenanceResolution>, SearchError> {
        Ok(None)
    }

    /// Maximum parallel sub-queries recommended against this external backend
    /// (`None` when the backend does not impose a narrow execution-slot cap).
    ///
    /// `nano/spool` returns `Some(max_concurrent_duckdb())` so fan-out callers
    /// (such as hunt report evidence resolution) never stampede a 1-slot DuckDB
    /// execution gate with dozens of parallel queries (`NAN-6477`).
    fn max_concurrent_queries(&self) -> Option<usize> {
        None
    }
}

// =============================================================================
// GDPR Art. 17 Tenant-Scoped Read-Time PII Redaction (NAN-6063 / W10-P1-3b)
// =============================================================================

/// Replacement sentinel written over any subject PII matched by an active
/// tenant-scoped GDPR erasure tombstone during read-time redaction.
pub const GDPR_REDACTED_PLACEHOLDER: &str = "[REDACTED:GDPR]";

/// Default TTL for per-tenant tombstone cache lookups against PostgreSQL so
/// steady-state search latency incurs zero DB round-trips while newly executed
/// erasures immediately invalidate the affected tenant's cache entry.
const DEFAULT_GDPR_CACHE_TTL: Duration = Duration::from_secs(5);

tokio::task_local! {
    static GDPR_REQUEST_TENANT: String;
}

/// Normalize a tenant identifier consistently (trimmed + ASCII-lowercased) across GDPR
/// tombstones and read paths so legacy mixed-case `"Acme"` rows and `"acme"` tombstones
/// always match deterministically.
pub fn normalize_gdpr_tenant_id(tenant_id: &str) -> String {
    let trimmed = tenant_id.trim();
    if trimmed.is_empty() {
        "default".to_string()
    } else {
        trimmed.to_ascii_lowercase()
    }
}

/// Environment variable precedence for resolving the deployment default tenant identifier,
/// aligned with `nano-spool` Vector v2 & Syslog ingest (`NANO_VECTOR_NATIVE_TENANT_ID` ->
/// `NANO_OCSF_SYSLOG_TENANT_ID`), MSSP customer enclave identity (`NANO_ENCLAVE_ID`, which
/// takes precedence over generic `NANO_TENANT_ID` so enclave search/API/dashboards agree with
/// enclave edge ingest even when compose sets a generic `NANO_TENANT_ID=default`), followed by
/// `NANO_TENANT_ID` -> `NANO_DEFAULT_TENANT_ID` -> `NANO_ORG_ID` -> `"default"`.
pub const DEFAULT_TENANT_ENV_KEYS: [&str; 6] = [
    "NANO_VECTOR_NATIVE_TENANT_ID",
    "NANO_OCSF_SYSLOG_TENANT_ID",
    "NANO_ENCLAVE_ID",
    "NANO_TENANT_ID",
    "NANO_DEFAULT_TENANT_ID",
    "NANO_ORG_ID",
];

/// Resolve the process default tenant identifier
/// (`NANO_VECTOR_NATIVE_TENANT_ID` -> `NANO_OCSF_SYSLOG_TENANT_ID` -> `NANO_ENCLAVE_ID` -> `NANO_TENANT_ID` -> `NANO_DEFAULT_TENANT_ID` -> `NANO_ORG_ID` -> `"default"`).
pub fn resolve_default_gdpr_tenant_id() -> String {
    resolve_default_gdpr_tenant_id_from_lookup(|key| std::env::var(key).ok())
}

/// Whether `tenant` is this deployment's own. The PostgreSQL `user_registry`
/// (names, emails, departments) carries no tenant, so only the deployment's own
/// tenant may read or erase it, never one of the tenants it hosts (NAN-6308).
pub fn owns_user_registry(tenant: &str) -> bool {
    tenant.eq_ignore_ascii_case("default")
        || tenant.eq_ignore_ascii_case(&resolve_default_gdpr_tenant_id())
        || !crate::auth::RuleReadScope::for_caller(Some(tenant)).is_limited()
}

/// Deterministic lookup-driven variant of [`resolve_default_gdpr_tenant_id`] for unit tests.
pub fn resolve_default_gdpr_tenant_id_from_lookup<F>(lookup: F) -> String
where
    F: Fn(&str) -> Option<String>,
{
    for key in DEFAULT_TENANT_ENV_KEYS {
        if let Some(val) = lookup(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_ascii_lowercase();
            }
        }
    }
    "default".to_string()
}

/// Execute `fut` with the caller's authoritative `tenant_id` bound for GDPR
/// read-time redaction (so multi-tenant searches strictly apply only that
/// tenant's active erasure tombstones).
pub async fn with_gdpr_tenant<F, T>(tenant_id: impl Into<String>, fut: F) -> T
where
    F: std::future::Future<Output = T>,
{
    let normalized = normalize_gdpr_tenant_id(&tenant_id.into());
    GDPR_REQUEST_TENANT.scope(normalized, fut).await
}

/// Return the task-local GDPR tenant identifier if one was bound via [`with_gdpr_tenant`].
pub fn current_gdpr_tenant() -> Option<String> {
    GDPR_REQUEST_TENANT.try_with(Clone::clone).ok()
}

/// An active, tenant-scoped GDPR Art. 17 erasure tombstone loaded from
/// PostgreSQL (`gdpr_erasure_tombstones`) or recorded upon erasure commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GdprTombstone {
    pub tenant_id: String,
    pub subject_identifier: String,
    pub subject_hash: Option<String>,
    pub subject_type: String,
    pub request_id: Uuid,
}

#[derive(Debug, Clone)]
struct CachedTenantTombstones {
    loaded_at: Instant,
    entries: Vec<GdprTombstone>,
}

/// Short-TTL, tenant-partitioned cache of active GDPR erasure tombstones backed
/// by PostgreSQL (`gdpr_erasure_tombstones`) with immediate invalidation on new
/// erasure execution.
pub struct GdprRedactionCache {
    pool: RwLock<Option<sqlx::PgPool>>,
    salt: RwLock<Option<String>>,
    ttl: Duration,
    cached_by_tenant: RwLock<HashMap<String, CachedTenantTombstones>>,
    /// Immediate in-process tombstones recorded when erasure commits (merged
    /// with PG-loaded tombstones strictly per `tenant_id` so the very next read
    /// reflects erasure without waiting for TTL expiry).
    local_by_tenant: RwLock<HashMap<String, Vec<GdprTombstone>>>,
}

impl Default for GdprRedactionCache {
    fn default() -> Self {
        Self::new(DEFAULT_GDPR_CACHE_TTL)
    }
}

impl GdprRedactionCache {
    pub fn new(ttl: Duration) -> Self {
        Self {
            pool: RwLock::new(None),
            salt: RwLock::new(None),
            ttl,
            cached_by_tenant: RwLock::new(HashMap::new()),
            local_by_tenant: RwLock::new(HashMap::new()),
        }
    }

    /// Attach the PostgreSQL pool used to hydrate `gdpr_erasure_tombstones`.
    pub fn install_pool(&self, pool: sqlx::PgPool) {
        if let Ok(mut guard) = self.pool.write() {
            *guard = Some(pool);
        }
    }

    /// The pool from [`Self::install_pool`], for the other read-time redactions.
    pub fn pool(&self) -> Option<sqlx::PgPool> {
        self.pool.read().ok().and_then(|pool| pool.clone())
    }

    /// Cache the deployment GDPR salt for hash-only fallback tombstone matching.
    pub fn set_salt(&self, salt: String) {
        if salt.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.salt.write() {
            *guard = Some(salt);
        }
    }

    /// Current cached salt (if loaded).
    pub fn salt(&self) -> Option<String> {
        self.salt.read().ok().and_then(|g| g.clone())
    }

    /// Record a durably committed active tombstone and invalidate the affected
    /// tenant's TTL cache entry immediately.
    pub fn record_active_tombstone(&self, mut tombstone: GdprTombstone) {
        tombstone.tenant_id = normalize_gdpr_tenant_id(&tombstone.tenant_id);
        tombstone.subject_identifier = tombstone.subject_identifier.trim().to_string();
        tombstone.subject_type = tombstone.subject_type.trim().to_ascii_lowercase();
        let tenant = tombstone.tenant_id.clone();

        if let Ok(mut local) = self.local_by_tenant.write() {
            let list = local.entry(tenant.clone()).or_default();
            if !list.iter().any(|existing| {
                existing.request_id == tombstone.request_id
                    && existing.subject_identifier.eq_ignore_ascii_case(&tombstone.subject_identifier)
                    && existing.subject_hash == tombstone.subject_hash
            }) {
                list.push(tombstone);
            }
        }
        self.invalidate_tenant(&tenant);
    }

    /// Invalidate cached PostgreSQL tombstones for `tenant_id` so the next read
    /// reloads fresh tombstones immediately.
    pub fn invalidate_tenant(&self, tenant_id: &str) {
        let tenant = normalize_gdpr_tenant_id(tenant_id);
        if let Ok(mut cache) = self.cached_by_tenant.write() {
            cache.remove(&tenant);
        }
    }

    /// Return all active GDPR tombstones strictly scoped to `tenant_id`.
    ///
    /// When PostgreSQL cannot be read and nothing was cached, this returns what is known locally,
    /// possibly nothing. Use [`Self::try_tombstones_for_tenant`] where that must stop the read.
    pub async fn tombstones_for_tenant(&self, tenant_id: &str) -> Vec<GdprTombstone> {
        self.load_tombstones(tenant_id).await.0
    }

    /// Like [`Self::tombstones_for_tenant`], but `None` when the tenant's erasures are not fully
    /// known: PostgreSQL could not be read and no earlier copy exists, or a tombstone holds only
    /// a hash and the salt to compare it with is missing.
    pub async fn try_tombstones_for_tenant(
        &self,
        tenant_id: &str,
    ) -> Option<(Vec<GdprTombstone>, Option<String>)> {
        let (tombstones, complete) = self.load_tombstones(tenant_id).await;
        let salt = self.salt();
        let hash_without_salt = salt.is_none()
            && tombstones
                .iter()
                .any(|t| t.subject_identifier.is_empty() && t.subject_hash.is_some());
        (complete && !hash_without_salt).then_some((tombstones, salt))
    }

    /// The known tombstones of `tenant_id`, and whether PostgreSQL (or an earlier copy of its
    /// answer) backs them.
    async fn load_tombstones(&self, tenant_id: &str) -> (Vec<GdprTombstone>, bool) {
        let tenant = normalize_gdpr_tenant_id(tenant_id);
        let mut complete = true;

        let existing_cached = self
            .cached_by_tenant
            .read()
            .ok()
            .and_then(|map| map.get(&tenant).cloned());

        let pg_entries = match existing_cached {
            Some(entry) if entry.loaded_at.elapsed() < self.ttl => entry.entries,
            stale_entry => {
                let pool = self.pool.read().ok().and_then(|g| g.clone());
                match pool {
                    Some(pool) => match tokio::time::timeout(
                        Duration::from_millis(500),
                        self.load_from_postgres(&pool, &tenant),
                    )
                    .await
                    {
                        Ok(Ok(loaded)) => {
                            if let Ok(mut map) = self.cached_by_tenant.write() {
                                map.insert(
                                    tenant.clone(),
                                    CachedTenantTombstones {
                                        loaded_at: Instant::now(),
                                        entries: loaded.clone(),
                                    },
                                );
                            }
                            loaded
                        }
                        Ok(Err(err)) if is_pg_undefined_table_error(&err) => {
                            // Fresh deployment before any GDPR erasure has created the table.
                            let empty = Vec::new();
                            if let Ok(mut map) = self.cached_by_tenant.write() {
                                map.insert(
                                    tenant.clone(),
                                    CachedTenantTombstones {
                                        loaded_at: Instant::now(),
                                        entries: empty.clone(),
                                    },
                                );
                            }
                            empty
                        }
                        Ok(Err(err)) => {
                            // Transient PG error: NEVER overwrite previously cached tombstones
                            // with an empty vec or cache a negative miss (fail-safe: keep stale
                            // tombstones active and retry PG on the next read).
                            tracing::warn!(
                                tenant_id = %tenant,
                                error = %err,
                                "Transient PostgreSQL error refreshing GDPR erasure tombstones; retaining prior cached tombstones"
                            );
                            complete = stale_entry.is_some();
                            stale_entry.map(|e| e.entries).unwrap_or_default()
                        }
                        Err(_) => {
                            tracing::warn!(
                                tenant_id = %tenant,
                                "Timed out (500ms) refreshing GDPR erasure tombstones from PostgreSQL; retaining prior cached tombstones"
                            );
                            complete = stale_entry.is_some();
                            stale_entry.map(|e| e.entries).unwrap_or_default()
                        }
                    },
                    None => Vec::new(),
                }
            }
        };

        // Carbon-17 P0-5: PostgreSQL is authoritative once loaded; prune any `local_by_tenant`
        // entry whose `request_id` is now present in `pg_entries` (including Wave 6C scrubbed
        // tombstones whose `subject_identifier` was cleared to `""`) so plaintext PII never stays
        // pinned indefinitely in API process heap!
        if !pg_entries.is_empty() {
            if let Ok(mut local_map) = self.local_by_tenant.write() {
                if let Some(entries) = local_map.get_mut(&tenant) {
                    entries.retain(|item| {
                        !pg_entries
                            .iter()
                            .any(|pg| pg.request_id == item.request_id)
                    });
                    if entries.is_empty() {
                        local_map.remove(&tenant);
                    }
                }
            }
        }

        let local_entries: Vec<GdprTombstone> = self
            .local_by_tenant
            .read()
            .ok()
            .and_then(|map| map.get(&tenant).cloned())
            .unwrap_or_default();

        if local_entries.is_empty() {
            return (pg_entries, complete);
        }
        if pg_entries.is_empty() {
            return (local_entries, complete);
        }

        let mut merged = pg_entries;
        for item in local_entries {
            if !merged
                .iter()
                .any(|existing| existing.request_id == item.request_id)
            {
                merged.push(item);
            }
        }
        (merged, complete)
    }

    async fn load_from_postgres(
        &self,
        pool: &sqlx::PgPool,
        tenant: &str,
    ) -> Result<Vec<GdprTombstone>, sqlx::Error> {
        let list: Vec<(String, String, Option<String>, String, Uuid)> = sqlx::query_as(
            r#"
            SELECT tenant_id, subject_identifier, NULLIF(subject_hash, ''), subject_type, request_id
            FROM gdpr_erasure_tombstones
            WHERE lower(tenant_id) = $1 AND active = TRUE
            ORDER BY created_at ASC
            "#,
        )
        .bind(tenant)
        .fetch_all(pool)
        .await?;

        let mut tombstones: Vec<GdprTombstone> = list
            .into_iter()
            .map(|(tid, subject_identifier, subject_hash, subject_type, request_id)| {
                GdprTombstone {
                    tenant_id: normalize_gdpr_tenant_id(&tid),
                    subject_identifier: subject_identifier.trim().to_string(),
                    subject_hash,
                    subject_type: subject_type.trim().to_ascii_lowercase(),
                    request_id,
                }
            })
            .collect();

        // A finished erasure has no plaintext any more, but its job knows the hash and length.
        let hash_only: Vec<Uuid> = tombstones
            .iter()
            .filter(|t| t.subject_identifier.is_empty())
            .map(|t| t.request_id)
            .collect();
        if !hash_only.is_empty() {
            let jobs = sqlx::query_as::<_, (Uuid, String, i32)>(
                "SELECT request_id, subject_sha256, subject_len FROM nanostore_gdpr_erase_jobs \
                 WHERE request_id = ANY($1) AND subject_len > 0",
            )
            .bind(&hash_only)
            .fetch_all(pool)
            .await;
            let jobs = match jobs {
                Err(err) if crate::nanostore_control_plane::is_undefined_table_error(&err) => {
                    Vec::new()
                }
                jobs => jobs?,
            };
            for tombstone in tombstones.iter_mut().filter(|t| t.subject_identifier.is_empty()) {
                if let Some((_, sha256, len)) =
                    jobs.iter().find(|job| job.0 == tombstone.request_id)
                {
                    tombstone.subject_hash = Some(job_subject_hash(sha256, *len));
                }
            }
        }

        // Hydrate salt lazily ONLY when a hash-only tombstone actually needs it.
        if self.salt().is_none()
            && tombstones
                .iter()
                .any(|t| t.subject_identifier.is_empty() && t.subject_hash.is_some())
        {
            if let Ok(Some((Some(salt),))) = sqlx::query_as::<_, (Option<String>,)>(
                "SELECT gdpr_anonymization_salt FROM system_settings WHERE id = 'default'",
            )
            .fetch_optional(pool)
            .await
            {
                self.set_salt(salt);
            }
        }

        Ok(tombstones)
    }
}

fn is_pg_undefined_table_error(err: &sqlx::Error) -> bool {
    matches!(
        err,
        sqlx::Error::Database(db_err) if db_err.code().as_deref() == Some("42P01")
    )
}

static GLOBAL_GDPR_REDACTION_CACHE: OnceLock<Arc<GdprRedactionCache>> = OnceLock::new();

/// Process-wide GDPR read-time redaction cache shared between
/// [`crate::gdpr::AnonymizationService`] and [`GdprRedactingExternalExecutor`].
pub fn global_gdpr_redaction_cache() -> &'static Arc<GdprRedactionCache> {
    GLOBAL_GDPR_REDACTION_CACHE.get_or_init(|| Arc::new(GdprRedactionCache::default()))
}

/// Install the PostgreSQL pool onto the process-wide GDPR redaction cache.
pub fn install_gdpr_redaction_pool(pool: sqlx::PgPool) {
    global_gdpr_redaction_cache().install_pool(pool);
}

/// Cache the GDPR salt on the process-wide redaction cache.
pub fn set_gdpr_redaction_salt(salt: String) {
    global_gdpr_redaction_cache().set_salt(salt);
}

/// Record a newly committed active GDPR tombstone and immediately invalidate its
/// tenant cache entry.
pub fn record_active_gdpr_tombstone(tombstone: GdprTombstone) {
    global_gdpr_redaction_cache().record_active_tombstone(tombstone);
}

/// Invalidate cached GDPR tombstones for `tenant_id`.
pub fn invalidate_gdpr_tenant_cache(tenant_id: &str) {
    global_gdpr_redaction_cache().invalidate_tenant(tenant_id);
}

/// Wrap an [`ExternalSearchExecutor`] with deterministic, tenant-scoped
/// read-time GDPR PII redaction backed by [`global_gdpr_redaction_cache`].
pub fn wrap_with_gdpr_redaction(
    inner: Arc<dyn ExternalSearchExecutor>,
) -> Arc<dyn ExternalSearchExecutor> {
    Arc::new(GdprRedactingExternalExecutor::new(
        inner,
        Arc::clone(global_gdpr_redaction_cache()),
    ))
}

/// Apply tenant-scoped GDPR Art. 17 read-time PII redaction directly to a
/// [`SearchResponse`] (for interactive `nanosiem-search` routes that query
/// `NanoOcsfBackend` directly without going through `SearchService`).
pub async fn redact_search_response_for_tenant(
    resp: &mut SearchResponse,
    tenant_id: Option<&str>,
) {
    let caller_tenant = normalize_gdpr_tenant_id(
        &tenant_id
            .map(str::to_string)
            .or_else(current_gdpr_tenant)
            .unwrap_or_else(resolve_default_gdpr_tenant_id),
    );
    let cache = global_gdpr_redaction_cache();
    let tombstones = cache.tombstones_for_tenant(&caller_tenant).await;
    if tombstones.is_empty() {
        return;
    }
    let redactor = GdprRedactor::new(&tombstones, cache.salt().as_deref());
    for row in &mut resp.results {
        redact_json(row, &redactor);
    }
    redact_field_infos(&mut resp.fields, &redactor);
}

/// The rules whose names `scope`'s caller may not read in search results
/// (NAN-6308); `None` when there is nothing to hide. An error must fail the
/// search: without the list, names would leak.
pub async fn hidden_rules_for_scope(
    scope: &ScopeSet,
) -> Result<Option<Arc<crate::auth::HiddenRules>>, SearchError> {
    let pool = global_gdpr_redaction_cache().pool();
    crate::auth::hidden_rules_for_tenant(scope.watch_tenant(), pool).await.map_err(|error| {
        tracing::error!(%error, "could not load the rules this caller may not see");
        SearchError::Unavailable("Could not check which rules you may see. Try again.".into())
    })
}

/// Apply tenant-scoped GDPR Art. 17 read-time PII redaction directly to a single
/// log JSON object.
pub async fn redact_log_row_for_tenant(row: &mut serde_json::Value, tenant_id: Option<&str>) {
    let caller_tenant = normalize_gdpr_tenant_id(
        &tenant_id
            .map(str::to_string)
            .or_else(current_gdpr_tenant)
            .unwrap_or_else(resolve_default_gdpr_tenant_id),
    );
    let cache = global_gdpr_redaction_cache();
    let tombstones = cache.tombstones_for_tenant(&caller_tenant).await;
    if !tombstones.is_empty() {
        let salt = cache.salt();
        redact_json_value(row, &tombstones, salt.as_deref());
    }
}

/// [`ExternalSearchExecutor`] decorator that enforces deterministic,
/// tenant-scoped GDPR Art. 17 read-time PII redaction across all search hits,
/// raw SQL rows, single-event fetches, field stats, and field values.
pub struct GdprRedactingExternalExecutor {
    inner: Arc<dyn ExternalSearchExecutor>,
    cache: Arc<GdprRedactionCache>,
    explicit_tenant_id: Option<String>,
}

impl GdprRedactingExternalExecutor {
    pub fn new(inner: Arc<dyn ExternalSearchExecutor>, cache: Arc<GdprRedactionCache>) -> Self {
        Self {
            inner,
            cache,
            explicit_tenant_id: None,
        }
    }

    /// Pin this executor decorator to a specific tenant identifier (otherwise
    /// resolves task-local [`with_gdpr_tenant`] -> deployment default tenant).
    pub fn with_tenant_id(mut self, tenant_id: impl Into<String>) -> Self {
        self.explicit_tenant_id = Some(normalize_gdpr_tenant_id(&tenant_id.into()));
        self
    }

    fn effective_tenant_id(&self) -> String {
        normalize_gdpr_tenant_id(
            &current_gdpr_tenant()
                .or_else(|| self.explicit_tenant_id.clone())
                .unwrap_or_else(resolve_default_gdpr_tenant_id),
        )
    }

    async fn redact_response(&self, resp: &mut SearchResponse) {
        let caller_tenant = self.effective_tenant_id();
        let caller_tombstones = self.cache.tombstones_for_tenant(&caller_tenant).await;
        let salt = self.cache.salt();

        if !caller_tombstones.is_empty() {
            let redactor = GdprRedactor::new(&caller_tombstones, salt.as_deref());
            for row in &mut resp.results {
                // NAN-6312: a `tenant_id` or `metadata.tenant_uid` in the row is text from
                // the log sender (Entra logs carry their own tenant GUID there), so it never
                // switches redaction off. The inner executor reads this tenant's storage only.
                redact_json(row, &redactor);
            }
            redact_field_infos(&mut resp.fields, &redactor);
        }
    }
}

#[async_trait]
impl ExternalSearchExecutor for GdprRedactingExternalExecutor {
    async fn execute_search(
        &self,
        request: SearchRequest,
        scope: &ScopeSet,
    ) -> Result<SearchResponse, SearchError> {
        let unpaginated = request.offset.unwrap_or(0) == 0 && request.limit.is_none();
        let mut resp = self.inner.execute_search(request, scope).await?;
        if !resp.truncated
            && (super::types::compute_truncated_from_warnings(resp.warnings.as_deref())
                || (unpaginated && (resp.results.len() as u64) < resp.total_count))
        {
            resp.truncated = true;
        }
        self.redact_response(&mut resp).await;
        Ok(resp)
    }

    async fn get_field_stats(
        &self,
        query: &str,
        time_range: &TimeRangeInput,
        requested_columns: Option<&[String]>,
        dataset: Option<&str>,
        scope: &ScopeSet,
    ) -> Result<FieldStatsOutcome, SearchError> {
        let mut outcome = self
            .inner
            .get_field_stats(query, time_range, requested_columns, dataset, scope)
            .await?;
        let tenant = self.effective_tenant_id();
        let tombstones = self.cache.tombstones_for_tenant(&tenant).await;
        if !tombstones.is_empty() {
            let salt = self.cache.salt();
            let redactor = GdprRedactor::new(&tombstones, salt.as_deref());
            redact_field_infos(&mut outcome.fields, &redactor);
        }
        Ok(outcome)
    }

    async fn get_field_values(
        &self,
        field: &str,
        query: &str,
        time_range: &TimeRangeInput,
        limit: usize,
        dataset: Option<&str>,
        scope: &ScopeSet,
    ) -> Result<Vec<FieldValueInfo>, SearchError> {
        let mut values = self
            .inner
            .get_field_values(field, query, time_range, limit, dataset, scope)
            .await?;
        let tenant = self.effective_tenant_id();
        let tombstones = self.cache.tombstones_for_tenant(&tenant).await;
        if !tombstones.is_empty() {
            let salt = self.cache.salt();
            let redactor = GdprRedactor::new(&tombstones, salt.as_deref());
            for item in &mut values {
                if let Some(masked) = redactor.mask(&item.value) {
                    item.value = masked;
                }
            }
        }
        Ok(values)
    }

    async fn fetch_log_by_id(
        &self,
        id: &str,
        time_range: Option<&TimeRangeInput>,
        source_type: Option<&str>,
        scope: &ScopeSet,
    ) -> Result<Option<serde_json::Value>, SearchError> {
        let mut row_opt = self
            .inner
            .fetch_log_by_id(id, time_range, source_type, scope)
            .await?;
        if let Some(ref mut row) = row_opt {
            let caller_tenant = self.effective_tenant_id();
            let tombstones = self.cache.tombstones_for_tenant(&caller_tenant).await;
            if !tombstones.is_empty() {
                let salt = self.cache.salt();
                redact_json_value(row, &tombstones, salt.as_deref());
            }
        }
        Ok(row_opt)
    }

    async fn get_dynamic_field_inventory(
        &self,
        bucket: DynamicFieldBucket,
        query: Option<&str>,
        time_range: Option<&TimeRangeInput>,
        scope: &ScopeSet,
    ) -> Result<DynamicFieldInventory, SearchError> {
        self.inner
            .get_dynamic_field_inventory(bucket, query, time_range, scope)
            .await
    }

    async fn explain(
        &self,
        query: &str,
        time_range: &TimeRangeInput,
        table_view: bool,
        dataset: Option<&str>,
        scope: &ScopeSet,
    ) -> Result<String, SearchError> {
        self.inner
            .explain(query, time_range, table_view, dataset, scope)
            .await
    }

    async fn execute_raw_sql(
        &self,
        request: RawSqlRequest,
        scope: &ScopeSet,
        audit: RawSqlAuditAccess,
    ) -> Result<SearchResponse, SearchError> {
        let unpaginated = request.offset.unwrap_or(0) == 0 && request.limit.is_none();
        let mut resp = self.inner.execute_raw_sql(request, scope, audit).await?;
        if !resp.truncated
            && (super::types::compute_truncated_from_warnings(resp.warnings.as_deref())
                || (unpaginated && (resp.results.len() as u64) < resp.total_count))
        {
            resp.truncated = true;
        }
        self.redact_response(&mut resp).await;
        Ok(resp)
    }

    async fn cancel_queries(&self, query_ids: &[String]) -> Result<bool, SearchError> {
        self.inner.cancel_queries(query_ids).await
    }

    async fn resolve_window_source_types_from_metadata(
        &self,
        query: &str,
        time_range: &TimeRangeInput,
        scope: &ScopeSet,
    ) -> Result<Option<MetadataProvenanceResolution>, SearchError> {
        self.inner
            .resolve_window_source_types_from_metadata(query, time_range, scope)
            .await
    }

    fn max_concurrent_queries(&self) -> Option<usize> {
        self.inner.max_concurrent_queries()
    }
}

/// Extract an explicit tenant identifier from a JSON search hit when present.
///
/// The value comes from the event, so the log sender controls it. Never use it to decide
/// whether a row is redacted or who may read it (NAN-6312).
pub fn extract_row_tenant_id(val: &serde_json::Value) -> Option<String> {
    let obj = val.as_object()?;
    for key in ["tenant_id", "metadata.tenant_uid"] {
        if let Some(s) = obj
            .get(key)
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(s.to_string());
        }
    }
    obj.get("metadata")
        .and_then(|m| m.get("tenant_uid"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Structural tenant routing keys: neither they nor their values are ever redacted.
fn is_tenant_routing_key(key: &str) -> bool {
    matches!(key, "tenant_id" | "metadata.tenant_uid" | "tenant_uid")
}

/// `key` with erased subjects scrubbed, or `None` when it stays as it is.
///
/// A key made of OCSF attribute names stays even if somebody named `user` or `device` was erased:
/// the word is public vocabulary, and renaming it would destroy the event.
pub fn redact_object_key(key: &str, redactor: &GdprRedactor) -> Option<String> {
    if is_fixed_key(key) { None } else { redactor.mask(key) }
}

/// Whether `key` certainly names an erased subject, for callers that drop the whole record.
pub fn object_key_names_subject(key: &str, redactor: &GdprRedactor) -> bool {
    !is_fixed_key(key) && redactor.names_subject(key)
}

fn is_fixed_key(key: &str) -> bool {
    is_tenant_routing_key(key) || crate::schema::ocsf_registry::is_attribute_vocabulary(key)
}

/// Recursively scrub any matching GDPR subject PII inside an arbitrary JSON
/// event (promoted fields, nested OCSF objects, `raw_data`, `message`, `unmapped`), in values and
/// in object keys.
pub fn redact_json_value(
    value: &mut serde_json::Value,
    tombstones: &[GdprTombstone],
    salt: Option<&str>,
) {
    if !tombstones.is_empty() {
        redact_json(value, &GdprRedactor::new(tombstones, salt));
    }
}

/// [`redact_json_value`] for a serialized struct: object keys stay, because they are the names of
/// its fields.
pub fn redact_json_value_keeping_keys(
    value: &mut serde_json::Value,
    tombstones: &[GdprTombstone],
    salt: Option<&str>,
) {
    if !tombstones.is_empty() {
        redact_json_in(value, &GdprRedactor::new(tombstones, salt), false);
    }
}

/// [`redact_json_value`] for many values: make the redactor once.
pub fn redact_json(value: &mut serde_json::Value, redactor: &GdprRedactor) {
    redact_json_in(value, redactor, true);
}

fn redact_json_in(value: &mut serde_json::Value, redactor: &GdprRedactor, keys: bool) {
    match value {
        serde_json::Value::String(s) => {
            if let Some(masked) = redactor.mask(s) {
                *s = masked;
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                redact_json_in(item, redactor, keys);
            }
        }
        serde_json::Value::Object(map) => {
            let mut renamed = Vec::new();
            for (k, v) in map.iter_mut() {
                if is_tenant_routing_key(k) {
                    continue;
                }
                redact_json_in(v, redactor, keys);
                if !keys {
                    continue;
                }
                if let Some(new_key) = redact_object_key(k, redactor) {
                    renamed.push((k.clone(), new_key));
                }
            }
            // Several erased keys can end up the same: number them so no value is lost.
            let mut used: HashMap<String, usize> = HashMap::new();
            for (old_key, new_key) in renamed {
                let Some(v) = map.remove(&old_key) else { continue };
                let n = used.entry(new_key.clone()).or_insert(1);
                let mut free = new_key.clone();
                while map.contains_key(&free) {
                    *n += 1;
                    free = format!("{new_key} ({n})");
                }
                map.insert(free, v);
            }
        }
        _ => {}
    }
}

fn redact_field_infos(fields: &mut [FieldInfo], redactor: &GdprRedactor) {
    for field in fields {
        if field.name == "tenant_id" || field.name == "metadata.tenant_uid" {
            continue;
        }
        for (val, _) in &mut field.top_values {
            if let Some(masked) = redactor.mask(val) {
                *val = masked;
            }
        }
    }
}

/// The hash of an erasure job in [`GdprTombstone::subject_hash`], as `length:sha256`. A salted
/// hash has no colon. This one finds the subject anywhere in a text, a salted one only as a word.
fn job_subject_hash(sha256: &str, len: i32) -> String {
    format!("{len}:{}", sha256.trim().to_ascii_lowercase())
}

#[cfg(test)]
fn gdpr_salted_hash(value: &str, salt: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(salt.as_bytes());
    hasher.update(value.to_lowercase().as_bytes());
    hex::encode(hasher.finalize())
}

/// `input` with every possible mention of an erased subject hidden (see [`GdprRedactor::mask`]).
/// Do not compare the result with `input` to decide whether a record is dropped: that is the
/// question of [`GdprRedactor::names_subject`].
pub fn redact_string(input: &str, tombstones: &[GdprTombstone], salt: Option<&str>) -> String {
    if input.is_empty() || tombstones.is_empty() {
        return input.to_string();
    }
    GdprRedactor::new(tombstones, salt).mask(input).unwrap_or_else(|| input.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// NAN-6308: the user registry has no tenant, so it belongs to the deployment.
    #[test]
    fn a_hosted_tenant_does_not_own_the_user_registry() {
        assert!(owns_user_registry("default"));
        assert!(owns_user_registry(&resolve_default_gdpr_tenant_id()));
        assert!(!owns_user_registry("acme"));
    }
    use crate::search::service::sql_only_service_for_tests;
    use crate::search::{DisplayType, FieldInfo, HistogramBucket};
    use chrono::{Duration, Utc};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    fn erased(subject: &str) -> GdprTombstone {
        GdprTombstone {
            tenant_id: "default".to_string(),
            subject_identifier: subject.to_string(),
            subject_hash: None,
            subject_type: "username".to_string(),
            request_id: Uuid::now_v7(),
        }
    }

    #[test]
    fn redaction_covers_object_keys_and_loses_no_value() {
        let event = serde_json::json!({
            "tenant_id": "jdoe",
            "user": { "name": "jdoe" },
            "unmapped": { "jdoe": 1, "JDOE": 2, "logons": { "jdoe": [{ "jdoe": "x" }] } }
        });
        let mut full = event.clone();
        redact_json_value(&mut full, &[erased("jdoe")], None);
        assert_eq!(full["tenant_id"], "jdoe", "routing keys stay");
        let shown = full.to_string();
        assert_eq!(shown.to_lowercase().matches("jdoe").count(), 1, "{shown}");
        let unmapped = full["unmapped"].as_object().unwrap();
        assert_eq!(unmapped.len(), 3, "{shown}");
        let mut numbers: Vec<i64> = unmapped.values().filter_map(|v| v.as_i64()).collect();
        numbers.sort_unstable();
        assert_eq!(numbers, [1, 2]);

        // A struct on its way through JSON keeps its field names.
        let mut kept = event;
        redact_json_value_keeping_keys(&mut kept, &[erased("jdoe")], None);
        assert!(kept["unmapped"].get("jdoe").is_some());
        assert_eq!(kept["user"]["name"], GDPR_REDACTED_PLACEHOLDER);
    }

    #[test]
    fn ocsf_attribute_names_are_never_redacted_as_keys() {
        for key in ["user", "device", "actor.user.name", "process.cmd_line", "metadata"] {
            let subject = key.split('.').next().unwrap();
            assert_eq!(redact_object_key(key, &GdprRedactor::new(&[erased(subject)], None)), None, "{key}");
        }
        assert!(redact_object_key("jdoe", &GdprRedactor::new(&[erased("jdoe")], None)).is_some());
        assert!(redact_object_key("unmapped.jdoe", &GdprRedactor::new(&[erased("jdoe")], None)).is_some());
    }

    #[tokio::test]
    async fn unreadable_tombstones_are_not_an_empty_list() {
        let cache = GdprRedactionCache::new(std::time::Duration::from_secs(30));
        // No PostgreSQL configured: nothing can have been erased.
        assert!(cache.try_tombstones_for_tenant("acme").await.is_some());
        let down = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(200))
            .connect_lazy("postgres://unused@127.0.0.1:1/nanosiem")
            .unwrap();
        cache.install_pool(down);
        assert!(cache.try_tombstones_for_tenant("globex").await.is_none());
        // Callers that cannot leave rows out keep what is known.
        cache.record_active_tombstone(erased("jdoe"));
        assert_eq!(cache.tombstones_for_tenant("default").await.len(), 1);
        assert!(cache.try_tombstones_for_tenant("default").await.is_none());
    }

    #[derive(Default)]
    struct StubExternalExecutor {
        last_search: Mutex<Option<SearchRequest>>,
        last_sql: Mutex<Option<(RawSqlRequest, RawSqlAuditAccess)>>,
        last_cancelled: Mutex<Vec<String>>,
        calls: AtomicUsize,
    }

    #[async_trait]
    impl ExternalSearchExecutor for StubExternalExecutor {
        async fn execute_search(
            &self,
            request: SearchRequest,
            _scope: &ScopeSet,
        ) -> Result<SearchResponse, SearchError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let ts = request.time_range.start;
            *self.last_search.lock().unwrap() = Some(request);
            Ok(SearchResponse {
                results: vec![serde_json::json!({
                    "class_uid": 3002,
                    "source_type": "okta",
                    "user.name": "alice"
                })],
                total_count: 1,
                execution_time_ms: 4,
                server_wall_ms: Some(4),
                queue_wait_ms: None,
                fields: vec![FieldInfo::new("user.name".to_string(), "string".to_string())],
                generated_sql: None,
                histogram: Some(vec![HistogramBucket { time: ts, count: 1 }]),
                warnings: None,
                cost_score: None,
                display_type: Some(DisplayType::Events),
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
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(FieldStatsOutcome {
                fields: vec![FieldInfo::new("source_type".to_string(), "string".to_string())],
                rows_examined: Some(7),
                row_cap: None,
                columns_dropped: false,
            })
        }

        async fn get_field_values(
            &self,
            field: &str,
            _query: &str,
            _time_range: &TimeRangeInput,
            _limit: usize,
            _dataset: Option<&str>,
            _scope: &ScopeSet,
        ) -> Result<Vec<FieldValueInfo>, SearchError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(vec![FieldValueInfo {
                value: format!("{field}:okta"),
                count: 5,
                percentage: 100.0,
            }])
        }

        async fn fetch_log_by_id(
            &self,
            id: &str,
            _time_range: Option<&TimeRangeInput>,
            _source_type: Option<&str>,
            _scope: &ScopeSet,
        ) -> Result<Option<serde_json::Value>, SearchError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(Some(serde_json::json!({ "id": id, "class_uid": 3002 })))
        }

        async fn get_dynamic_field_inventory(
            &self,
            _bucket: DynamicFieldBucket,
            _query: Option<&str>,
            _time_range: Option<&TimeRangeInput>,
            _scope: &ScopeSet,
        ) -> Result<DynamicFieldInventory, SearchError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(DynamicFieldInventory {
                names: vec!["actor.user.name".to_string()],
                partial: false,
                reason: None,
                rows_examined: Some(10),
                row_limit: None,
            })
        }

        async fn explain(
            &self,
            query: &str,
            _time_range: &TimeRangeInput,
            _table_view: bool,
            dataset: Option<&str>,
            _scope: &ScopeSet,
        ) -> Result<String, SearchError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(format!(
                "-- external explain dataset={} query={}",
                dataset.unwrap_or("logs"),
                query
            ))
        }

        async fn execute_raw_sql(
            &self,
            request: RawSqlRequest,
            _scope: &ScopeSet,
            audit: RawSqlAuditAccess,
        ) -> Result<SearchResponse, SearchError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            *self.last_sql.lock().unwrap() = Some((request.clone(), audit));
            Ok(SearchResponse {
                results: vec![serde_json::json!({ "cnt": 42 })],
                total_count: 1,
                execution_time_ms: 2,
                server_wall_ms: Some(2),
                queue_wait_ms: None,
                fields: Vec::new(),
                generated_sql: Some(crate::search::display_sql::DisplaySql::user_authored(
                    &request.sql,
                )),
                histogram: None,
                warnings: None,
                cost_score: None,
                display_type: None,
                column_order: None,
                truncated: false,
                deep_scan: None,
            })
        }

        async fn cancel_queries(&self, query_ids: &[String]) -> Result<bool, SearchError> {
            *self.last_cancelled.lock().unwrap() = query_ids.to_vec();
            Ok(true)
        }
    }

    fn sample_range() -> TimeRangeInput {
        let end = Utc::now();
        TimeRangeInput::new(end - Duration::hours(1), end)
    }

    fn sample_request(query: &str) -> SearchRequest {
        SearchRequest {
            query: query.to_string(),
            time_range: sample_range(),
            limit: Some(50),
            offset: Some(0),
            include_sql: Some(false),
            skip_histogram: false,
            skip_field_stats: false,
            use_cache: false,
            table_view: false,
            request_id: Some("req-ext-1".to_string()),
            async_mode: false,
            priority: None,
            dataset: None,
            deep_scan: None,
        }
    }

    #[tokio::test]
    async fn search_service_dispatches_all_core_methods_to_external_executor() {
        let stub = Arc::new(StubExternalExecutor::default());
        let svc = sql_only_service_for_tests("ocsf").with_external_executor(stub.clone());
        assert!(svc.has_external_executor());

        // Preserved across with_clickhouse_identity (used for user_search_service clones).
        let cloned = svc.with_clickhouse_identity(clickhouse::Client::default());
        assert!(cloned.has_external_executor());

        let scope = ScopeSet::unrestricted();
        let range = sample_range();

        let resp = cloned
            .search(sample_request("source_type=okta"), &scope)
            .await
            .expect("external search should succeed without ClickHouse");
        assert_eq!(resp.total_count, 1);
        assert_eq!(resp.results[0]["user.name"], "alice");

        let stats = cloned
            .get_field_stats_for_query("source_type=okta", &range, None, None, None, &scope)
            .await
            .expect("external field stats");
        assert_eq!(stats.rows_examined, Some(7));
        assert_eq!(stats.fields.len(), 1);

        let vals = cloned
            .get_field_values("source_type", "*", &range, 10, None, &scope)
            .await
            .expect("external field values");
        assert_eq!(vals.len(), 1);
        assert_eq!(vals[0].value, "source_type:okta");

        let named_vals = cloned
            .get_named_field_values("source_type", &range, Some(5), &scope)
            .await
            .expect("external named field values");
        assert_eq!(named_vals, vec![("source_type:okta".to_string(), 5)]);

        let fetched = cloned
            .fetch_log_by_id("evt-123", Some(&range), Some("okta"), &scope)
            .await
            .expect("external fetch_log_by_id")
            .expect("row present");
        assert_eq!(fetched["id"], "evt-123");

        let inv = cloned
            .get_dynamic_field_inventory(
                DynamicFieldBucket::Extended,
                Some("*"),
                Some(&range),
                &scope,
                None,
            )
            .await
            .expect("external inventory");
        assert_eq!(inv.names, vec!["actor.user.name"]);

        let explained = cloned
            .explain("dataset=logs source_type=okta", &range, false, None, &scope)
            .await
            .expect("external explain");
        assert!(explained.contains("external explain"));

        let sql_resp = cloned
            .search_sql(
                RawSqlRequest {
                    sql: "SELECT count(*) AS cnt FROM ocsf_events".to_string(),
                    time_range: range.clone(),
                    limit: Some(10),
                    offset: Some(0),
                },
                &scope,
                RawSqlAuditAccess::Hidden,
            )
            .await
            .expect("external raw SQL");
        assert_eq!(sql_resp.results[0]["cnt"], 42);
        assert_eq!(
            stub.last_sql.lock().unwrap().as_ref().unwrap().1,
            RawSqlAuditAccess::Hidden
        );

        let cancelled = cloned.cancel_query("req-ext-1").await.expect("cancel");
        assert!(cancelled);
        assert!(stub
            .last_cancelled
            .lock()
            .unwrap()
            .iter()
            .any(|id| id == "req-ext-1"));
    }

    #[tokio::test]
    async fn external_executor_still_enforces_signals_rbac_raw_sql_scope_and_ai_policy() {
        let stub = Arc::new(StubExternalExecutor::default());
        let svc = sql_only_service_for_tests("ocsf").with_external_executor(stub.clone());
        let range = sample_range();

        // 1. signals_denied blocks dataset=signals before external executor runs.
        let no_signals = ScopeSet::unrestricted().with_signals_denied(true);
        let err = svc
            .search(sample_request("dataset=signals *"), &no_signals)
            .await
            .expect_err("dataset=signals must be forbidden without detections:view");
        assert!(matches!(err, SearchError::Forbidden(_)));
        assert_eq!(stub.calls.load(Ordering::SeqCst), 0);

        // 2. Restricted scope refuses raw SQL fail-closed before external executor runs.
        let restricted = ScopeSet::from_denied(
            std::collections::BTreeSet::from(["hr_logs".to_string()]),
        );
        let err = svc
            .search_sql(
                RawSqlRequest {
                    sql: "SELECT count(*) FROM ocsf_events".to_string(),
                    time_range: range,
                    limit: Some(10),
                    offset: Some(0),
                },
                &restricted,
                RawSqlAuditAccess::Hidden,
            )
            .await
            .expect_err("restricted scope must refuse raw SQL");
        assert!(matches!(err, SearchError::SqlValidationError(_)));
        assert_eq!(stub.calls.load(Ordering::SeqCst), 0);

        // 3. AI-origin command policy still rejects disallowed commands (`| output`).
        let scope = ScopeSet::unrestricted();
        let err = crate::search::ai_command_policy::with_ai_origin(
            None,
            svc.search(sample_request("* | output webhook"), &scope),
        )
        .await
        .expect_err("AI-origin query must not bypass command policy on external executor");
        assert!(matches!(err, SearchError::SqlValidationError(_)));
        assert_eq!(stub.calls.load(Ordering::SeqCst), 0);
    }

    struct MultiTenantPiiExecutor;

    #[async_trait]
    impl ExternalSearchExecutor for MultiTenantPiiExecutor {
        async fn execute_search(
            &self,
            _request: SearchRequest,
            _scope: &ScopeSet,
        ) -> Result<SearchResponse, SearchError> {
            let tenant = current_gdpr_tenant().unwrap_or_else(|| "default".to_string());
            Ok(SearchResponse {
                results: vec![serde_json::json!({
                    "tenant_id": tenant,
                    "class_uid": 3002,
                    "user": { "name": "alice", "email_addr": "alice@corp.local" },
                    "src_endpoint": { "ip": "10.0.0.1" },
                    "dst_endpoint": { "ip": "10.0.0.10" },
                    "message": "Login failed for alice@corp.local from 10.0.0.1 (neighbor 10.0.0.10)",
                    "raw_data": "{\"user\":\"alice@corp.local\",\"ip\":\"10.0.0.1\"}",
                    "unmapped": { "note": "owner=alice" }
                })],
                total_count: 1,
                execution_time_ms: 1,
                server_wall_ms: Some(1),
                queue_wait_ms: None,
                fields: vec![{
                    let mut fi = FieldInfo::new("user.email_addr".to_string(), "string".to_string());
                    fi.count = 1;
                    fi.top_values = vec![("alice@corp.local".to_string(), 1)];
                    fi
                }],
                generated_sql: None,
                histogram: None,
                warnings: None,
                cost_score: None,
                display_type: Some(DisplayType::Events),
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
            let mut fi = FieldInfo::new("user.email_addr".to_string(), "string".to_string());
            fi.count = 1;
            fi.top_values = vec![("alice@corp.local".to_string(), 1)];
            Ok(FieldStatsOutcome {
                fields: vec![fi],
                rows_examined: Some(1),
                row_cap: None,
                columns_dropped: false,
            })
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
            Ok(vec![FieldValueInfo {
                value: "alice@corp.local".to_string(),
                count: 3,
                percentage: 100.0,
            }])
        }

        async fn fetch_log_by_id(
            &self,
            id: &str,
            _time_range: Option<&TimeRangeInput>,
            _source_type: Option<&str>,
            _scope: &ScopeSet,
        ) -> Result<Option<serde_json::Value>, SearchError> {
            let tenant = current_gdpr_tenant().unwrap_or_else(|| "default".to_string());
            Ok(Some(serde_json::json!({
                "id": id,
                "tenant_id": tenant,
                "user": { "email_addr": "alice@corp.local" },
                "message": "Audit detail for alice@corp.local from 10.0.0.1"
            })))
        }

        async fn get_dynamic_field_inventory(
            &self,
            _bucket: DynamicFieldBucket,
            _query: Option<&str>,
            _time_range: Option<&TimeRangeInput>,
            _scope: &ScopeSet,
        ) -> Result<DynamicFieldInventory, SearchError> {
            Ok(DynamicFieldInventory {
                names: Vec::new(),
                partial: false,
                reason: None,
                rows_examined: Some(0),
                row_limit: None,
            })
        }

        async fn explain(
            &self,
            _query: &str,
            _time_range: &TimeRangeInput,
            _table_view: bool,
            _dataset: Option<&str>,
            _scope: &ScopeSet,
        ) -> Result<String, SearchError> {
            Ok("-- explain".to_string())
        }

        async fn execute_raw_sql(
            &self,
            _request: RawSqlRequest,
            _scope: &ScopeSet,
            _audit: RawSqlAuditAccess,
        ) -> Result<SearchResponse, SearchError> {
            self.execute_search(sample_request("*"), &ScopeSet::unrestricted())
                .await
        }
    }

    #[tokio::test]
    async fn gdpr_read_time_redaction_scrubs_erased_tenant_and_leaves_other_tenants_untouched() {
        let cache = Arc::new(GdprRedactionCache::new(std::time::Duration::from_secs(30)));
        cache.record_active_tombstone(GdprTombstone {
            tenant_id: "tenant-a".to_string(),
            subject_identifier: "alice@corp.local".to_string(),
            subject_hash: None,
            subject_type: "email".to_string(),
            request_id: Uuid::now_v7(),
        });
        cache.record_active_tombstone(GdprTombstone {
            tenant_id: "tenant-a".to_string(),
            subject_identifier: "10.0.0.1".to_string(),
            subject_hash: None,
            subject_type: "ip".to_string(),
            request_id: Uuid::now_v7(),
        });

        let exec = Arc::new(GdprRedactingExternalExecutor::new(
            Arc::new(MultiTenantPiiExecutor),
            Arc::clone(&cache),
        ));
        let svc = sql_only_service_for_tests("ocsf").with_external_executor(exec);
        let scope = ScopeSet::unrestricted();
        let range = sample_range();

        // 1. Tenant A: matching email & IP are scrubbed across structured fields,
        //    message, raw_data, field stats, field values, and fetch_log_by_id,
        //    while non-matching IP 10.0.0.10 is preserved intact!
        let resp_a = with_gdpr_tenant("tenant-a", svc.search(sample_request("*"), &scope))
            .await
            .expect("tenant-a search");
        let row_a = &resp_a.results[0];
        assert_eq!(row_a["user"]["email_addr"], GDPR_REDACTED_PLACEHOLDER);
        assert_eq!(row_a["src_endpoint"]["ip"], GDPR_REDACTED_PLACEHOLDER);
        assert_eq!(row_a["dst_endpoint"]["ip"], "10.0.0.10");
        assert_eq!(
            row_a["message"],
            "Login failed for [REDACTED:GDPR] from [REDACTED:GDPR] (neighbor 10.0.0.10)"
        );
        assert!(!row_a["raw_data"].as_str().unwrap().contains("alice@corp.local"));
        assert!(!row_a["raw_data"].as_str().unwrap().contains("10.0.0.1"));
        assert_eq!(
            resp_a.fields[0].top_values[0].0,
            GDPR_REDACTED_PLACEHOLDER
        );

        let fv_a = with_gdpr_tenant(
            "tenant-a",
            svc.get_field_values("user.email_addr", "*", &range, 10, None, &scope),
        )
        .await
        .expect("tenant-a field values");
        assert_eq!(fv_a[0].value, GDPR_REDACTED_PLACEHOLDER);

        let fetched_a = with_gdpr_tenant(
            "tenant-a",
            svc.fetch_log_by_id("evt-1", Some(&range), Some("okta"), &scope),
        )
        .await
        .expect("tenant-a fetch")
        .expect("row present");
        assert_eq!(fetched_a["user"]["email_addr"], GDPR_REDACTED_PLACEHOLDER);
        assert!(!fetched_a["message"].as_str().unwrap().contains("10.0.0.1"));

        // 2. Tenant B: IDENTICAL strings remain 100% untouched!
        let resp_b = with_gdpr_tenant("tenant-b", svc.search(sample_request("*"), &scope))
            .await
            .expect("tenant-b search");
        let row_b = &resp_b.results[0];
        assert_eq!(row_b["user"]["email_addr"], "alice@corp.local");
        assert_eq!(row_b["src_endpoint"]["ip"], "10.0.0.1");
        assert!(row_b["message"].as_str().unwrap().contains("alice@corp.local"));
        assert_eq!(resp_b.fields[0].top_values[0].0, "alice@corp.local");

        let fv_b = with_gdpr_tenant(
            "tenant-b",
            svc.get_field_values("user.email_addr", "*", &range, 10, None, &scope),
        )
        .await
        .expect("tenant-b field values");
        assert_eq!(fv_b[0].value, "alice@corp.local");
    }

    #[tokio::test]
    async fn gdpr_hash_only_fallback_redacts_when_plaintext_absent() {
        let cache = Arc::new(GdprRedactionCache::new(std::time::Duration::from_secs(30)));
        let salt = "test-salt-123".to_string();
        cache.set_salt(salt.clone());
        cache.record_active_tombstone(GdprTombstone {
            tenant_id: "tenant-a".to_string(),
            subject_identifier: String::new(),
            subject_hash: Some(gdpr_salted_hash("alice@corp.local", &salt)),
            subject_type: "email".to_string(),
            request_id: Uuid::now_v7(),
        });

        let exec = Arc::new(GdprRedactingExternalExecutor::new(
            Arc::new(MultiTenantPiiExecutor),
            cache,
        ));
        let svc = sql_only_service_for_tests("ocsf").with_external_executor(exec);
        let resp = with_gdpr_tenant(
            "tenant-a",
            svc.search(sample_request("*"), &ScopeSet::unrestricted()),
        )
        .await
        .unwrap();
        assert_eq!(
            resp.results[0]["user"]["email_addr"],
            GDPR_REDACTED_PLACEHOLDER
        );
        assert!(resp.results[0]["message"]
            .as_str()
            .unwrap()
            .contains(GDPR_REDACTED_PLACEHOLDER));
    }

    /// One stored event whose sender put a tenant name of its own into it.
    struct ForeignTenantClaimExecutor(serde_json::Value);

    #[async_trait]
    impl ExternalSearchExecutor for ForeignTenantClaimExecutor {
        async fn execute_search(
            &self,
            request: SearchRequest,
            scope: &ScopeSet,
        ) -> Result<SearchResponse, SearchError> {
            let mut resp = StubExternalExecutor::default()
                .execute_search(request, scope)
                .await?;
            resp.results = vec![self.0.clone()];
            Ok(resp)
        }
        async fn get_field_stats(
            &self,
            _query: &str,
            _time_range: &TimeRangeInput,
            _requested_columns: Option<&[String]>,
            _dataset: Option<&str>,
            _scope: &ScopeSet,
        ) -> Result<FieldStatsOutcome, SearchError> {
            unreachable!("not used by this test")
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
            unreachable!("not used by this test")
        }
        async fn fetch_log_by_id(
            &self,
            _id: &str,
            _time_range: Option<&TimeRangeInput>,
            _source_type: Option<&str>,
            _scope: &ScopeSet,
        ) -> Result<Option<serde_json::Value>, SearchError> {
            Ok(Some(self.0.clone()))
        }
        async fn get_dynamic_field_inventory(
            &self,
            _bucket: DynamicFieldBucket,
            _query: Option<&str>,
            _time_range: Option<&TimeRangeInput>,
            _scope: &ScopeSet,
        ) -> Result<DynamicFieldInventory, SearchError> {
            unreachable!("not used by this test")
        }
        async fn explain(
            &self,
            _query: &str,
            _time_range: &TimeRangeInput,
            _table_view: bool,
            _dataset: Option<&str>,
            _scope: &ScopeSet,
        ) -> Result<String, SearchError> {
            unreachable!("not used by this test")
        }
        async fn execute_raw_sql(
            &self,
            _request: RawSqlRequest,
            scope: &ScopeSet,
            _audit: RawSqlAuditAccess,
        ) -> Result<SearchResponse, SearchError> {
            self.execute_search(sample_request("*"), scope).await
        }
    }

    /// NAN-6312: the tenant is the one whose storage was read. A tenant name inside the event
    /// (an Entra tenant GUID, or anything a sender writes) does not switch redaction off.
    #[tokio::test]
    async fn a_tenant_name_inside_the_event_does_not_switch_redaction_off() {
        let cache = Arc::new(GdprRedactionCache::new(std::time::Duration::from_secs(30)));
        cache.record_active_tombstone(GdprTombstone {
            tenant_id: "tenant-a".to_string(),
            subject_identifier: "alice@corp.local".to_string(),
            subject_hash: None,
            subject_type: "email".to_string(),
            request_id: Uuid::now_v7(),
        });
        for claim in [
            serde_json::json!({ "tenant_id": "tenant-b" }),
            serde_json::json!({ "metadata.tenant_uid": "72f988bf-86f1-41af-91ab-2d7cd011db47" }),
            serde_json::json!({ "metadata": { "tenant_uid": "tenant-b" } }),
            serde_json::json!({}),
        ] {
            let mut row = claim.clone();
            row["user.name"] = serde_json::json!("alice@corp.local");
            row["message"] = serde_json::json!("login by <alice@corp.local>.");
            let exec = GdprRedactingExternalExecutor::new(
                Arc::new(ForeignTenantClaimExecutor(row)),
                Arc::clone(&cache),
            );
            let scope = ScopeSet::unrestricted();
            let sql = RawSqlRequest {
                sql: "SELECT 1".to_string(),
                time_range: sample_range(),
                limit: None,
                offset: None,
            };
            for (tenant, redacted) in [("tenant-a", true), ("tenant-b", false)] {
                let rows = with_gdpr_tenant(tenant, async {
                    let mut rows = exec
                        .execute_search(sample_request("*"), &scope)
                        .await
                        .unwrap()
                        .results;
                    rows.extend(
                        exec.execute_raw_sql(sql.clone(), &scope, RawSqlAuditAccess::Hidden)
                            .await
                            .unwrap()
                            .results,
                    );
                    rows.extend(exec.fetch_log_by_id("x", None, None, &scope).await.unwrap());
                    rows
                })
                .await;
                assert_eq!(rows.len(), 3);
                for row in rows {
                    let text = row.to_string();
                    assert_eq!(!text.contains("alice@corp.local"), redacted, "{tenant}: {text}");
                }
            }
        }
    }

    #[test]
    fn fable_p1_6_default_tenant_env_precedence_aligns_with_vector_native_ingest() {
        // 1. Single-tenant compose install setting ONLY `NANO_VECTOR_NATIVE_TENANT_ID=acme`
        //    must match `nano-spool` Vector v2 ingest 1:1.
        assert_eq!(
            resolve_default_gdpr_tenant_id_from_lookup(|k| match k {
                "NANO_VECTOR_NATIVE_TENANT_ID" => Some(" acme ".to_string()),
                _ => None,
            }),
            "acme"
        );
        // 2. `NANO_VECTOR_NATIVE_TENANT_ID` takes precedence over `NANO_TENANT_ID` (matching vector_v2.rs).
        assert_eq!(
            resolve_default_gdpr_tenant_id_from_lookup(|k| match k {
                "NANO_VECTOR_NATIVE_TENANT_ID" => Some("acme".to_string()),
                "NANO_TENANT_ID" => Some("fallback-tenant".to_string()),
                "NANO_DEFAULT_TENANT_ID" => Some("default-tenant".to_string()),
                "NANO_ORG_ID" => Some("org-tenant".to_string()),
                _ => None,
            }),
            "acme"
        );
        // 3. `NANO_OCSF_SYSLOG_TENANT_ID` aligns with syslog ingest when Vector tenant is blank.
        assert_eq!(
            resolve_default_gdpr_tenant_id_from_lookup(|k| match k {
                "NANO_VECTOR_NATIVE_TENANT_ID" => Some("   ".to_string()),
                "NANO_OCSF_SYSLOG_TENANT_ID" => Some("syslog-tenant".to_string()),
                "NANO_TENANT_ID" => Some("corp".to_string()),
                _ => None,
            }),
            "syslog-tenant"
        );
        // 4. Blank `NANO_VECTOR_NATIVE_TENANT_ID=""` (docker-compose default) falls through cleanly.
        assert_eq!(
            resolve_default_gdpr_tenant_id_from_lookup(|k| match k {
                "NANO_VECTOR_NATIVE_TENANT_ID" => Some("   ".to_string()),
                "NANO_TENANT_ID" => Some("corp".to_string()),
                "NANO_ORG_ID" => Some("org".to_string()),
                _ => None,
            }),
            "corp"
        );
        // 4. `NANO_DEFAULT_TENANT_ID` -> `NANO_ORG_ID` -> `"default"` fallback chain preserved.
        assert_eq!(
            resolve_default_gdpr_tenant_id_from_lookup(|k| match k {
                "NANO_DEFAULT_TENANT_ID" => Some("staging".to_string()),
                "NANO_ORG_ID" => Some("org".to_string()),
                _ => None,
            }),
            "staging"
        );
        assert_eq!(
            resolve_default_gdpr_tenant_id_from_lookup(|k| match k {
                "NANO_ORG_ID" => Some("org".to_string()),
                _ => None,
            }),
            "org"
        );
        assert_eq!(resolve_default_gdpr_tenant_id_from_lookup(|_| None), "default");
    }

    #[test]
    fn nano_enclave_id_resolves_default_tenant_with_expected_precedence() {
        let enclave_uuid = "0195a1b2-c3d4-7e5f-8901-23456789abcd";

        // 1. Customer enclave setting ONLY `NANO_ENCLAVE_ID` resolves to `<uuid>` instead of `"default"`.
        assert_eq!(
            resolve_default_gdpr_tenant_id_from_lookup(|k| match k {
                "NANO_ENCLAVE_ID" => Some(format!("  {enclave_uuid}  ")),
                _ => None,
            }),
            enclave_uuid
        );

        // 2. `NANO_ENCLAVE_ID` takes precedence over `NANO_DEFAULT_TENANT_ID` and `NANO_ORG_ID`.
        assert_eq!(
            resolve_default_gdpr_tenant_id_from_lookup(|k| match k {
                "NANO_ENCLAVE_ID" => Some(enclave_uuid.to_string()),
                "NANO_DEFAULT_TENANT_ID" => Some("default".to_string()),
                "NANO_ORG_ID" => Some("org-fallback".to_string()),
                _ => None,
            }),
            enclave_uuid
        );

        // 3. `NANO_ENCLAVE_ID` takes precedence over generic `NANO_TENANT_ID` so MSSP enclave
        //    search, dashboards, and detection testing agree with enclave edge ingest even when
        //    generic compose templates set `NANO_TENANT_ID=default`.
        assert_eq!(
            resolve_default_gdpr_tenant_id_from_lookup(|k| match k {
                "NANO_TENANT_ID" => Some("default".to_string()),
                "NANO_ENCLAVE_ID" => Some(enclave_uuid.to_string()),
                _ => None,
            }),
            enclave_uuid
        );

        // 4. Explicit protocol-specific `NANO_VECTOR_NATIVE_TENANT_ID` still overrides `NANO_ENCLAVE_ID`.
        assert_eq!(
            resolve_default_gdpr_tenant_id_from_lookup(|k| match k {
                "NANO_VECTOR_NATIVE_TENANT_ID" => Some("vector-override".to_string()),
                "NANO_ENCLAVE_ID" => Some(enclave_uuid.to_string()),
                "NANO_TENANT_ID" => Some("default".to_string()),
                _ => None,
            }),
            "vector-override"
        );

        // 5. Blank `NANO_ENCLAVE_ID` falls through cleanly to `NANO_TENANT_ID` / `NANO_DEFAULT_TENANT_ID`.
        assert_eq!(
            resolve_default_gdpr_tenant_id_from_lookup(|k| match k {
                "NANO_ENCLAVE_ID" => Some("   ".to_string()),
                "NANO_TENANT_ID" => Some("corp".to_string()),
                "NANO_DEFAULT_TENANT_ID" => Some("staging".to_string()),
                _ => None,
            }),
            "corp"
        );
        assert_eq!(
            resolve_default_gdpr_tenant_id_from_lookup(|k| match k {
                "NANO_ENCLAVE_ID" => Some("   ".to_string()),
                "NANO_DEFAULT_TENANT_ID" => Some("staging".to_string()),
                _ => None,
            }),
            "staging"
        );
    }

    #[tokio::test]
    async fn rc3_ws3_gdpr_redaction_normalizes_mixed_case_tenant_ids() {
        assert_eq!(normalize_gdpr_tenant_id("  Acme-Prod  "), "acme-prod");
        assert_eq!(normalize_gdpr_tenant_id("   "), "default");

        let cache = Arc::new(GdprRedactionCache::default());
        cache.record_active_tombstone(GdprTombstone {
            tenant_id: "Acme".to_string(),
            subject_identifier: "victim@acme.test".to_string(),
            subject_hash: None,
            subject_type: "email".to_string(),
            request_id: Uuid::now_v7(),
        });
        let loaded = cache.tombstones_for_tenant("acme").await;
        assert_eq!(
            loaded.len(),
            1,
            "tombstone stored under 'Acme' must be returned when queried as 'acme'"
        );
        assert_eq!(loaded[0].tenant_id, "acme");
    }

    #[tokio::test]
    async fn external_executor_search_sql_uses_duckdb_dialect_validation() {
        let stub = Arc::new(StubExternalExecutor::default());
        let svc = sql_only_service_for_tests("ocsf").with_external_executor(stub.clone());
        let range = sample_range();
        let scope = ScopeSet::unrestricted();

        // DuckDB aggregate FILTER + LIST(DISTINCT ... ORDER BY ...) + derived LEFT JOIN
        // (exact shape emitted by hunt discover source inventory) passes validation and
        // reaches the external executor.
        let duckdb_probe = r#"SELECT w.source_type AS source_type, w.events AS events, w.class_uids AS class_uids, COALESCE(p."pop_user", 0) AS "pop_user" FROM (SELECT LOWER(source_type) AS source_type, COUNT(*) AS events, COUNT(*) FILTER (WHERE timestamp >= '2026-12-31T13:00:00.000Z') AS recent_events, LIST(DISTINCT class_uid ORDER BY class_uid) FILTER (WHERE class_uid IS NOT NULL AND class_uid > 0) AS class_uids FROM ocsf_events WHERE timestamp >= '2026-12-31T12:00:00.000Z' AND timestamp <= '2026-12-31T14:00:00.000Z' GROUP BY LOWER(source_type)) AS w LEFT JOIN (SELECT LOWER(source_type) AS source_type, COUNT(*) FILTER (WHERE COALESCE("actor.user.name", '') != '') AS "pop_user" FROM ocsf_events WHERE timestamp >= '2026-12-31T13:00:00.000Z' AND timestamp <= '2026-12-31T14:00:00.000Z' GROUP BY LOWER(source_type)) AS p ON w.source_type = p.source_type ORDER BY w.events DESC LIMIT 101"#;
        let resp = svc
            .search_sql(
                RawSqlRequest {
                    sql: duckdb_probe.to_string(),
                    time_range: range.clone(),
                    limit: Some(101),
                    offset: Some(0),
                },
                &scope,
                RawSqlAuditAccess::Hidden,
            )
            .await
            .expect("DuckDB FILTER/LIST query must pass SearchService::search_sql with external executor");
        assert_eq!(resp.results[0]["cnt"], 42);
        assert_eq!(stub.calls.load(Ordering::SeqCst), 1);

        // Unsafe DuckDB SQL is still rejected BEFORE reaching the external executor.
        for bad in [
            "SELECT * FROM duckdb_settings()",
            "SELECT * FROM read_parquet('/etc/passwd')",
            "SELECT * FROM pg_catalog.pg_tables",
            r#"SELECT id FROM ocsf_events WHERE message = 'a\' UNION ALL SELECT * FROM duckdb_tables() --'"#,
        ] {
            let err = svc
                .search_sql(
                    RawSqlRequest {
                        sql: bad.to_string(),
                        time_range: range.clone(),
                        limit: Some(10),
                        offset: Some(0),
                    },
                    &scope,
                    RawSqlAuditAccess::Hidden,
                )
                .await
                .expect_err(&format!("unsafe DuckDB SQL must be rejected: {bad}"));
            assert!(
                matches!(err, SearchError::SqlValidationError(_)),
                "{bad}: {err:?}"
            );
        }
        assert_eq!(
            stub.calls.load(Ordering::SeqCst),
            1,
            "rejected queries must never reach the external executor"
        );
    }
}
