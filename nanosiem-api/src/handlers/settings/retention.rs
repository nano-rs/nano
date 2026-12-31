// SPDX-License-Identifier: AGPL-3.0-or-later

//! PostgreSQL retention and ClickHouse storage handlers

use axum::{extract::State, Extension, Json};
use nanosiem_core::audit::{
    AuditEvent, AuditSource, ClientContext, CH_RETENTION_RUN_TRIGGERED, CH_RETENTION_UPDATED,
    RETENTION_CONFIG_UPDATED, RETENTION_RUN_TRIGGERED,
};
use nanosiem_core::auth::permissions;
use nanosiem_core::settings::{
    ClickHouseStorageStats, DualSystemSettings, RetentionConfig, StorageStats, SystemSettings,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::error::{ApiError, ErrorResponse};
use crate::handlers::AuditExt;
use crate::middleware::{ensure_any_permission, ensure_permission, AuthContext};
use crate::state::AppState;

// ============================================================================
// Request/Response Types
// ============================================================================

/// Response for retention configuration
#[derive(Debug, Serialize, ToSchema)]
pub struct RetentionConfigResponse {
    pub enabled: bool,
    pub retention_days: u32,
    pub job_id: Option<i32>,
}

impl From<RetentionConfig> for RetentionConfigResponse {
    fn from(config: RetentionConfig) -> Self {
        Self {
            enabled: config.enabled,
            retention_days: config.retention_days,
            job_id: config.job_id,
        }
    }
}

/// Request to update retention configuration
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateRetentionRequest {
    pub enabled: bool,
    pub retention_days: u32,
}

/// Response for storage statistics
#[derive(Debug, Serialize, ToSchema)]
pub struct StorageStatsResponse {
    pub total_size_bytes: i64,
    pub total_size_pretty: String,
    pub chunk_count: i64,
    pub compressed_chunks: i64,
    pub oldest_log: Option<String>,
    pub newest_log: Option<String>,
    pub log_count: i64,
}

impl From<StorageStats> for StorageStatsResponse {
    fn from(stats: StorageStats) -> Self {
        Self {
            total_size_bytes: stats.total_size_bytes,
            total_size_pretty: stats.total_size_pretty,
            chunk_count: stats.chunk_count,
            compressed_chunks: stats.compressed_chunks,
            oldest_log: stats.oldest_log.map(|t| t.to_rfc3339()),
            newest_log: stats.newest_log.map(|t| t.to_rfc3339()),
            log_count: stats.log_count,
        }
    }
}

/// Response for ClickHouse / nanostore log storage statistics
#[derive(Debug, Serialize, ToSchema)]
pub struct ClickHouseStorageStatsResponse {
    pub total_size_bytes: u64,
    pub total_size_pretty: String,
    pub row_count: u64,
    pub partition_count: u64,
    pub parts_count: u64,
    pub oldest_log: Option<String>,
    pub newest_log: Option<String>,
    pub compression_ratio: f64,
    pub uncompressed_size_bytes: u64,
    /// The event table's DELETE TTL in days, read from its DDL. `null` when
    /// it cannot be read.
    pub ttl_days: Option<u32>,
    /// Who set the retention last: `deployment` (`NANO_RETENTION_DAYS`),
    /// `ui`, or `null` (the shipped default).
    pub retention_source: Option<String>,
    /// The `NANO_RETENTION_DAYS` value the migrator last applied, if any.
    pub deployment_retention_days: Option<u32>,
    /// Live hot NVMe segment count (`nano-ocsf` mode).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hot_segments: Option<u64>,
    /// Live hot NVMe bytes (`nano-ocsf` mode).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hot_bytes: Option<u64>,
    /// Live cold Parquet segment count (`nano-ocsf` mode).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cold_segments: Option<u64>,
    /// Live cold Parquet bytes (`nano-ocsf` mode).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cold_bytes: Option<u64>,
    /// Active cold-tier provider (`none`, `local`, `s3`, `gcs`, `azure`, `r2`, or `rustfs`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cold_provider: Option<String>,
    /// Effective retention TTL in days currently enforced by the storage engine across hot NVMe
    /// and cold Parquet tiers (`nano-ocsf` mode). Never silently reports an unapplied PostgreSQL
    /// UI override as active engine retention (`A1.8`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_retention_days: Option<u32>,
    /// Active retention TTL in days reported directly by `nano-spool` (`A1.8`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engine_retention_days: Option<u32>,
    /// UI/PostgreSQL requested retention TTL in days that differs from `engine_retention_days`
    /// and has not yet been applied by `nano-spool` (`A1.8`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_retention_days: Option<u32>,
    /// Synchronization status between PostgreSQL retention settings and the active `nano-spool`
    /// engine (`"synced"`, `"pending_engine_apply"`, or `"unconfigured"`, `A1.8`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retention_sync_status: Option<String>,
}

impl From<ClickHouseStorageStats> for ClickHouseStorageStatsResponse {
    fn from(stats: ClickHouseStorageStats) -> Self {
        Self {
            total_size_bytes: stats.total_size_bytes,
            total_size_pretty: stats.total_size_pretty,
            row_count: stats.row_count,
            partition_count: stats.partition_count,
            parts_count: stats.parts_count,
            oldest_log: stats.oldest_log.map(|t| t.to_rfc3339()),
            newest_log: stats.newest_log.map(|t| t.to_rfc3339()),
            compression_ratio: stats.compression_ratio,
            uncompressed_size_bytes: stats.uncompressed_size_bytes,
            ttl_days: stats.ttl_days,
            retention_source: stats.retention_source,
            deployment_retention_days: stats.deployment_retention_days,
            hot_segments: None,
            hot_bytes: None,
            cold_segments: None,
            cold_bytes: None,
            cold_provider: None,
            effective_retention_days: None,
            engine_retention_days: None,
            pending_retention_days: None,
            retention_sync_status: None,
        }
    }
}

/// Disk pressure status for the API response
#[derive(Debug, Serialize, ToSchema)]
pub struct DiskPressureStatusResponse {
    /// Current disk usage fraction (0.0–1.0)
    pub usage_fraction: f64,
    /// Total disk bytes
    pub total_bytes: u64,
    /// Used disk bytes
    pub used_bytes: u64,
    /// Free disk bytes
    pub free_bytes: u64,
    /// Current pressure level (normal, elevated, critical, emergency)
    pub level: String,
    /// Estimated days of retention remaining
    pub estimated_retention_days: Option<f64>,
    /// Number of partition-dates dropped since service started
    pub partitions_dropped: u64,
    /// Whether ingestion is currently paused (cluster-wide, from PostgreSQL;
    /// see `StorageOverviewResponse.ingestion` for who paused it and why)
    pub ingestion_paused: bool,
    /// Configured high watermark
    pub high_watermark: f64,
    /// Configured low watermark
    pub low_watermark: f64,
    /// Configured critical threshold
    pub critical_threshold: f64,
    /// Configured emergency threshold
    pub emergency_threshold: f64,
}

/// Combined storage overview response
#[derive(Debug, Serialize, ToSchema)]
pub struct StorageOverviewResponse {
    /// Whether ClickHouse is enabled for log storage
    pub clickhouse_enabled: bool,
    /// PostgreSQL storage stats (metadata)
    pub postgres: Option<StorageStatsResponse>,
    /// ClickHouse storage stats (logs)
    pub clickhouse: Option<ClickHouseStorageStatsResponse>,
    /// Disk pressure status (only when ClickHouse is enabled)
    pub disk_pressure: Option<DiskPressureStatusResponse>,
    /// NAN-5217: the cluster-wide ingestion pause, read from PostgreSQL (the
    /// same answer on every app host). `null` only when PostgreSQL could not
    /// be read.
    pub ingestion: Option<super::ingestion::IngestionPauseStatusResponse>,
}

/// Request to update ClickHouse retention
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateClickHouseRetentionRequest {
    /// Event retention in days (1 to 3650).
    #[schema(minimum = 1, maximum = 3650)]
    pub retention_days: u32,
}

// ============================================================================
// Handler Functions
// ============================================================================
// Note: `From<RetentionError> for ApiError` lifted to nanosiem-api-lib in
// NAN-752 (orphan rule — `ApiError` lives there now).

/// Get retention configuration
///
/// GET /api/settings/retention
#[utoipa::path(
    get,
    path = "/api/settings/retention",
    tag = "settings",
    responses(
        (status = 200, description = "Retention configuration", body = RetentionConfigResponse),
        (status = 403, description = "Missing permission", body = ErrorResponse),
        (status = 500, description = "Internal error", body = ErrorResponse)
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_retention_config(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<RetentionConfigResponse>, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_RETENTION)?;

    let settings = SystemSettings::new(state.pool.clone());
    let config = settings.get_retention_config().await?;
    Ok(Json(RetentionConfigResponse::from(config)))
}

/// Update retention configuration
///
/// PUT /api/settings/retention
#[utoipa::path(
    put,
    path = "/api/settings/retention",
    tag = "settings",
    request_body = UpdateRetentionRequest,
    responses(
        (status = 200, description = "Retention updated", body = RetentionConfigResponse),
        (status = 403, description = "Missing permission", body = ErrorResponse),
        (status = 500, description = "Internal error", body = ErrorResponse)
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn update_retention_config(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Json(request): Json<UpdateRetentionRequest>,
) -> Result<Json<RetentionConfigResponse>, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_RETENTION)?;
    super::ensure_not_tenant_limited(&auth)?;

    let settings = SystemSettings::new(state.pool.clone());

    let config = RetentionConfig {
        enabled: request.enabled,
        retention_days: request.retention_days,
        job_id: None,
    };

    let updated = settings.update_retention_config(config).await?;

    state.emit_audit(
        AuditEvent::builder(AuditSource::Settings, RETENTION_CONFIG_UPDATED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("settings", None, Some("retention".to_string()))
            .client_context(&client)
            .build(),
    );

    Ok(Json(RetentionConfigResponse::from(updated)))
}

/// Get storage statistics
///
/// GET /api/settings/storage
#[utoipa::path(
    get,
    path = "/api/settings/storage",
    tag = "settings",
    responses(
        (status = 200, description = "Storage statistics", body = StorageStatsResponse),
        (status = 403, description = "Missing permission", body = ErrorResponse),
        (status = 500, description = "Internal error", body = ErrorResponse)
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_storage_stats(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<StorageStatsResponse>, ApiError> {
    ensure_any_permission(&auth, &[permissions::SETTINGS_VIEW, permissions::SETTINGS_RETENTION])?;

    let settings = SystemSettings::new(state.pool.clone());
    let stats = settings.get_storage_stats().await?;
    Ok(Json(StorageStatsResponse::from(stats)))
}

/// Run retention now (manually drop old chunks)
///
/// POST /api/settings/retention/run
#[utoipa::path(
    post,
    path = "/api/settings/retention/run",
    tag = "settings",
    responses(
        (status = 200, description = "Retention job started", body = serde_json::Value),
        (status = 403, description = "Missing permission", body = ErrorResponse),
        (status = 500, description = "Internal error", body = ErrorResponse)
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn run_retention_now(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
) -> Result<Json<serde_json::Value>, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_RETENTION)?;
    super::ensure_not_tenant_limited(&auth)?;

    let settings = SystemSettings::new(state.pool.clone());
    let dropped = settings.run_retention_now().await?;

    state.emit_audit(
        AuditEvent::builder(AuditSource::Settings, RETENTION_RUN_TRIGGERED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("settings", None, Some("retention".to_string()))
            .client_context(&client)
            .build(),
    );

    Ok(Json(serde_json::json!({
        "success": true,
        "chunks_dropped": dropped
    })))
}

#[cfg(test)]
pub(crate) fn compose_nanostore_storage_stats_response(
    stats: &nanosiem_search::nano_ocsf::prevalence_cutover::NanoStoreStorageStats,
    cold: &nanosiem_search::nano_ocsf::NanoColdTierStats,
    record: &nanosiem_core::settings::ClickHouseRetentionRecord,
) -> ClickHouseStorageStatsResponse {
    compose_nanostore_storage_stats_response_with_compactor(stats, cold, record, None)
}

/// Merge hot NVMe and cold Parquet tier stats with an optional Multi-VM compactor-acknowledged
/// retention value (`nanostore_retention_policy.applied_retention_days`, WS3 P0-1).
pub(crate) fn compose_nanostore_storage_stats_response_with_compactor(
    stats: &nanosiem_search::nano_ocsf::prevalence_cutover::NanoStoreStorageStats,
    cold: &nanosiem_search::nano_ocsf::NanoColdTierStats,
    record: &nanosiem_core::settings::ClickHouseRetentionRecord,
    compactor_applied_retention_days: Option<u32>,
) -> ClickHouseStorageStatsResponse {
    use nanosiem_search::nano_ocsf::prevalence_cutover::format_storage_bytes;

    let total_size_bytes = stats.total_size_bytes.saturating_add(cold.cold_bytes);
    let row_count = stats.row_count.saturating_add(cold.cold_rows);
    let parts_count = stats.segment_count.saturating_add(cold.cold_segments);
    let partition_count = stats
        .utc_day_partition_count
        .saturating_add(cold.cold_utc_day_partitions);
    let uncompressed_size_bytes = stats
        .uncompressed_size_bytes
        .saturating_add(cold.cold_uncompressed_bytes);
    let compression_ratio = if total_size_bytes > 0 && uncompressed_size_bytes > 0 {
        uncompressed_size_bytes as f64 / total_size_bytes as f64
    } else {
        stats.compression_ratio
    };

    let oldest_log = match (stats.oldest_log, cold.oldest_cold_log) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    let newest_log = match (stats.newest_log, cold.newest_cold_log) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };

    // A1.8 + WS3 P0-1: Distinguish the retention TTL actually enforced by the `nano-spool` engine
    // (the leader compactor in Multi-VM mode, or live store in Single-VM mode) from an unapplied
    // UI override stored in PostgreSQL so operators are never misled into believing PG retention
    // is active before the engine applies it.
    let engine_retention_days = compactor_applied_retention_days
        .or(cold.effective_retention_days)
        .or(stats.configured_retention_days);
    let pending_retention_days = record
        .days
        .filter(|&ui_days| engine_retention_days != Some(ui_days));
    let effective_retention_days = engine_retention_days;
    let retention_sync_status = if pending_retention_days.is_some() {
        "pending_engine_apply"
    } else if engine_retention_days.is_some() {
        "synced"
    } else {
        "unconfigured"
    };
    let retention_source = if pending_retention_days.is_some() {
        engine_retention_days
            .map(|_| "deployment".to_string())
            .or_else(|| record.source.clone())
    } else {
        record
            .source
            .clone()
            .or_else(|| engine_retention_days.map(|_| "deployment".to_string()))
    };
    let deployment_retention_days = record
        .env_applied
        .or(cold.effective_retention_days)
        .or(stats.configured_retention_days);

    ClickHouseStorageStatsResponse {
        total_size_bytes,
        total_size_pretty: format_storage_bytes(total_size_bytes),
        row_count,
        partition_count,
        parts_count,
        oldest_log: oldest_log.map(|t| t.to_rfc3339()),
        newest_log: newest_log.map(|t| t.to_rfc3339()),
        compression_ratio,
        uncompressed_size_bytes,
        ttl_days: effective_retention_days,
        retention_source,
        deployment_retention_days,
        hot_segments: Some(cold.hot_segments),
        hot_bytes: Some(cold.hot_bytes),
        cold_segments: Some(cold.cold_segments),
        cold_bytes: Some(cold.cold_bytes),
        cold_provider: Some(cold.provider.clone()),
        effective_retention_days,
        engine_retention_days,
        pending_retention_days,
        retention_sync_status: Some(retention_sync_status.to_string()),
    }
}

/// Sidecar policy filename persisted atomically under `NANO_OCSF_DATA_DIR` (separate from
/// `manifest.json` so writes NEVER race `manifest.lock`) for `nano-spool` to pick up (`A1.8`).
pub(crate) const NANO_RETENTION_POLICY_FILE_NAME: &str = "retention_policy.json";

/// Atomically persist the UI retention policy into `<data_dir>/retention_policy.json` via
/// temp-file write + rename (zero `manifest.json` / `manifest.lock` contention, `A1.8`).
pub(crate) fn persist_nanostore_retention_policy_file(
    data_dir: &std::path::Path,
    retention_days: u32,
) -> Result<std::path::PathBuf, String> {
    std::fs::create_dir_all(data_dir)
        .map_err(|e| format!("create nanostore data_dir {}: {e}", data_dir.display()))?;
    let target = data_dir.join(NANO_RETENTION_POLICY_FILE_NAME);
    let tmp = data_dir.join(format!(
        ".{}.{}.{}.tmp",
        NANO_RETENTION_POLICY_FILE_NAME,
        std::process::id(),
        uuid::Uuid::now_v7()
    ));
    let payload = serde_json::json!({
        "retention_days": retention_days,
        "source": "ui",
        "updated_at": chrono::Utc::now().to_rfc3339(),
    });
    let bytes = serde_json::to_vec_pretty(&payload)
        .map_err(|e| format!("serialize retention policy: {e}"))?;
    std::fs::write(&tmp, bytes)
        .map_err(|e| format!("write temp retention policy {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &target).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("rename retention policy to {}: {e}", target.display())
    })?;
    Ok(target)
}

/// Best-effort push of a UI retention policy update to all configured `nano-spool` ingest nodes
/// via `PUT /internal/storage/retention` (with `X-Nano-Internal-Token`). Returns
/// `(all_synced, synced_nodes, total_nodes)` (`A1.8`).
async fn try_sync_retention_to_ingest_nodes(
    pool: &sqlx::PgPool,
    retention_days: u32,
) -> (bool, usize, usize) {
    let base_urls =
        crate::handlers::parsers_forge::resolve_forge_ingest_base_urls_dynamic(pool).await;
    if base_urls.is_empty() {
        return (false, 0, 0);
    }
    let token = crate::handlers::parsers_forge::resolve_internal_control_token();
    let Ok(client) = nanosiem_core::internal_tls_client::nanostore_client_builder()
        .connect_timeout(std::time::Duration::from_secs(2))
        .timeout(std::time::Duration::from_secs(4))
        .redirect(reqwest::redirect::Policy::none())
        .build()
    else {
        return (false, 0, base_urls.len());
    };
    let mut synced = 0usize;
    for base in &base_urls {
        let url = format!("{}/internal/storage/retention", base.trim_end_matches('/'));
        let mut req = client
            .put(&url)
            .json(&serde_json::json!({ "retention_days": retention_days }));
        if let Some(ref tok) = token {
            req = req.header(
                crate::handlers::parsers_forge::INTERNAL_CONTROL_TOKEN_HEADER,
                tok,
            );
        }
        match req.send().await {
            Ok(resp) if resp.status().is_success() => {
                synced += 1;
            }
            Ok(resp) => {
                tracing::debug!(
                    url = %url,
                    status = %resp.status(),
                    "nano-spool node did not accept live retention sync; policy persisted for engine pickup"
                );
            }
            Err(err) => {
                tracing::debug!(
                    url = %url,
                    error = %err,
                    "nano-spool node unreachable for live retention sync; policy persisted for engine pickup"
                );
            }
        }
    }
    (synced == base_urls.len() && synced > 0, synced, base_urls.len())
}

/// Best-effort forward of manual retention execution to `nano-spool` ingest nodes via
/// `POST /internal/storage/retention/run` so the owning `manifest.lock` writer performs the
/// manifest mutation directly (`A1.8`). Returns `Some(total_rows_deleted)` if every node accepted.
async fn try_trigger_retention_run_on_ingest_nodes(
    pool: &sqlx::PgPool,
    retention_days: u32,
) -> Option<u64> {
    let base_urls =
        crate::handlers::parsers_forge::resolve_forge_ingest_base_urls_dynamic(pool).await;
    if base_urls.is_empty() {
        return None;
    }
    let token = crate::handlers::parsers_forge::resolve_internal_control_token();
    let client = nanosiem_core::internal_tls_client::nanostore_client_builder()
        .connect_timeout(std::time::Duration::from_secs(2))
        .timeout(std::time::Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .ok()?;
    let mut total_deleted = 0u64;
    for base in &base_urls {
        let url = format!(
            "{}/internal/storage/retention/run",
            base.trim_end_matches('/')
        );
        let mut req = client
            .post(&url)
            .json(&serde_json::json!({ "retention_days": retention_days }));
        if let Some(ref tok) = token {
            req = req.header(
                crate::handlers::parsers_forge::INTERNAL_CONTROL_TOKEN_HEADER,
                tok,
            );
        }
        let resp = req.send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let body: serde_json::Value = resp.json().await.unwrap_or_default();
        let deleted = body
            .get("rows_deleted")
            .and_then(|v| v.as_u64())
            .or_else(|| body.get("rows_evicted").and_then(|v| v.as_u64()))
            .unwrap_or(0);
        total_deleted = total_deleted.saturating_add(deleted);
    }
    Some(total_deleted)
}

/// Outcome of a Multi-VM compactor manual retention run (WS3 P0-1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct MultiVmRetentionRunOutcome {
    pub request_id: Option<String>,
    pub rows_deleted: u64,
    pub segments_tombstoned: u64,
    pub tombstones_gc_deleted: u64,
}

fn resolve_compactor_base_url() -> Option<String> {
    for var in ["NANO_OCSF_COMPACTOR_URL", "NANO_COMPACTOR_URL"] {
        if let Ok(raw) = std::env::var(var) {
            let trimmed = raw.trim().trim_end_matches('/');
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn resolve_compactor_admin_token() -> Option<String> {
    if let Ok(raw) = std::env::var("NANO_INTERNAL_ADMIN_TOKEN") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    crate::handlers::parsers_forge::resolve_internal_control_token()
}

/// SQL statement persisting a UI hot-retention update in PostgreSQL (`nanostore_retention_policy`,
/// migration 425+ N-1-safe schema with `hot_tier_source` and `hot_tier_forever`, NEW-P0-02 / P1-15).
///
/// Updates ONLY hot-tier columns (`retention_days`, `hot_tier_forever = FALSE`, `source = 'ui'`,
/// `hot_tier_source = 'ui'`), never clobbering `cold_tier_retention_days`, `cold_tier_forever`,
/// or `cold_tier_source`.
const MULTIVM_RETENTION_POLICY_UPSERT_V2_SQL: &str = r#"
        INSERT INTO nanostore_retention_policy (
            id, retention_days, hot_tier_forever, cold_tier_retention_days, cold_tier_forever,
            source, hot_tier_source, cold_tier_source, updated_at
        ) VALUES ('default', $1, FALSE, NULL, FALSE, 'ui', 'ui', 'deployment', NOW())
        ON CONFLICT (id) DO UPDATE SET
            retention_days = EXCLUDED.retention_days,
            hot_tier_forever = FALSE,
            source = 'ui',
            hot_tier_source = 'ui',
            updated_at = NOW()
        "#;

/// Legacy N-1 fallback SQL statement persisting a UI hot-retention update in PostgreSQL
/// (`nanostore_retention_policy`) when migration 425 columns are not yet applied.
///
/// Initial insert stores `cold_tier_retention_days = NULL` (falling back to the compactor's
/// `NANO_COLD_TIER_RETENTION_DAYS` env/config), and `ON CONFLICT (id) DO UPDATE` leaves any
/// existing `cold_tier_retention_days` untouched so saving hot retention in the UI never clobbers
/// a separate cold-tier retention policy (Fable rc17 P0 #2 + Astra P1-15).
const MULTIVM_RETENTION_POLICY_UPSERT_SQL: &str = r#"
        INSERT INTO nanostore_retention_policy (
            id, retention_days, cold_tier_retention_days, source, updated_at
        ) VALUES ('default', $1, NULL, 'ui', NOW())
        ON CONFLICT (id) DO UPDATE SET
            retention_days = EXCLUDED.retention_days,
            source = 'ui',
            updated_at = NOW()
        "#;

/// SQL statement persisting an explicit cold-tier retention policy update with independent
/// per-tier provenance (`cold_tier_source`) and N-1 rollback-safe forever encoding (`NEW-P0-02`,
/// `P0-10`, `P1-15`).
///
/// When storing `0 = forever`, callers bind `cold_tier_retention_days = 3650` AND
/// `cold_tier_forever = TRUE` so an `rc.16`/`rc.17` rollback reader sees `3650` (> 0) and NEVER
/// falls through to 30-day hot expiry, while HEAD reads `cold_tier_forever = TRUE` as `Forever`.
/// `ON CONFLICT (id) DO UPDATE` updates ONLY cold columns, never clobbering hot retention/provenance.
const MULTIVM_COLD_RETENTION_POLICY_UPSERT_SQL: &str = r#"
        INSERT INTO nanostore_retention_policy (
            id, retention_days, cold_tier_retention_days, cold_tier_forever,
            source, hot_tier_source, cold_tier_source, updated_at
        ) VALUES ('default', $1, $2, $3, 'deployment', 'deployment', $4, NOW())
        ON CONFLICT (id) DO UPDATE SET
            cold_tier_retention_days = EXCLUDED.cold_tier_retention_days,
            cold_tier_forever = EXCLUDED.cold_tier_forever,
            cold_tier_source = EXCLUDED.cold_tier_source,
            updated_at = NOW()
        "#;

/// N-1 fallback cold-tier retention upsert when migration 425's `cold_tier_forever` /
/// `cold_tier_source` columns are not yet applied (finite days `1..=3650` or `NULL` only).
const MULTIVM_COLD_RETENTION_POLICY_UPSERT_LEGACY_SQL: &str = r#"
        INSERT INTO nanostore_retention_policy (
            id, retention_days, cold_tier_retention_days, source, updated_at
        ) VALUES ('default', $1, $2, 'deployment', NOW())
        ON CONFLICT (id) DO UPDATE SET
            cold_tier_retention_days = EXCLUDED.cold_tier_retention_days,
            updated_at = NOW()
        "#;

/// SQL statement marking an unclaimed manual retention run request `failed` when the API
/// 15s poll window times out, so a stale request cannot fire hours later when the compactor
/// returns online (Fable rc17 P1 #4).
const MULTIVM_RETENTION_RUN_TIMEOUT_SQL: &str = r#"
        UPDATE nanostore_retention_run_requests
        SET status = 'failed',
            error_message = $2,
            completed_at = NOW(),
            updated_at = NOW()
        WHERE id = $1 AND status = 'pending'
        "#;

/// Build the JSON payload for `PUT /internal/storage/retention` on `--role compactor`.
///
/// Omits `cold_tier_retention_days` so saving hot retention from the UI never overwrites
/// an operator's separate cold-tier retention setting.
fn compactor_retention_update_payload(retention_days: u32) -> serde_json::Value {
    serde_json::json!({
        "retention_days": retention_days,
    })
}

/// Build a JSON payload for `PUT /internal/storage/retention` when an explicit cold-tier override
/// (including `Some(0)` meaning keep forever, Astra P0-10) is being pushed to `--role compactor`.
#[allow(dead_code)]
fn compactor_cold_retention_update_payload(
    retention_days: u32,
    cold_tier_retention_days: Option<u32>,
) -> serde_json::Value {
    match cold_tier_retention_days {
        Some(cold_days) => serde_json::json!({
            "retention_days": retention_days,
            "cold_tier_retention_days": cold_days,
        }),
        None => compactor_retention_update_payload(retention_days),
    }
}

/// Encode cold-tier retention days into N-1 rollback-safe `(cold_tier_retention_days,
/// cold_tier_forever)` columns (`NEW-P0-02` / `P0-10` / `P1-15`):
/// - `None` (inherit hot / deployment default) => `(None, false)`
/// - `Some(0)` (`Forever`) => `(Some(3650), true)` so `rc.16`/`rc.17` readers NEVER see `0`
/// - `Some(1..=3650)` => `(Some(d), false)`
#[allow(dead_code)]
fn encode_n1_safe_cold_retention_days(
    cold_tier_retention_days: Option<u32>,
) -> Result<(Option<i32>, bool), ApiError> {
    match cold_tier_retention_days {
        None => Ok((None, false)),
        Some(0) => Ok((Some(3650), true)),
        Some(days) if days <= 3650 => Ok((Some(days as i32), false)),
        Some(days) => Err(ApiError::BadRequest(format!(
            "invalid cold_tier_retention_days {days} (must be 0 for forever or 1..=3650)"
        ))),
    }
}

/// Validate cold-tier retention days (`None` = inherit/deployment default, `Some(0)` = forever,
/// `Some(1..=3650)` = finite days; Astra P0-10 & P1-15).
#[allow(dead_code)]
fn normalize_cold_retention_days(
    cold_tier_retention_days: Option<u32>,
) -> Result<Option<i32>, ApiError> {
    match cold_tier_retention_days {
        None => Ok(None),
        Some(0) => Ok(Some(0)),
        Some(days) if days <= 3650 => Ok(Some(days as i32)),
        Some(days) => Err(ApiError::BadRequest(format!(
            "invalid cold_tier_retention_days {days} (must be 0 for forever or 1..=3650)"
        ))),
    }
}

/// Validate per-tier retention provenance (`ui`, `api`, `operator`, or `deployment`; Astra P1-15).
#[allow(dead_code)]
fn normalize_retention_provenance_source(source: &str) -> Result<&'static str, ApiError> {
    match source.trim().to_ascii_lowercase().as_str() {
        "ui" => Ok("ui"),
        "api" => Ok("api"),
        "operator" => Ok("operator"),
        "deployment" => Ok("deployment"),
        other => Err(ApiError::BadRequest(format!(
            "invalid retention provenance source {other:?}"
        ))),
    }
}

/// Persist an explicit Multi-VM cold-tier retention override (including `Some(0)` for forever,
/// encoded N-1-safely as `cold_tier_retention_days = 3650, cold_tier_forever = TRUE`; `NEW-P0-02`
/// & `P1-15`) with independent per-tier provenance in PostgreSQL (`nanostore_retention_policy`).
#[allow(dead_code)]
pub(crate) async fn upsert_multivm_cold_retention_policy(
    pool: &sqlx::PgPool,
    default_hot_days: u32,
    cold_tier_retention_days: Option<u32>,
    source: &str,
) -> Result<(), ApiError> {
    let hot_i32 = i32::try_from(default_hot_days.clamp(1, 3650)).map_err(|_| {
        ApiError::BadRequest(format!("invalid default_hot_days {default_hot_days}"))
    })?;
    let (cold_i32, cold_forever) = encode_n1_safe_cold_retention_days(cold_tier_retention_days)?;
    let norm_source = normalize_retention_provenance_source(source)?;

    let res = sqlx::query(MULTIVM_COLD_RETENTION_POLICY_UPSERT_SQL)
        .bind(hot_i32)
        .bind(cold_i32)
        .bind(cold_forever)
        .bind(norm_source)
        .execute(pool)
        .await;
    match res {
        Ok(_) => {
            nanosiem_core::nanostore_control_plane::notify_control_plane(
                pool,
                nanosiem_core::nanostore_control_plane::DOMAIN_RETENTION,
            )
            .await;
            Ok(())
        }
        Err(sqlx::Error::Database(db)) if db.code().as_deref() == Some("42P01") => {
            tracing::warn!(
                "nanostore_retention_policy table absent (migration 421 pending); skipping cold-tier policy upsert"
            );
            Ok(())
        }
        Err(sqlx::Error::Database(db)) if db.code().as_deref() == Some("42703") => {
            if cold_forever {
                return Err(ApiError::BadRequest(
                    "cold_tier_retention_days = 0 (forever) requires migration 425".to_string(),
                ));
            }
            // N-1 compatibility before migration 425 adds `cold_tier_forever` / `cold_tier_source`.
            match sqlx::query(MULTIVM_COLD_RETENTION_POLICY_UPSERT_LEGACY_SQL)
                .bind(hot_i32)
                .bind(cold_i32)
                .execute(pool)
                .await
            {
                Ok(_) => {
                    nanosiem_core::nanostore_control_plane::notify_control_plane(
                        pool,
                        nanosiem_core::nanostore_control_plane::DOMAIN_RETENTION,
                    )
                    .await;
                    Ok(())
                }
                Err(err) => Err(ApiError::DatabaseError(format!(
                    "persist legacy Multi-VM cold retention policy: {err}"
                ))),
            }
        }
        Err(sqlx::Error::Database(db)) if db.code().as_deref() == Some("23514") => {
            Err(ApiError::BadRequest(
                "cold_tier_retention_days = 0 (forever) requires migration 425".to_string(),
            ))
        }
        Err(err) => Err(ApiError::DatabaseError(format!(
            "persist Multi-VM cold retention policy: {err}"
        ))),
    }
}

/// Persist the authoritative Multi-VM retention policy override in PostgreSQL
/// (`nanostore_retention_policy`) so `--role compactor` reloads it on its next poll (WS3 P0-1).
pub(crate) async fn upsert_multivm_retention_policy(
    pool: &sqlx::PgPool,
    retention_days: u32,
) -> Result<(), ApiError> {
    let days_i32 = i32::try_from(retention_days)
        .map_err(|_| ApiError::BadRequest(format!("invalid retention_days {retention_days}")))?;
    let res = sqlx::query(MULTIVM_RETENTION_POLICY_UPSERT_V2_SQL)
        .bind(days_i32)
        .execute(pool)
        .await;
    match res {
        Ok(_) => {
            nanosiem_core::nanostore_control_plane::notify_control_plane(
                pool,
                nanosiem_core::nanostore_control_plane::DOMAIN_RETENTION,
            )
            .await;
            Ok(())
        }
        Err(sqlx::Error::Database(db)) if db.code().as_deref() == Some("42703") => {
            // N-1 fallback before migration 425 adds `hot_tier_source` / `hot_tier_forever`.
            sqlx::query(MULTIVM_RETENTION_POLICY_UPSERT_SQL)
                .bind(days_i32)
                .execute(pool)
                .await
                .map_err(|err| {
                    ApiError::DatabaseError(format!(
                        "persist legacy Multi-VM retention policy: {err}"
                    ))
                })?;
            nanosiem_core::nanostore_control_plane::notify_control_plane(
                pool,
                nanosiem_core::nanostore_control_plane::DOMAIN_RETENTION,
            )
            .await;
            Ok(())
        }
        Err(sqlx::Error::Database(db)) if db.code().as_deref() == Some("42P01") => {
            tracing::warn!(
                "nanostore_retention_policy table absent (migration 421 pending); compactor will fall back to system_settings"
            );
            Ok(())
        }
        Err(err) => Err(ApiError::DatabaseError(format!(
            "persist Multi-VM retention policy: {err}"
        ))),
    }
}

/// Read the retention TTL currently acknowledged by the Multi-VM leader compactor (WS3 P0-1 /
/// `NEW-P0-02` / `P1-15`), returning `Some(0)` when `applied_hot_tier_forever = TRUE`.
pub(crate) async fn read_multivm_compactor_applied_retention(pool: &sqlx::PgPool) -> Option<u32> {
    let v2 = sqlx::query_as::<_, (Option<i32>, bool)>(
        "SELECT applied_retention_days, applied_hot_tier_forever \
         FROM nanostore_retention_policy WHERE id = 'default'",
    )
    .fetch_optional(pool)
    .await;
    match v2 {
        Ok(Some((_, true))) => return Some(0),
        Ok(Some((Some(days), false))) => return u32::try_from(days).ok().filter(|&d| d > 0),
        Ok(Some((None, false))) | Ok(None) => return None,
        Err(sqlx::Error::Database(db)) if db.code().as_deref() == Some("42703") => {}
        Err(_) => return None,
    }
    let row = sqlx::query_scalar::<_, Option<i32>>(
        "SELECT applied_retention_days FROM nanostore_retention_policy WHERE id = 'default'",
    )
    .fetch_optional(pool)
    .await;
    match row {
        Ok(Some(Some(days))) => u32::try_from(days).ok().filter(|&d| d > 0),
        _ => None,
    }
}

/// Read the cold-tier retention TTL currently acknowledged by the Multi-VM leader compactor,
/// decoding `applied_cold_tier_forever = TRUE` (and legacy `0`) as `Some(0)` (`forever`,
/// `NEW-P0-02` / `P0-10`).
#[allow(dead_code)]
pub(crate) async fn read_multivm_compactor_applied_cold_retention(
    pool: &sqlx::PgPool,
) -> Option<u32> {
    let v2 = sqlx::query_as::<_, (Option<i32>, bool)>(
        "SELECT applied_cold_tier_retention_days, applied_cold_tier_forever \
         FROM nanostore_retention_policy WHERE id = 'default'",
    )
    .fetch_optional(pool)
    .await;
    match v2 {
        Ok(Some((_, true))) => return Some(0),
        Ok(Some((Some(days), false))) => return u32::try_from(days).ok(),
        Ok(Some((None, false))) | Ok(None) => return None,
        Err(sqlx::Error::Database(db)) if db.code().as_deref() == Some("42703") => {}
        Err(_) => return None,
    }
    let row = sqlx::query_scalar::<_, Option<i32>>(
        "SELECT applied_cold_tier_retention_days FROM nanostore_retention_policy WHERE id = 'default'",
    )
    .fetch_optional(pool)
    .await;
    match row {
        Ok(Some(Some(days))) => u32::try_from(days).ok(),
        _ => None,
    }
}

/// Push a retention update directly to `--role compactor` when `NANO_OCSF_COMPACTOR_URL` is configured.
async fn try_sync_retention_to_compactor_http_with_base(
    base: &str,
    token: Option<&str>,
    retention_days: u32,
) -> Option<u32> {
    let client = nanosiem_core::internal_tls_client::nanostore_client_builder()
        .connect_timeout(std::time::Duration::from_secs(2))
        .timeout(std::time::Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .ok()?;
    let url = format!("{}/internal/storage/retention", base.trim_end_matches('/'));
    let mut req = client
        .put(&url)
        .json(&compactor_retention_update_payload(retention_days));
    if let Some(tok) = token {
        req = req.header(
            crate::handlers::parsers_forge::INTERNAL_CONTROL_TOKEN_HEADER,
            tok,
        );
    }
    let resp = req.send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body: serde_json::Value = resp.json().await.unwrap_or_default();
    body.get("engine_retention_days")
        .and_then(|v| v.as_u64())
        .and_then(|v| u32::try_from(v).ok())
        .or(Some(retention_days))
}

async fn try_sync_retention_to_compactor_http(retention_days: u32) -> Option<u32> {
    let base = resolve_compactor_base_url()?;
    let token = resolve_compactor_admin_token();
    try_sync_retention_to_compactor_http_with_base(&base, token.as_deref(), retention_days).await
}

/// Trigger a manual retention run directly on `--role compactor` when `NANO_OCSF_COMPACTOR_URL` is set.
async fn try_trigger_retention_run_on_compactor_http(
    retention_days: u32,
) -> Option<MultiVmRetentionRunOutcome> {
    let base = resolve_compactor_base_url()?;
    let token = resolve_compactor_admin_token();
    let client = nanosiem_core::internal_tls_client::nanostore_client_builder()
        .connect_timeout(std::time::Duration::from_secs(2))
        .timeout(std::time::Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .ok()?;
    let url = format!("{base}/internal/storage/retention/run");
    let mut req = client
        .post(&url)
        .json(&serde_json::json!({ "retention_days": retention_days }));
    if let Some(ref tok) = token {
        req = req.header(
            crate::handlers::parsers_forge::INTERNAL_CONTROL_TOKEN_HEADER,
            tok,
        );
    }
    let resp = req.send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body: serde_json::Value = resp.json().await.unwrap_or_default();
    Some(MultiVmRetentionRunOutcome {
        request_id: None,
        rows_deleted: body
            .get("rows_deleted")
            .or_else(|| body.get("rows_tombstoned"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        segments_tombstoned: body
            .get("segments_tombstoned")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        tombstones_gc_deleted: body
            .get("tombstones_gc_deleted")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
    })
}

/// Enqueue a manual retention run request in PostgreSQL (`nanostore_retention_run_requests`) and
/// wait up to `wait_timeout` for `--role compactor` to claim and complete it. Fails closed with
/// HTTP 503 if the compactor is down, unreachable, or returns an execution error (WS3 P0-1).
pub(crate) async fn enqueue_and_await_multivm_retention_run(
    pool: &sqlx::PgPool,
    retention_days: u32,
    requested_by: Option<String>,
    wait_timeout: std::time::Duration,
) -> Result<MultiVmRetentionRunOutcome, ApiError> {
    let request_id = uuid::Uuid::now_v7();
    let days_i32 = i32::try_from(retention_days)
        .map_err(|_| ApiError::BadRequest(format!("invalid retention_days {retention_days}")))?;
    sqlx::query(
        r#"
        INSERT INTO nanostore_retention_run_requests (id, retention_days, requested_by, status)
        VALUES ($1, $2, $3, 'pending')
        "#,
    )
    .bind(request_id)
    .bind(days_i32)
    .bind(requested_by.as_deref())
    .execute(pool)
    .await
    .map_err(|err| {
        if matches!(&err, sqlx::Error::Database(db) if db.code().as_deref() == Some("42P01")) {
            ApiError::ServiceUnavailable(
                "Multi-VM retention trigger table (migration 421) is not installed; run database migrations before triggering manual retention".to_string(),
            )
        } else {
            ApiError::DatabaseError(format!("enqueue Multi-VM retention run request: {err}"))
        }
    })?;

    let deadline = std::time::Instant::now() + wait_timeout;
    loop {
        let row = sqlx::query_as::<_, (String, i64, i64, i64, Option<String>)>(
            r#"
            SELECT status, segments_tombstoned, rows_tombstoned, tombstones_gc_deleted, error_message
            FROM nanostore_retention_run_requests
            WHERE id = $1
            "#,
        )
        .bind(request_id)
        .fetch_optional(pool)
        .await
        .map_err(|err| ApiError::DatabaseError(format!("poll Multi-VM retention run status: {err}")))?;

        if let Some((status, segs, rows, gc_deleted, err_msg)) = row {
            match status.as_str() {
                "completed" => {
                    return Ok(MultiVmRetentionRunOutcome {
                        request_id: Some(request_id.to_string()),
                        rows_deleted: u64::try_from(rows).unwrap_or(0),
                        segments_tombstoned: u64::try_from(segs).unwrap_or(0),
                        tombstones_gc_deleted: u64::try_from(gc_deleted).unwrap_or(0),
                    });
                }
                "failed" => {
                    return Err(ApiError::ServiceUnavailable(format!(
                        "Multi-VM compactor retention run failed: {}",
                        err_msg.unwrap_or_else(|| "unknown compactor error".to_string())
                    )));
                }
                _ => {}
            }
        }
        if std::time::Instant::now() >= deadline {
            // Fable rc17 P1 #4: fail-close the timed-out pending request in PostgreSQL so a
            // stale retention trigger can never unexpectedly fire hours later when the compactor
            // comes back online.
            if let Err(err) = sqlx::query(MULTIVM_RETENTION_RUN_TIMEOUT_SQL)
                .bind(request_id)
                .bind("timed out waiting for compactor")
                .execute(pool)
                .await
            {
                tracing::warn!(
                    request_id = %request_id,
                    error = %err,
                    "Failed marking timed-out Multi-VM retention request as failed"
                );
            }
            return Err(ApiError::ServiceUnavailable(format!(
                "Multi-VM compactor did not complete manual retention request {request_id} within {}s; verify `nano-spool --role compactor` is running and holds cluster leadership",
                wait_timeout.as_secs()
            )));
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

async fn build_nanostore_storage_stats(
    state: &AppState,
    nano: &nanosiem_search::NanoOcsfBackend,
) -> (
    nanosiem_search::nano_ocsf::prevalence_cutover::NanoStoreStorageStats,
    ClickHouseStorageStatsResponse,
) {
    let stats = nano.storage_stats();
    let cold = nano.cold_tier_stats();
    let record = match nanosiem_core::settings::read_clickhouse_retention_record(&state.pool).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!("Failed to read retention record from PostgreSQL: {}", e);
            nanosiem_core::settings::ClickHouseRetentionRecord::default()
        }
    };
    let compactor_applied = if nano.is_multi_vm() {
        read_multivm_compactor_applied_retention(&state.pool).await
    } else {
        None
    };

    let mut resp = compose_nanostore_storage_stats_response_with_compactor(
        &stats,
        &cold,
        &record,
        compactor_applied,
    );
    // Deduplicate UTC day buckets across hot NVMe and cold Parquet tiers so overlapping days are
    // never double-counted in `partition_count`.
    resp.partition_count = nano.distinct_utc_day_partition_count();
    (stats, resp)
}

pub(crate) fn build_nanostore_disk_pressure(
    stats: &nanosiem_search::nano_ocsf::prevalence_cutover::NanoStoreStorageStats,
    ingestion_paused: bool,
) -> Option<DiskPressureStatusResponse> {
    let fs = stats.fs_stats?;
    let cfg = nanosiem_core::settings::DiskPressureConfig::default();
    let level = if fs.usage_fraction >= cfg.emergency_threshold {
        "emergency"
    } else if fs.usage_fraction >= cfg.critical_threshold {
        "critical"
    } else if fs.usage_fraction >= cfg.high_watermark {
        "elevated"
    } else {
        "normal"
    };

    Some(DiskPressureStatusResponse {
        usage_fraction: fs.usage_fraction,
        total_bytes: fs.total_bytes,
        used_bytes: fs.used_bytes,
        free_bytes: fs.available_bytes,
        level: level.to_string(),
        estimated_retention_days: stats.estimated_retention_days,
        partitions_dropped: 0,
        ingestion_paused,
        high_watermark: cfg.high_watermark,
        low_watermark: cfg.low_watermark,
        critical_threshold: cfg.critical_threshold,
        emergency_threshold: cfg.emergency_threshold,
    })
}

/// Get storage overview (both PostgreSQL and ClickHouse)
///
/// GET /api/settings/storage/overview
///
/// Returns storage statistics for both databases.
#[utoipa::path(
    get,
    path = "/api/settings/storage/overview",
    tag = "settings",
    responses(
        (status = 200, description = "Storage overview", body = StorageOverviewResponse),
        (status = 403, description = "Missing permission", body = ErrorResponse),
        (status = 500, description = "Internal error", body = ErrorResponse)
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_storage_overview(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<StorageOverviewResponse>, ApiError> {
    ensure_any_permission(&auth, &[permissions::SETTINGS_VIEW, permissions::SETTINGS_RETENTION])?;

    if let Some(ref nano) = state.nano_ocsf {
        let pg_settings = SystemSettings::new(state.pool.clone());
        let postgres_stats = match pg_settings.get_storage_stats().await {
            Ok(stats) => Some(StorageStatsResponse::from(stats)),
            Err(e) => {
                tracing::error!("Failed to get PostgreSQL storage stats: {}", e);
                None
            }
        };

        let (nano_stats, log_stats) = build_nanostore_storage_stats(&state, nano).await;
        let ingestion = match state.ingestion_pause.state().await {
            Ok(pause) => Some(super::ingestion::build_status(&state, pause).await),
            Err(e) => {
                tracing::warn!("Failed to read the ingestion pause state: {}", e);
                None
            }
        };
        let ingestion_paused = ingestion.as_ref().is_some_and(|i| i.paused);
        let disk_pressure = build_nanostore_disk_pressure(&nano_stats, ingestion_paused);

        return Ok(Json(StorageOverviewResponse {
            clickhouse_enabled: true,
            postgres: postgres_stats,
            clickhouse: Some(log_stats),
            disk_pressure,
            ingestion,
        }));
    }

    let dual_pool = state.dual_pool();
    let settings =
        DualSystemSettings::new(dual_pool.postgres().clone(), dual_pool.clickhouse().clone())
            .with_fanout_client(dual_pool.clickhouse_fanout().cloned());

    let postgres_stats = match settings.get_pg_storage_stats().await {
        Ok(stats) => Some(StorageStatsResponse::from(stats)),
        Err(e) => {
            tracing::error!("Failed to get PostgreSQL storage stats: {}", e);
            None
        }
    };

    let clickhouse_stats = match settings.get_clickhouse_storage_stats().await {
        Ok(stats) => {
            tracing::debug!("ClickHouse storage stats retrieved successfully");
            Some(ClickHouseStorageStatsResponse::from(stats))
        }
        Err(e) => {
            tracing::error!("Failed to get ClickHouse storage stats: {:?}", e);
            None
        }
    };

    let disk_pressure = match state.disk_pressure_service.get_status().await {
        Ok(status) => Some(DiskPressureStatusResponse {
            usage_fraction: status.usage_fraction,
            total_bytes: status.total_bytes,
            used_bytes: status.used_bytes,
            free_bytes: status.free_bytes,
            level: status.level.to_string(),
            estimated_retention_days: status.estimated_retention_days,
            partitions_dropped: status.partitions_dropped,
            ingestion_paused: status.ingestion_paused,
            high_watermark: status.high_watermark,
            low_watermark: status.low_watermark,
            critical_threshold: status.critical_threshold,
            emergency_threshold: status.emergency_threshold,
        }),
        Err(e) => {
            tracing::warn!("Failed to get disk pressure status: {}", e);
            None
        }
    };

    let ingestion = match state.ingestion_pause.state().await {
        Ok(pause) => Some(super::ingestion::build_status(&state, pause).await),
        Err(e) => {
            tracing::warn!("Failed to read the ingestion pause state: {}", e);
            None
        }
    };

    Ok(Json(StorageOverviewResponse {
        clickhouse_enabled: true,
        postgres: postgres_stats,
        clickhouse: clickhouse_stats,
        disk_pressure,
        ingestion,
    }))
}

/// Get ClickHouse storage statistics
///
/// GET /api/settings/storage/clickhouse
///
/// Returns detailed storage statistics for ClickHouse log storage.
#[utoipa::path(
    get,
    path = "/api/settings/storage/clickhouse",
    tag = "settings",
    responses(
        (status = 200, description = "ClickHouse storage stats", body = ClickHouseStorageStatsResponse),
        (status = 400, description = "ClickHouse not enabled", body = ErrorResponse),
        (status = 403, description = "Missing permission", body = ErrorResponse),
        (status = 500, description = "Internal error", body = ErrorResponse)
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_clickhouse_storage_stats(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<ClickHouseStorageStatsResponse>, ApiError> {
    ensure_any_permission(&auth, &[permissions::SETTINGS_VIEW, permissions::SETTINGS_RETENTION])?;

    if let Some(ref nano) = state.nano_ocsf {
        let (_raw, resp) = build_nanostore_storage_stats(&state, nano).await;
        return Ok(Json(resp));
    }

    let dual_pool = state.dual_pool();
    let settings =
        DualSystemSettings::new(dual_pool.postgres().clone(), dual_pool.clickhouse().clone())
            .with_fanout_client(dual_pool.clickhouse_fanout().cloned());

    let stats = settings.get_clickhouse_storage_stats().await?;
    Ok(Json(ClickHouseStorageStatsResponse::from(stats)))
}

/// Update ClickHouse retention TTL
///
/// PUT /api/settings/storage/clickhouse/retention
///
/// Updates the TTL retention period for ClickHouse logs and records it as
/// set in the UI. The migrator re-applies `NANO_RETENTION_DAYS` only when that
/// deployment value changes, so this value survives a plain restart.
#[utoipa::path(
    put,
    path = "/api/settings/storage/clickhouse/retention",
    tag = "settings",
    request_body = UpdateClickHouseRetentionRequest,
    responses(
        (status = 200, description = "Retention updated", body = serde_json::Value),
        (status = 400, description = "Invalid request", body = ErrorResponse),
        (status = 403, description = "Missing permission", body = ErrorResponse),
        (status = 500, description = "Internal error", body = ErrorResponse)
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn update_clickhouse_retention(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Json(request): Json<UpdateClickHouseRetentionRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_RETENTION)?;
    super::ensure_not_tenant_limited(&auth)?;

    nanosiem_core::settings::validate_clickhouse_retention_days(request.retention_days)?;

    if let Some(ref nano) = state.nano_ocsf {
        nanosiem_core::settings::record_ui_clickhouse_retention(
            &state.pool,
            request.retention_days,
        )
        .await?;

        if nano.is_multi_vm() {
            // WS3 P0-1: In Multi-VM mode, `--role compactor` owns hot+cold TTL enforcement.
            // Persist authoritative retention in PostgreSQL (`nanostore_retention_policy`), also
            // forward to ingest nodes (for OTel store retention), poke `NANO_OCSF_COMPACTOR_URL`
            // if configured, and ONLY report `"synced"` when the compactor actually confirms it!
            upsert_multivm_retention_policy(&state.pool, request.retention_days).await?;
            let (_ingest_ok, synced_nodes, total_nodes) =
                try_sync_retention_to_ingest_nodes(&state.pool, request.retention_days).await;
            let mut compactor_applied =
                try_sync_retention_to_compactor_http(request.retention_days).await;
            if compactor_applied != Some(request.retention_days) {
                let wait_until = std::time::Instant::now() + std::time::Duration::from_secs(3);
                loop {
                    let applied = read_multivm_compactor_applied_retention(&state.pool).await;
                    if applied == Some(request.retention_days) {
                        compactor_applied = applied;
                        break;
                    }
                    if applied.is_some() {
                        compactor_applied = applied;
                    }
                    if std::time::Instant::now() >= wait_until {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                }
            }

            let engine_synced = compactor_applied == Some(request.retention_days);
            let cold = nano.cold_tier_stats();
            let engine_retention_days = compactor_applied
                .or(cold.effective_retention_days)
                .or(nano.storage_stats().configured_retention_days);
            let sync_status = if engine_synced {
                "synced"
            } else {
                "pending_engine_apply"
            };
            let pending_retention_days = if engine_synced {
                None
            } else {
                Some(request.retention_days)
            };

            if engine_synced {
                tracing::info!(
                    retention_days = request.retention_days,
                    synced_ingest_nodes = synced_nodes,
                    total_ingest_nodes = total_nodes,
                    "Multi-VM nanostore retention policy updated and applied by compactor"
                );
            } else {
                tracing::warn!(
                    requested_retention_days = request.retention_days,
                    engine_retention_days = ?engine_retention_days,
                    synced_ingest_nodes = synced_nodes,
                    total_ingest_nodes = total_nodes,
                    "Multi-VM nanostore retention policy saved to PostgreSQL, awaiting compactor reload"
                );
            }

            state.emit_audit(
                AuditEvent::builder(AuditSource::Settings, CH_RETENTION_UPDATED)
                    .actor(Some(auth.user_id()), None)
                    .api_key(auth.api_key_id, auth.api_key_name.clone())
                    .resource("settings", None, Some("nanostore_retention".to_string()))
                    .client_context(&client)
                    .details(serde_json::json!({
                        "ttl_days": request.retention_days,
                        "engine_retention_days": engine_retention_days,
                        "sync_status": sync_status,
                        "engine_synced": engine_synced,
                        "multi_vm": true,
                    }))
                    .build(),
            );

            let message = if engine_synced {
                format!(
                    "Retention policy updated to {} days and applied on Multi-VM compactor",
                    request.retention_days
                )
            } else {
                format!(
                    "Retention policy saved ({} days) to PostgreSQL for Multi-VM compactor pickup; compactor currently reports {}",
                    request.retention_days,
                    engine_retention_days
                        .map(|d| format!("{d} days"))
                        .unwrap_or_else(|| "no acknowledged TTL yet".to_string())
                )
            };

            return Ok(Json(serde_json::json!({
                "success": true,
                "retention_days": request.retention_days,
                "engine_retention_days": engine_retention_days,
                "pending_retention_days": pending_retention_days,
                "engine_synced": engine_synced,
                "policy_file_written": false,
                "sync_status": sync_status,
                "message": message
            })));
        }

        // A1.8 (Single-VM): Persist the desired policy cleanly to `<data_dir>/retention_policy.json`
        // (atomic rename, zero `manifest.lock` race) AND attempt live internal sync to `nano-spool`.
        let data_dir = nano.store().data_dir().to_path_buf();
        let req_days = request.retention_days;
        let policy_file_written = match tokio::task::spawn_blocking(move || {
            persist_nanostore_retention_policy_file(&data_dir, req_days)
        })
        .await
        {
            Ok(Ok(path)) => {
                tracing::info!(
                    retention_days = request.retention_days,
                    policy_path = %path.display(),
                    "Persisted nanostore UI retention policy sidecar file"
                );
                true
            }
            Ok(Err(err)) => {
                tracing::warn!(
                    retention_days = request.retention_days,
                    error = %err,
                    "Failed to write nanostore retention_policy.json sidecar file"
                );
                false
            }
            Err(err) => {
                tracing::warn!(error = %err, "Retention policy file writer task failed");
                false
            }
        };

        let (engine_synced, synced_nodes, total_nodes) =
            try_sync_retention_to_ingest_nodes(&state.pool, request.retention_days).await;
        let cold = nano.cold_tier_stats();
        let engine_retention_days = if engine_synced {
            Some(request.retention_days)
        } else {
            cold.effective_retention_days
                .or(nano.storage_stats().configured_retention_days)
        };
        let sync_status = if engine_synced || engine_retention_days == Some(request.retention_days)
        {
            "synced"
        } else {
            "pending_engine_apply"
        };
        let pending_retention_days = if sync_status == "pending_engine_apply" {
            Some(request.retention_days)
        } else {
            None
        };

        if sync_status == "pending_engine_apply" {
            tracing::warn!(
                requested_retention_days = request.retention_days,
                engine_retention_days = ?engine_retention_days,
                synced_nodes,
                total_nodes,
                policy_file_written,
                "Nanostore retention policy saved to PostgreSQL/policy file, but active nano-spool engine has not yet applied it"
            );
        } else {
            tracing::info!(
                retention_days = request.retention_days,
                synced_nodes,
                total_nodes,
                "nanostore retention policy updated and synchronized with engine"
            );
        }

        state.emit_audit(
            AuditEvent::builder(AuditSource::Settings, CH_RETENTION_UPDATED)
                .actor(Some(auth.user_id()), None)
                .api_key(auth.api_key_id, auth.api_key_name.clone())
                .resource("settings", None, Some("nanostore_retention".to_string()))
                .client_context(&client)
                .details(serde_json::json!({
                    "ttl_days": request.retention_days,
                    "engine_retention_days": engine_retention_days,
                    "sync_status": sync_status,
                    "engine_synced": engine_synced,
                    "policy_file_written": policy_file_written,
                }))
                .build(),
        );

        let message = if sync_status == "synced" {
            format!(
                "Retention policy updated to {} days and applied on nanostore engine",
                request.retention_days
            )
        } else {
            format!(
                "Retention policy saved ({} days) and persisted to policy file; active engine currently enforces {} — update NANO_OCSF_RETENTION_DAYS or restart nano-spool to apply",
                request.retention_days,
                engine_retention_days
                    .map(|d| format!("{d} days"))
                    .unwrap_or_else(|| "no configured TTL".to_string())
            )
        };

        return Ok(Json(serde_json::json!({
            "success": true,
            "retention_days": request.retention_days,
            "engine_retention_days": engine_retention_days,
            "pending_retention_days": pending_retention_days,
            "engine_synced": engine_synced,
            "policy_file_written": policy_file_written,
            "sync_status": sync_status,
            "message": message
        })));
    }

    let dual_pool = state.dual_pool();

    let settings =
        DualSystemSettings::new(dual_pool.postgres().clone(), dual_pool.clickhouse().clone())
            .with_fanout_client(dual_pool.clickhouse_fanout().cloned());

    settings
        .update_clickhouse_retention(request.retention_days)
        .await?;

    tracing::info!(
        "ClickHouse retention updated to {} days",
        request.retention_days
    );

    state.emit_audit(
        AuditEvent::builder(AuditSource::Settings, CH_RETENTION_UPDATED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("settings", None, Some("clickhouse_retention".to_string()))
            .client_context(&client)
            // The day count, so the history of retention changes can be
            // reported from the audit log.
            .details(serde_json::json!({ "ttl_days": request.retention_days }))
            .build(),
    );

    Ok(Json(serde_json::json!({
        "success": true,
        "retention_days": request.retention_days,
        "message": format!("Retention policy updated to {} days", request.retention_days)
    })))
}

/// Run ClickHouse retention now (force TTL materialization)
///
/// POST /api/settings/storage/clickhouse/retention/run
///
/// Makes ClickHouse re-check every stored part against the current retention.
/// The check itself is quick: it updates each part's expiry date and does not
/// rewrite the data (NAN-5907). Parts in which every event is past the
/// retention are then deleted by ClickHouse in the background, usually within
/// minutes (at most a few hours). A part that still holds some newer events is kept until all of
/// them are past the retention. So `rows_deleted` counts only what was gone
/// when the call returned and is often 0; the space frees up as those deletes finish.
/// NAN-5450: answers 503 with recovery steps when ClickHouse has no disk
/// space to run it, instead of a generic storage error.
#[utoipa::path(
    post,
    path = "/api/settings/storage/clickhouse/retention/run",
    tag = "settings",
    responses(
        (status = 200, description = "Expiry dates updated. `rows_deleted` counts rows already gone when the call returned and is often 0: expired parts are deleted in the background afterwards", body = serde_json::Value),
        (status = 400, description = "ClickHouse not enabled", body = ErrorResponse),
        (status = 403, description = "Missing permission", body = ErrorResponse),
        (status = 500, description = "Internal error", body = ErrorResponse),
        (status = 503, description = "ClickHouse disk is full; the message names the recovery steps", body = ErrorResponse)
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn run_clickhouse_retention_now(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
) -> Result<Json<serde_json::Value>, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_RETENTION)?;
    super::ensure_not_tenant_limited(&auth)?;

    if let Some(ref nano) = state.nano_ocsf {
        let record = nanosiem_core::settings::read_clickhouse_retention_record(&state.pool)
            .await
            .unwrap_or_default();
        let cold = nano.cold_tier_stats();
        let configured = nano.storage_stats().configured_retention_days;
        let compactor_applied = if nano.is_multi_vm() {
            read_multivm_compactor_applied_retention(&state.pool).await
        } else {
            None
        };
        let engine_retention_days = compactor_applied
            .or(cold.effective_retention_days)
            .or(configured);
        let effective_days = record.days.or(engine_retention_days).unwrap_or(0);

        if nano.is_multi_vm() {
            // WS3 P0-1: In Multi-VM mode, NEVER run local `ManifestCoordinator` against the API
            // pod's empty cache directory! Execute via `--role compactor` (direct HTTP when
            // `NANO_OCSF_COMPACTOR_URL` is configured, else durable PostgreSQL trigger queue),
            // failing closed with HTTP 503 if the compactor is unavailable.
            if effective_days == 0 {
                return Err(ApiError::BadRequest(
                    "No retention period configured; set retention_days before running retention"
                        .to_string(),
                ));
            }
            let outcome = match try_trigger_retention_run_on_compactor_http(effective_days).await {
                Some(rep) => rep,
                None => {
                    enqueue_and_await_multivm_retention_run(
                        &state.pool,
                        effective_days,
                        Some(auth.user_id().to_string()),
                        std::time::Duration::from_secs(15),
                    )
                    .await?
                }
            };

            tracing::info!(
                effective_days,
                engine_retention_days = ?engine_retention_days,
                cold_provider = %cold.provider,
                rows_deleted = outcome.rows_deleted,
                segments_tombstoned = outcome.segments_tombstoned,
                tombstones_gc_deleted = outcome.tombstones_gc_deleted,
                request_id = ?outcome.request_id,
                "Multi-VM nanostore compactor retention run completed"
            );

            state.emit_audit(
                AuditEvent::builder(AuditSource::Settings, CH_RETENTION_RUN_TRIGGERED)
                    .actor(Some(auth.user_id()), None)
                    .api_key(auth.api_key_id, auth.api_key_name.clone())
                    .resource("settings", None, Some("nanostore_retention".to_string()))
                    .client_context(&client)
                    .details(serde_json::json!({
                        "effective_days": effective_days,
                        "engine_retention_days": engine_retention_days,
                        "rows_deleted": outcome.rows_deleted,
                        "segments_tombstoned": outcome.segments_tombstoned,
                        "tombstones_gc_deleted": outcome.tombstones_gc_deleted,
                        "request_id": outcome.request_id,
                        "forwarded_to_engine": true,
                        "multi_vm": true,
                    }))
                    .build(),
            );

            return Ok(Json(serde_json::json!({
                "success": true,
                "rows_deleted": outcome.rows_deleted,
                "segments_tombstoned": outcome.segments_tombstoned,
                "tombstones_gc_deleted": outcome.tombstones_gc_deleted,
                "request_id": outcome.request_id,
                "skipped_lock_held": false,
                "forwarded_to_engine": true,
                "effective_days": effective_days,
                "engine_retention_days": engine_retention_days,
                "message": format!(
                    "Multi-VM compactor executed retention run ({effective_days}d): {} segments tombstoned ({} rows), {} tombstoned objects reclaimed.",
                    outcome.segments_tombstoned,
                    outcome.rows_deleted,
                    outcome.tombstones_gc_deleted
                )
            })));
        }

        let (deleted, skipped_lock_held, forwarded_to_engine) = if effective_days > 0 {
            if let Some(remote_deleted) =
                try_trigger_retention_run_on_ingest_nodes(&state.pool, effective_days).await
            {
                (remote_deleted, false, true)
            } else {
                // A1.8: Safely acquires `manifest.lock` before opening `ManifestCoordinator`;
                // skips local manifest mutation when live `nano-spool` holds the lock!
                let run_rep = nano
                    .run_cold_tier_retention_with_report(effective_days)
                    .await
                    .map_err(|e| ApiError::InternalError(e.to_string()))?;
                (run_rep.rows_deleted, run_rep.skipped_lock_held, false)
            }
        } else {
            (0, false, false)
        };

        tracing::info!(
            effective_days,
            engine_retention_days = ?engine_retention_days,
            cold_provider = %cold.provider,
            rows_deleted = deleted,
            skipped_lock_held,
            forwarded_to_engine,
            "nanostore hot+cold retention run completed"
        );

        state.emit_audit(
            AuditEvent::builder(AuditSource::Settings, CH_RETENTION_RUN_TRIGGERED)
                .actor(Some(auth.user_id()), None)
                .api_key(auth.api_key_id, auth.api_key_name.clone())
                .resource("settings", None, Some("nanostore_retention".to_string()))
                .client_context(&client)
                .details(serde_json::json!({
                    "effective_days": effective_days,
                    "engine_retention_days": engine_retention_days,
                    "rows_deleted": deleted,
                    "skipped_lock_held": skipped_lock_held,
                    "forwarded_to_engine": forwarded_to_engine,
                }))
                .build(),
        );

        let message = if skipped_lock_held {
            "Skipped direct manifest mutation because an active nano-spool writer holds manifest.lock; retention will be enforced by the ingest engine.".to_string()
        } else if forwarded_to_engine {
            format!("Forwarded retention run ({effective_days}d) to nano-spool ingest engine; {deleted} rows deleted.")
        } else {
            format!("Nanostore retention run ({effective_days}d) completed; {deleted} rows deleted.")
        };

        return Ok(Json(serde_json::json!({
            "success": true,
            "rows_deleted": deleted,
            "skipped_lock_held": skipped_lock_held,
            "forwarded_to_engine": forwarded_to_engine,
            "effective_days": effective_days,
            "engine_retention_days": engine_retention_days,
            "message": message
        })));
    }

    let dual_pool = state.dual_pool();

    let settings =
        DualSystemSettings::new(dual_pool.postgres().clone(), dual_pool.clickhouse().clone())
            .with_fanout_client(dual_pool.clickhouse_fanout().cloned());

    // MATERIALIZE TTL (waited on, NAN-5450) can take minutes on large tables.
    // Run with a timeout to return a proper error instead of a GKE 502.
    const CH_RETENTION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

    let deleted = tokio::time::timeout(
        CH_RETENTION_TIMEOUT,
        settings.run_clickhouse_retention_now(),
    )
    .await
    .map_err(|_| {
        tracing::warn!(
            "ClickHouse retention run timed out after {}s",
            CH_RETENTION_TIMEOUT.as_secs()
        );
        ApiError::Timeout(
            "ClickHouse retention timed out — the operation is still running server-side"
                .to_string(),
        )
    })?
    .map_err(ApiError::from)?;

    tracing::info!(
        "ClickHouse retention run completed, {} rows deleted",
        deleted
    );

    state.emit_audit(
        AuditEvent::builder(AuditSource::Settings, CH_RETENTION_RUN_TRIGGERED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("settings", None, Some("clickhouse_retention".to_string()))
            .client_context(&client)
            .build(),
    );

    Ok(Json(serde_json::json!({
        "success": true,
        "rows_deleted": deleted
    })))
}

#[cfg(test)]
mod nanostore_retention_tests {
    use super::*;
    use nanosiem_search::nano_ocsf::prevalence_cutover::{NanoFsStats, NanoStoreStorageStats};

    #[test]
    fn nanostore_disk_pressure_maps_nvme_usage_levels_cleanly() {
        let mut stats = NanoStoreStorageStats {
            data_dir: "/tmp/nanostore".to_string(),
            total_size_bytes: 1024,
            total_size_pretty: "1.00 KB".to_string(),
            uncompressed_size_bytes: 4096,
            compression_ratio: 4.0,
            row_count: 10,
            segment_count: 1,
            utc_day_partition_count: 1,
            l0_segments: 1,
            l0_bytes: 1024,
            l0_rows: 10,
            l1_segments: 0,
            l1_bytes: 0,
            l1_rows: 0,
            l2_segments: 0,
            l2_bytes: 0,
            l2_rows: 0,
            wal_bytes: 0,
            oldest_log: None,
            newest_log: None,
            fs_stats: Some(NanoFsStats {
                total_bytes: 1_000,
                available_bytes: 600,
                used_bytes: 400,
                usage_fraction: 0.40,
            }),
            estimated_retention_days: Some(45.0),
            configured_retention_days: Some(30),
            max_data_bytes: 0,
        };

        let normal = build_nanostore_disk_pressure(&stats, false).expect("normal");
        assert_eq!(normal.level, "normal");
        assert!(!normal.ingestion_paused);
        assert_eq!(normal.estimated_retention_days, Some(45.0));

        stats.fs_stats = Some(NanoFsStats {
            total_bytes: 1_000,
            available_bytes: 150,
            used_bytes: 850,
            usage_fraction: 0.85,
        });
        assert_eq!(
            build_nanostore_disk_pressure(&stats, false).unwrap().level,
            "elevated"
        );

        stats.fs_stats = Some(NanoFsStats {
            total_bytes: 1_000,
            available_bytes: 80,
            used_bytes: 920,
            usage_fraction: 0.92,
        });
        assert_eq!(
            build_nanostore_disk_pressure(&stats, true).unwrap().level,
            "critical"
        );

        stats.fs_stats = Some(NanoFsStats {
            total_bytes: 1_000,
            available_bytes: 30,
            used_bytes: 970,
            usage_fraction: 0.97,
        });
        assert_eq!(
            build_nanostore_disk_pressure(&stats, true).unwrap().level,
            "emergency"
        );
    }

    #[test]
    fn nanostore_storage_stats_merges_hot_nvme_and_cold_parquet_cleanly() {
        use chrono::{Duration, Utc};
        use nanosiem_core::settings::ClickHouseRetentionRecord;
        use nanosiem_search::nano_ocsf::NanoColdTierStats;

        let now = Utc::now();
        let hot_oldest = now - Duration::days(3);
        let cold_oldest = now - Duration::days(45);
        let cold_newest = now - Duration::days(8);

        let stats = NanoStoreStorageStats {
            data_dir: "/tmp/nanostore".to_string(),
            total_size_bytes: 4_000,
            total_size_pretty: "3.91 KB".to_string(),
            uncompressed_size_bytes: 40_000,
            compression_ratio: 10.0,
            row_count: 400,
            segment_count: 3,
            utc_day_partition_count: 3,
            l0_segments: 1,
            l0_bytes: 1_000,
            l0_rows: 100,
            l1_segments: 1,
            l1_bytes: 1_000,
            l1_rows: 100,
            l2_segments: 1,
            l2_bytes: 2_000,
            l2_rows: 200,
            wal_bytes: 0,
            oldest_log: Some(hot_oldest),
            newest_log: Some(now),
            fs_stats: None,
            estimated_retention_days: Some(60.0),
            configured_retention_days: Some(30),
            max_data_bytes: 0,
        };

        let cold = NanoColdTierStats {
            enabled: true,
            provider: "rustfs".to_string(),
            cold_format: "seg".to_string(),
            endpoint: Some("http://127.0.0.1:9000".to_string()),
            bucket: Some("siem-cold".to_string()),
            prefix: "ocsf".to_string(),
            region: Some("us-east-1".to_string()),
            path_style: true,
            hot_segments: 3,
            hot_bytes: 4_000,
            hot_rows: 400,
            cold_segments: 5,
            cold_bytes: 16_000,
            cold_rows: 1_600,
            cold_uncompressed_bytes: 160_000,
            hot_days: 7,
            cold_retention_days: 180,
            effective_retention_days: Some(180),
            oldest_cold_log: Some(cold_oldest),
            newest_cold_log: Some(cold_newest),
            last_tier_run_ms: Some(now.timestamp_millis()),
            tiered_segments_total: 5,
            cold_utc_day_partitions: 20,
        };

        let merged = compose_nanostore_storage_stats_response(
            &stats,
            &cold,
            &ClickHouseRetentionRecord::default(),
        );
        assert_eq!(merged.total_size_bytes, 20_000);
        assert_eq!(merged.row_count, 2_000);
        assert_eq!(merged.parts_count, 8);
        assert_eq!(merged.partition_count, 23);
        assert_eq!(merged.uncompressed_size_bytes, 200_000);
        assert!((merged.compression_ratio - 10.0).abs() < 0.01);
        assert_eq!(merged.oldest_log, Some(cold_oldest.to_rfc3339()));
        assert_eq!(merged.newest_log, Some(now.to_rfc3339()));
        assert_eq!(merged.hot_segments, Some(3));
        assert_eq!(merged.hot_bytes, Some(4_000));
        assert_eq!(merged.cold_segments, Some(5));
        assert_eq!(merged.cold_bytes, Some(16_000));
        assert_eq!(merged.cold_provider.as_deref(), Some("rustfs"));
        assert_eq!(merged.effective_retention_days, Some(180));
        assert_eq!(merged.engine_retention_days, Some(180));
        assert_eq!(merged.pending_retention_days, None);
        assert_eq!(merged.retention_sync_status.as_deref(), Some("synced"));
        assert_eq!(merged.ttl_days, Some(180));

        // A1.8: UI override in PostgreSQL that differs from active engine retention MUST NOT be
        // silently reported as active engine retention; expose both effective engine retention
        // AND pending UI retention clearly!
        let ui_override = ClickHouseRetentionRecord {
            days: Some(90),
            source: Some("ui".to_string()),
            env_applied: Some(180),
        };
        let overridden = compose_nanostore_storage_stats_response(&stats, &cold, &ui_override);
        assert_eq!(overridden.effective_retention_days, Some(180));
        assert_eq!(overridden.engine_retention_days, Some(180));
        assert_eq!(overridden.pending_retention_days, Some(90));
        assert_eq!(
            overridden.retention_sync_status.as_deref(),
            Some("pending_engine_apply")
        );
        assert_eq!(overridden.ttl_days, Some(180));

        // When PG UI override matches active engine retention, status reports `synced`!
        let ui_synced = ClickHouseRetentionRecord {
            days: Some(180),
            source: Some("ui".to_string()),
            env_applied: Some(180),
        };
        let synced_resp = compose_nanostore_storage_stats_response(&stats, &cold, &ui_synced);
        assert_eq!(synced_resp.effective_retention_days, Some(180));
        assert_eq!(synced_resp.pending_retention_days, None);
        assert_eq!(synced_resp.retention_sync_status.as_deref(), Some("synced"));
        assert_eq!(synced_resp.retention_source.as_deref(), Some("ui"));

        // GCS and Azure cold providers propagate cleanly through retention stats responses.
        for (provider, endpoint, bucket) in [
            ("gcs", "https://storage.googleapis.com", "siem-gcs-cold"),
            ("azure", "https://acmesiem.blob.core.windows.net", "siem-az-cold"),
        ] {
            let mut cloud_cold = cold.clone();
            cloud_cold.provider = provider.to_string();
            cloud_cold.endpoint = Some(endpoint.to_string());
            cloud_cold.bucket = Some(bucket.to_string());
            let cloud_merged = compose_nanostore_storage_stats_response(
                &stats,
                &cloud_cold,
                &ClickHouseRetentionRecord::default(),
            );
            assert_eq!(cloud_merged.cold_provider.as_deref(), Some(provider));
            assert_eq!(cloud_merged.total_size_bytes, 20_000);
            assert_eq!(cloud_merged.row_count, 2_000);
        }
    }

    #[test]
    fn a1_8_retention_policy_file_writes_atomically_and_unconfigured_engine_flags_pending() {
        use nanosiem_core::settings::ClickHouseRetentionRecord;
        use nanosiem_search::nano_ocsf::NanoColdTierStats;

        let dir = std::env::temp_dir().join(format!(
            "nano_a1_8_retention_policy_{}",
            uuid::Uuid::now_v7()
        ));
        let path = persist_nanostore_retention_policy_file(&dir, 45).unwrap();
        assert_eq!(
            path.file_name().and_then(|s| s.to_str()),
            Some(NANO_RETENTION_POLICY_FILE_NAME)
        );
        let parsed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(parsed["retention_days"], 45);
        assert_eq!(parsed["source"], "ui");
        assert!(
            !dir.join("manifest.json").exists(),
            "sidecar policy write must never touch manifest.json"
        );
        let _ = std::fs::remove_dir_all(&dir);

        // Unconfigured engine (None) + PG UI override (30d) -> effective is None, pending is 30d.
        let stats = NanoStoreStorageStats {
            data_dir: "/tmp/nanostore".to_string(),
            total_size_bytes: 0,
            total_size_pretty: "0 B".to_string(),
            uncompressed_size_bytes: 0,
            compression_ratio: 1.0,
            row_count: 0,
            segment_count: 0,
            utc_day_partition_count: 0,
            l0_segments: 0,
            l0_bytes: 0,
            l0_rows: 0,
            l1_segments: 0,
            l1_bytes: 0,
            l1_rows: 0,
            l2_segments: 0,
            l2_bytes: 0,
            l2_rows: 0,
            wal_bytes: 0,
            oldest_log: None,
            newest_log: None,
            fs_stats: None,
            estimated_retention_days: None,
            configured_retention_days: None,
            max_data_bytes: 0,
        };
        let cold = NanoColdTierStats {
            enabled: false,
            provider: "none".to_string(),
            cold_format: "seg".to_string(),
            endpoint: None,
            bucket: None,
            prefix: String::new(),
            region: None,
            path_style: false,
            hot_segments: 0,
            hot_bytes: 0,
            hot_rows: 0,
            cold_segments: 0,
            cold_bytes: 0,
            cold_rows: 0,
            cold_uncompressed_bytes: 0,
            hot_days: 0,
            cold_retention_days: 0,
            effective_retention_days: None,
            oldest_cold_log: None,
            newest_cold_log: None,
            last_tier_run_ms: None,
            tiered_segments_total: 0,
            cold_utc_day_partitions: 0,
        };
        let ui_only = ClickHouseRetentionRecord {
            days: Some(30),
            source: Some("ui".to_string()),
            env_applied: None,
        };
        let resp = compose_nanostore_storage_stats_response(&stats, &cold, &ui_only);
        assert_eq!(resp.effective_retention_days, None);
        assert_eq!(resp.engine_retention_days, None);
        assert_eq!(resp.pending_retention_days, Some(30));
        assert_eq!(
            resp.retention_sync_status.as_deref(),
            Some("pending_engine_apply")
        );

        // WS3 P0-1: In Multi-VM mode, compactor-acknowledged retention drives `engine_retention_days`
        // and `retention_sync_status` instead of assuming local ingest env vars apply to compactor!
        let synced = compose_nanostore_storage_stats_response_with_compactor(
            &stats,
            &cold,
            &ui_only,
            Some(30),
        );
        assert_eq!(synced.effective_retention_days, Some(30));
        assert_eq!(synced.engine_retention_days, Some(30));
        assert_eq!(synced.pending_retention_days, None);
        assert_eq!(synced.retention_sync_status.as_deref(), Some("synced"));

        let pending = compose_nanostore_storage_stats_response_with_compactor(
            &stats,
            &cold,
            &ui_only,
            Some(90),
        );
        assert_eq!(pending.effective_retention_days, Some(90));
        assert_eq!(pending.engine_retention_days, Some(90));
        assert_eq!(pending.pending_retention_days, Some(30));
        assert_eq!(
            pending.retention_sync_status.as_deref(),
            Some("pending_engine_apply")
        );
    }

    #[test]
    fn fable_p0_2_and_p1_4_retention_sql_preserves_cold_tier_and_fails_timed_out_requests() {
        // P0 #2: Initial insert stores `cold_tier_retention_days = NULL` (falling back to
        // `NANO_COLD_TIER_RETENTION_DAYS`), and ON CONFLICT DO UPDATE never clobbers it.
        let sql_upper = MULTIVM_RETENTION_POLICY_UPSERT_SQL.to_ascii_uppercase();
        assert!(
            sql_upper.contains("VALUES ('DEFAULT', $1, NULL, 'UI', NOW())"),
            "initial insert must write NULL for cold_tier_retention_days: {MULTIVM_RETENTION_POLICY_UPSERT_SQL}"
        );
        let do_update_idx = sql_upper
            .find("DO UPDATE SET")
            .expect("upsert must contain DO UPDATE SET");
        let do_update_clause = &sql_upper[do_update_idx..];
        assert!(
            do_update_clause.contains("RETENTION_DAYS = EXCLUDED.RETENTION_DAYS"),
            "DO UPDATE must update retention_days: {do_update_clause}"
        );
        assert!(
            !do_update_clause.contains("COLD_TIER_RETENTION_DAYS"),
            "DO UPDATE must NEVER overwrite cold_tier_retention_days: {do_update_clause}"
        );

        let payload = compactor_retention_update_payload(30);
        assert_eq!(payload["retention_days"], 30);
        assert!(
            payload.get("cold_tier_retention_days").is_none(),
            "UI hot retention push must not send cold_tier_retention_days: {payload}"
        );

        // P1 #4: Timed-out pending requests are transitioned to `failed` strictly when still `pending`.
        let timeout_upper = MULTIVM_RETENTION_RUN_TIMEOUT_SQL.to_ascii_uppercase();
        assert!(
            timeout_upper.contains("UPDATE NANOSTORE_RETENTION_RUN_REQUESTS"),
            "timeout SQL must target nanostore_retention_run_requests: {MULTIVM_RETENTION_RUN_TIMEOUT_SQL}"
        );
        assert!(
            timeout_upper.contains("STATUS = 'FAILED'")
                && timeout_upper.contains("ERROR_MESSAGE = $2")
                && timeout_upper.contains("COMPLETED_AT = NOW()")
                && timeout_upper.contains("WHERE ID = $1 AND STATUS = 'PENDING'"),
            "timeout SQL must atomically mark only pending rows failed: {MULTIVM_RETENTION_RUN_TIMEOUT_SQL}"
        );
    }

    #[tokio::test]
    async fn fable_p0_2_compactor_http_sync_omits_cold_tier_retention_days() {
        use axum::{routing::put, Json, Router};
        use std::sync::{Arc, Mutex};

        let received = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
        let rec_clone = Arc::clone(&received);
        let app = Router::new().route(
            "/internal/storage/retention",
            put(move |Json(body): Json<serde_json::Value>| {
                let rec_clone = Arc::clone(&rec_clone);
                async move {
                    rec_clone.lock().unwrap().push(body.clone());
                    let days = body["retention_days"].as_u64().unwrap_or(0);
                    Json(serde_json::json!({
                        "success": true,
                        "engine_retention_days": days,
                    }))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let applied = try_sync_retention_to_compactor_http_with_base(&base, None, 14).await;
        assert_eq!(applied, Some(14));
        let bodies = received.lock().unwrap().clone();
        assert_eq!(bodies.len(), 1);
        assert_eq!(bodies[0]["retention_days"], 14);
        assert!(
            bodies[0].get("cold_tier_retention_days").is_none(),
            "HTTP sync to compactor must NOT send cold_tier_retention_days: {:?}",
            bodies[0]
        );
        handle.abort();
    }

    #[test]
    fn astra_p1_15_and_p0_10_retention_per_tier_provenance_and_forever_zero() {
        // Hot UI save must never overwrite `cold_tier_retention_days` or `cold_tier_source`.
        let hot_sql_upper = MULTIVM_RETENTION_POLICY_UPSERT_SQL.to_ascii_uppercase();
        let hot_do_update = &hot_sql_upper[hot_sql_upper.find("DO UPDATE SET").unwrap()..];
        assert!(
            hot_do_update.contains("SOURCE = 'UI'"),
            "hot UI upsert must mark hot source = 'ui': {hot_do_update}"
        );
        assert!(
            !hot_do_update.contains("COLD_TIER_SOURCE"),
            "hot UI upsert must NOT clobber cold_tier_source: {hot_do_update}"
        );
        assert!(
            !hot_do_update.contains("COLD_TIER_RETENTION_DAYS"),
            "hot UI upsert must NOT clobber cold_tier_retention_days: {hot_do_update}"
        );

        // Hot UI v2 upsert must clear `hot_tier_forever`, mark `hot_tier_source = 'ui'`, and NEVER
        // clobber `cold_tier_retention_days`, `cold_tier_forever`, or `cold_tier_source`.
        let hot_v2_upper = MULTIVM_RETENTION_POLICY_UPSERT_V2_SQL.to_ascii_uppercase();
        let hot_v2_update = &hot_v2_upper[hot_v2_upper.find("DO UPDATE SET").unwrap()..];
        assert!(
            hot_v2_update.contains("HOT_TIER_SOURCE = 'UI'")
                && hot_v2_update.contains("HOT_TIER_FOREVER = FALSE"),
            "hot UI v2 upsert must set hot_tier_source='ui' and hot_tier_forever=FALSE: {hot_v2_update}"
        );
        assert!(
            !hot_v2_update.contains("COLD_TIER_"),
            "hot UI v2 upsert must NOT touch any cold_tier_* columns: {hot_v2_update}"
        );

        // Explicit cold operator save must set `cold_tier_forever` and `cold_tier_source`
        // independently without clobbering hot `retention_days`, `hot_tier_forever`, or `hot_tier_source`.
        let cold_sql_upper = MULTIVM_COLD_RETENTION_POLICY_UPSERT_SQL.to_ascii_uppercase();
        let cold_do_update = &cold_sql_upper[cold_sql_upper.find("DO UPDATE SET").unwrap()..];
        assert!(
            cold_do_update.contains("COLD_TIER_RETENTION_DAYS = EXCLUDED.COLD_TIER_RETENTION_DAYS"),
            "cold upsert must update cold_tier_retention_days: {cold_do_update}"
        );
        assert!(
            cold_do_update.contains("COLD_TIER_FOREVER = EXCLUDED.COLD_TIER_FOREVER"),
            "cold upsert must update cold_tier_forever for N-1 rollback safety: {cold_do_update}"
        );
        assert!(
            cold_do_update.contains("COLD_TIER_SOURCE = EXCLUDED.COLD_TIER_SOURCE"),
            "cold upsert must update cold_tier_source: {cold_do_update}"
        );
        assert!(
            !cold_do_update.contains("RETENTION_DAYS = EXCLUDED.RETENTION_DAYS")
                && !cold_do_update.contains("HOT_TIER_")
                && !cold_do_update.contains("\n            SOURCE ="),
            "cold upsert must NOT overwrite hot retention_days or hot provenance: {cold_do_update}"
        );

        // NEW-P0-02: Cold `0 = forever` encodes as `(Some(3650), true)` so `rc.16`/`rc.17` rollback
        // readers see 3650 (> 0) and NEVER expire cold archives at 30d!
        assert_eq!(encode_n1_safe_cold_retention_days(None).unwrap(), (None, false));
        assert_eq!(
            encode_n1_safe_cold_retention_days(Some(0)).unwrap(),
            (Some(3650), true)
        );
        assert_eq!(
            encode_n1_safe_cold_retention_days(Some(365)).unwrap(),
            (Some(365), false)
        );
        assert_eq!(
            encode_n1_safe_cold_retention_days(Some(3650)).unwrap(),
            (Some(3650), false)
        );
        assert!(encode_n1_safe_cold_retention_days(Some(3651)).is_err());

        // Cold validation preserves `0` (forever), `1..=3650`, and `None` (inherit/deployment).
        assert_eq!(normalize_cold_retention_days(None).unwrap(), None);
        assert_eq!(normalize_cold_retention_days(Some(0)).unwrap(), Some(0));
        assert_eq!(normalize_cold_retention_days(Some(365)).unwrap(), Some(365));
        assert_eq!(
            normalize_cold_retention_days(Some(3650)).unwrap(),
            Some(3650)
        );
        assert!(normalize_cold_retention_days(Some(3651)).is_err());

        // Provenance source normalization accepts operator/ui/api/deployment and rejects bogus values.
        assert_eq!(normalize_retention_provenance_source("UI").unwrap(), "ui");
        assert_eq!(normalize_retention_provenance_source("api").unwrap(), "api");
        assert_eq!(
            normalize_retention_provenance_source("Operator").unwrap(),
            "operator"
        );
        assert_eq!(
            normalize_retention_provenance_source("deployment").unwrap(),
            "deployment"
        );
        assert!(normalize_retention_provenance_source("bogus").is_err());

        // Cold payload preserves explicit `0` (forever) and omits key when `None`.
        let forever_payload = compactor_cold_retention_update_payload(30, Some(0));
        assert_eq!(forever_payload["retention_days"], 30);
        assert_eq!(forever_payload["cold_tier_retention_days"], 0);
        let inherit_payload = compactor_cold_retention_update_payload(30, None);
        assert_eq!(inherit_payload["retention_days"], 30);
        assert!(inherit_payload.get("cold_tier_retention_days").is_none());
    }
}
