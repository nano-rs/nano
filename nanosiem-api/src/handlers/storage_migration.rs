// SPDX-License-Identifier: AGPL-3.0-or-later

//! RBAC-protected and internal REST endpoints for ClickHouse -> `nanostore` background storage migration (`NAN-6095`).
//!
//! Endpoints:
//! - `GET  /api/admin/storage-migration/status`     (authenticated search/view or settings user)
//! - `POST /api/admin/storage-migration/start`      (admin: `settings:system` / `settings:retention` / `settings:edit`)
//! - `POST /api/admin/storage-migration/pause`      (admin: `settings:system` / `settings:retention` / `settings:edit`)
//! - `POST /api/admin/storage-migration/prioritize` (authenticated analyst/admin: `search:execute` / `search:view` / admin)
//! - `POST /api/admin/storage-migration/throttle`   (admin: `settings:system` / `settings:retention` / `settings:edit`)
//! - `POST /api/admin/storage-migration/dismiss`    (admin: persist dismissal of the "safe to decommission
//!   ClickHouse" banner once the migration is completed and verified)
//! - `POST /api/internal/storage-migration/start`   (internal cutover handoff: `X-Nano-Internal-Token`
//!   matched in constant time against `NANO_INTERNAL_CONTROL_TOKEN`; 404 when unset; blocked at all nginx edges)
//! - `POST /api/internal/storage-migration/pause`   (internal rollback handoff: pauses running jobs and stops drainers;
//!   same `X-Nano-Internal-Token` guard)

use axum::{
    body::Bytes,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use chrono::{DateTime, Duration, Utc};
use nanosiem_core::audit::{AuditEvent, AuditSource, ClientContext};
use nanosiem_core::auth::permissions;
use nanosiem_core::auth::service_credential::constant_time_eq;
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::{IntoParams, OpenApi, ToSchema};
use uuid::Uuid;

use crate::error::{ApiError, ErrorResponse};
use crate::handlers::parsers_forge::{
    resolve_deployment_tenant_id, resolve_internal_control_token, try_derive_tenant_id,
    INTERNAL_CONTROL_TOKEN_HEADER,
};
use crate::handlers::AuditExt;
use crate::middleware::{check_any_permission, AuthContext};
use crate::state::AppState;
use crate::storage_migration::{
    ensure_background_drainer_running_with_backend, is_background_drainer_lock_held,
    is_background_drainer_running, stop_background_drainer_task, validate_source_table,
    validate_throttle_limits, DailyParityRecord, MigrationStatus, PgStorageMigrationStore,
    StartMigrationParams, StorageMigrationError, StorageMigrationJob, StorageMigrationStore,
    ALLOWED_SOURCE_TABLES, DEFAULT_MAX_EPS, DEFAULT_MAX_MB_PER_SEC, DEFAULT_RETENTION_DAYS,
    DEFAULT_SOURCE_TABLE,
};

/// Legacy/alias permission accepted alongside `settings:system` and `settings:retention`.
const PERM_SETTINGS_EDIT: &str = "settings:edit";

/// Audit actions emitted for storage migration lifecycle and control mutations.
pub const STORAGE_MIGRATION_STARTED: &str = "storage_migration_started";
pub const STORAGE_MIGRATION_PAUSED: &str = "storage_migration_paused";
pub const STORAGE_MIGRATION_PRIORITIZED: &str = "storage_migration_prioritized";
pub const STORAGE_MIGRATION_THROTTLED: &str = "storage_migration_throttled";
pub const STORAGE_MIGRATION_DECOMMISSION_DISMISSED: &str = "storage_migration_decommission_dismissed";

// =============================================================================
// RBAC Helpers & Error Mapping
// =============================================================================

fn ensure_migration_view(auth: &AuthContext) -> Result<(), ApiError> {
    check_any_permission(
        auth,
        &[
            permissions::SEARCH_VIEW,
            permissions::SEARCH_EXECUTE,
            permissions::SETTINGS_VIEW,
            permissions::SETTINGS_SYSTEM,
            permissions::SETTINGS_RETENTION,
            PERM_SETTINGS_EDIT,
        ],
    )
    .map_err(|_| {
        ApiError::Forbidden(
            "Missing permission: search:view, search:execute, or settings:view".to_string(),
        )
    })
}

fn ensure_migration_admin(auth: &AuthContext) -> Result<(), ApiError> {
    check_any_permission(
        auth,
        &[
            permissions::SETTINGS_SYSTEM,
            permissions::SETTINGS_RETENTION,
            PERM_SETTINGS_EDIT,
        ],
    )
    .map_err(|_| {
        ApiError::Forbidden(
            "Missing admin permission: settings:system, settings:retention, or settings:edit"
                .to_string(),
        )
    })
}

fn ensure_migration_prioritize(auth: &AuthContext) -> Result<(), ApiError> {
    check_any_permission(
        auth,
        &[
            permissions::SEARCH_EXECUTE,
            permissions::SEARCH_VIEW,
            permissions::SETTINGS_SYSTEM,
            permissions::SETTINGS_RETENTION,
            PERM_SETTINGS_EDIT,
        ],
    )
    .map_err(|_| {
        ApiError::Forbidden(
            "Missing permission: search:execute, search:view, or admin settings permission"
                .to_string(),
        )
    })
}

fn ensure_deployment_tenant(auth: &AuthContext) -> Result<String, ApiError> {
    let tenant_id = try_derive_tenant_id(auth)?;
    let deployment_tenant = resolve_deployment_tenant_id();
    if tenant_id != deployment_tenant {
        return Err(ApiError::Forbidden(format!(
            "Storage migration is restricted to the deployment tenant `{deployment_tenant}`"
        )));
    }
    Ok(tenant_id)
}

/// Authorize internal storage migration control endpoints via `X-Nano-Internal-Token`.
///
/// Mirrors `handlers::backup_status::authorize_report`:
/// - `NANO_INTERNAL_CONTROL_TOKEN` unset/empty -> `404 Not Found` (fail closed, feature disabled).
/// - Header missing/empty/mismatch -> `401 Unauthorized`.
pub(crate) fn authorize_internal_start(
    presented: Option<&str>,
    configured: Option<&str>,
) -> Result<(), StatusCode> {
    let Some(expected) = configured.map(str::trim).filter(|t| !t.is_empty()) else {
        return Err(StatusCode::NOT_FOUND);
    };
    let Some(presented) = presented.map(str::trim).filter(|t| !t.is_empty()) else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    if constant_time_eq(presented.as_bytes(), expected.as_bytes()) {
        Ok(())
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

fn map_migration_error(err: StorageMigrationError) -> ApiError {
    match err {
        StorageMigrationError::InvalidInput(msg) => ApiError::BadRequest(msg),
        StorageMigrationError::NotFound(msg) => ApiError::NotFound(msg),
        StorageMigrationError::Conflict(msg) => ApiError::Conflict(msg),
        StorageMigrationError::Database(msg) => ApiError::DatabaseError(msg),
        StorageMigrationError::ClickHouse(msg)
        | StorageMigrationError::Nanostore(msg)
        | StorageMigrationError::Backpressure { detail: msg, .. } => {
            ApiError::ServiceUnavailable(msg)
        }
    }
}

fn emit_migration_audit(
    state: &AppState,
    auth: &AuthContext,
    client: &ClientContext,
    action: &str,
    job_id: Option<Uuid>,
    details: serde_json::Value,
) {
    let event = AuditEvent::builder(AuditSource::Settings, action)
        .actor(Some(auth.user_id()), None)
        .api_key(auth.api_key_id, auth.api_key_name.clone())
        .resource("storage_migration", job_id, None)
        .client_context(client)
        .details(details)
        .build();
    state.emit_audit(event);
}

// =============================================================================
// Request / Response Schemas
// =============================================================================

/// Optional query parameters for `GET /api/admin/storage-migration/status`.
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct StorageMigrationStatusQuery {
    /// Optional ClickHouse source table filter (`ocsf_logs` or `logs`).
    #[serde(default)]
    pub source_table: Option<String>,
}

/// Request body for `POST /api/admin/storage-migration/start`.
#[derive(Debug, Default, Clone, Serialize, Deserialize, ToSchema)]
pub struct StartStorageMigrationRequest {
    /// Source ClickHouse table to drain (`ocsf_logs` default, or legacy `logs`).
    #[serde(default)]
    pub source_table: Option<String>,
    /// Cutover timestamp (defaults to `NOW()` on first start).
    #[serde(default)]
    pub cutover_ts: Option<DateTime<Utc>>,
    /// Oldest retention timestamp to backfill (defaults to `cutover_ts - 365 days`).
    #[serde(default)]
    pub retention_floor_ts: Option<DateTime<Utc>>,
    /// Optional estimated ClickHouse row count for ETA calculation.
    #[serde(default)]
    pub total_estimated_rows: Option<i64>,
    /// Maximum events/sec backfill throttle (default `2000`).
    #[serde(default)]
    pub max_eps: Option<i32>,
    /// Maximum MiB/sec backfill throttle (default `20`).
    #[serde(default)]
    pub max_mb_per_sec: Option<i32>,
}

/// Request body for `POST /api/admin/storage-migration/pause`.
#[derive(Debug, Default, Clone, Serialize, Deserialize, ToSchema)]
pub struct PauseStorageMigrationRequest {
    /// Source ClickHouse table (`ocsf_logs` default, or legacy `logs`).
    #[serde(default)]
    pub source_table: Option<String>,
}

/// Request body for `POST /api/admin/storage-migration/dismiss`.
#[derive(Debug, Default, Clone, Serialize, Deserialize, ToSchema)]
pub struct DismissStorageMigrationRequest {
    /// Source ClickHouse table (`ocsf_logs` or legacy `logs`). When omitted, the
    /// tenant's most recently updated migration job is dismissed.
    #[serde(default)]
    pub source_table: Option<String>,
}

/// Request body for `POST /api/admin/storage-migration/prioritize`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PrioritizeMigrationRangeRequest {
    /// Optional source table (`ocsf_logs` default, or legacy `logs`).
    #[serde(default)]
    pub source_table: Option<String>,
    /// Start of the analyst's searched window to drain first.
    #[serde(alias = "from_ts")]
    pub priority_from_ts: DateTime<Utc>,
    /// End of the analyst's searched window to drain first.
    #[serde(alias = "to_ts")]
    pub priority_to_ts: DateTime<Utc>,
}

/// Request body for `POST /api/admin/storage-migration/throttle`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UpdateMigrationThrottleRequest {
    /// Optional source table (`ocsf_logs` default, or legacy `logs`).
    #[serde(default)]
    pub source_table: Option<String>,
    /// New live events/sec ceiling (`1..=500000`).
    pub max_eps: i32,
    /// New live MiB/sec ceiling (`1..=2048`).
    pub max_mb_per_sec: i32,
}

/// Unified status payload returned by all `/api/admin/storage-migration/*` endpoints.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StorageMigrationStatusResponse {
    pub status: MigrationStatus,
    pub active: bool,
    pub job_id: Option<Uuid>,
    pub tenant_id: String,
    pub source_table: String,
    pub cutover_ts: Option<DateTime<Utc>>,
    pub retention_floor_ts: Option<DateTime<Utc>>,
    pub min_ts_migrated: Option<DateTime<Utc>>,
    pub priority_from_ts: Option<DateTime<Utc>>,
    pub priority_to_ts: Option<DateTime<Utc>>,
    pub rows_migrated: i64,
    pub bytes_migrated: i64,
    pub total_estimated_rows: i64,
    pub max_eps: i32,
    pub max_mb_per_sec: i32,
    pub percent_complete: f64,
    pub estimated_remaining_secs: Option<u64>,
    pub priority_active: bool,
    pub last_error: Option<String>,
    pub decommission_verified: bool,
    pub decommission_reclaim_bytes: i64,
    /// `true` once an admin dismissed the "safe to decommission ClickHouse"
    /// banner for this job (persisted server-side, so it stays dismissed across
    /// browsers, devices and cleared site storage).
    #[serde(default)]
    pub decommission_dismissed: bool,
    pub daily_parity: Vec<DailyParityRecord>,
    pub drainer_running: bool,
    pub can_admin: bool,
    pub created_at: Option<DateTime<Utc>>,
    pub updated_at: Option<DateTime<Utc>>,
}

impl StorageMigrationStatusResponse {
    fn idle(tenant_id: String, source_table: String, can_admin: bool) -> Self {
        Self {
            status: MigrationStatus::Idle,
            active: false,
            job_id: None,
            tenant_id,
            source_table,
            cutover_ts: None,
            retention_floor_ts: None,
            min_ts_migrated: None,
            priority_from_ts: None,
            priority_to_ts: None,
            rows_migrated: 0,
            bytes_migrated: 0,
            total_estimated_rows: 0,
            max_eps: DEFAULT_MAX_EPS,
            max_mb_per_sec: DEFAULT_MAX_MB_PER_SEC,
            percent_complete: 0.0,
            estimated_remaining_secs: None,
            priority_active: false,
            last_error: None,
            decommission_verified: false,
            decommission_reclaim_bytes: 0,
            decommission_dismissed: false,
            daily_parity: Vec::new(),
            drainer_running: false,
            can_admin,
            created_at: None,
            updated_at: None,
        }
    }

    fn from_job(
        job: StorageMigrationJob,
        daily_parity: Vec<DailyParityRecord>,
        drainer_running: bool,
        can_admin: bool,
        now: DateTime<Utc>,
    ) -> Self {
        let metrics = job.progress_metrics(now);
        Self {
            status: job.status,
            active: job.status.is_active_backfill(),
            job_id: Some(job.id),
            tenant_id: job.tenant_id,
            source_table: job.source_table,
            cutover_ts: Some(job.cutover_ts),
            retention_floor_ts: Some(job.retention_floor_ts),
            min_ts_migrated: Some(job.min_ts_migrated),
            priority_from_ts: job.priority_from_ts,
            priority_to_ts: job.priority_to_ts,
            rows_migrated: job.rows_migrated,
            bytes_migrated: job.bytes_migrated,
            total_estimated_rows: job.total_estimated_rows,
            max_eps: job.max_eps,
            max_mb_per_sec: job.max_mb_per_sec,
            percent_complete: metrics.percent_complete,
            estimated_remaining_secs: metrics.estimated_remaining_secs,
            priority_active: metrics.priority_active,
            last_error: job.last_error,
            decommission_verified: job.decommission_verified,
            decommission_reclaim_bytes: job.decommission_reclaim_bytes,
            decommission_dismissed: job.decommission_dismissed_at.is_some(),
            daily_parity,
            drainer_running,
            can_admin,
            created_at: Some(job.created_at),
            updated_at: Some(job.updated_at),
        }
    }
}

// =============================================================================
// Store-Agnostic Core Handler Logic (Testable Without Live Postgres)
// =============================================================================

pub(crate) async fn status_with_store(
    store: &dyn StorageMigrationStore,
    auth: &AuthContext,
    query: StorageMigrationStatusQuery,
) -> Result<StorageMigrationStatusResponse, ApiError> {
    ensure_migration_view(auth)?;
    let tenant_id = ensure_deployment_tenant(auth)?;
    let can_admin = ensure_migration_admin(auth).is_ok();

    let job = if let Some(raw_table) = query.source_table.as_deref() {
        let table = validate_source_table(Some(raw_table)).map_err(map_migration_error)?;
        store
            .get_job(&tenant_id, &table)
            .await
            .map_err(map_migration_error)?
    } else {
        store
            .get_latest_job_for_tenant(&tenant_id)
            .await
            .map_err(map_migration_error)?
    };

    let Some(job) = job else {
        let table = query
            .source_table
            .as_deref()
            .and_then(|t| validate_source_table(Some(t)).ok())
            .unwrap_or_else(|| DEFAULT_SOURCE_TABLE.to_string());
        return Ok(StorageMigrationStatusResponse::idle(
            tenant_id, table, can_admin,
        ));
    };

    let parity = store
        .list_daily_parity(job.id)
        .await
        .map_err(map_migration_error)?;
    let running = is_background_drainer_running(&job.tenant_id, &job.source_table);
    Ok(StorageMigrationStatusResponse::from_job(
        job,
        parity,
        running,
        can_admin,
        Utc::now(),
    ))
}

pub(crate) async fn start_with_store(
    store: &dyn StorageMigrationStore,
    auth: &AuthContext,
    req: StartStorageMigrationRequest,
) -> Result<StorageMigrationStatusResponse, ApiError> {
    ensure_migration_admin(auth)?;
    let tenant_id = ensure_deployment_tenant(auth)?;
    start_with_store_for_tenant(store, tenant_id, req, false).await
}

pub(crate) async fn start_with_store_for_tenant(
    store: &dyn StorageMigrationStore,
    tenant_id: String,
    req: StartStorageMigrationRequest,
    advance_cutover_window: bool,
) -> Result<StorageMigrationStatusResponse, ApiError> {
    let source_table =
        validate_source_table(req.source_table.as_deref()).map_err(map_migration_error)?;
    let cutover_ts = req.cutover_ts.unwrap_or_else(Utc::now);
    let retention_floor_ts = req
        .retention_floor_ts
        .unwrap_or_else(|| cutover_ts - Duration::days(DEFAULT_RETENTION_DAYS));
    if retention_floor_ts > cutover_ts {
        return Err(ApiError::BadRequest(
            "retention_floor_ts must be earlier than or equal to cutover_ts".to_string(),
        ));
    }
    if req.max_eps.is_some() || req.max_mb_per_sec.is_some() {
        validate_throttle_limits(
            req.max_eps.unwrap_or(DEFAULT_MAX_EPS),
            req.max_mb_per_sec.unwrap_or(DEFAULT_MAX_MB_PER_SEC),
        )
        .map_err(map_migration_error)?;
    }

    let job = store
        .upsert_start_job_for_cutover(
            StartMigrationParams {
                tenant_id,
                source_table,
                cutover_ts,
                retention_floor_ts,
                total_estimated_rows: req.total_estimated_rows.unwrap_or(0).max(0),
                max_eps: req.max_eps,
                max_mb_per_sec: req.max_mb_per_sec,
            },
            advance_cutover_window,
        )
        .await
        .map_err(map_migration_error)?;

    let parity = store
        .list_daily_parity(job.id)
        .await
        .map_err(map_migration_error)?;
    let running = is_background_drainer_running(&job.tenant_id, &job.source_table);
    Ok(StorageMigrationStatusResponse::from_job(
        job,
        parity,
        running,
        true,
        Utc::now(),
    ))
}

/// Store-agnostic core logic for `POST /api/internal/storage-migration/start`.
///
/// Authenticates `X-Nano-Internal-Token` BEFORE parsing the JSON body so an
/// unauthenticated caller learns nothing about the body schema and triggers
/// zero database calls.
pub(crate) async fn start_internal_with_store(
    store: &dyn StorageMigrationStore,
    presented_token: Option<&str>,
    configured_token: Option<&str>,
    body: &[u8],
) -> Result<StorageMigrationStatusResponse, Response> {
    if let Err(status) = authorize_internal_start(presented_token, configured_token) {
        return Err(status.into_response());
    }
    let req: StartStorageMigrationRequest = if body.iter().all(|b| b.is_ascii_whitespace()) {
        StartStorageMigrationRequest::default()
    } else {
        serde_json::from_slice(body).map_err(|e| {
            ApiError::BadRequest(format!("invalid storage migration start request: {e}"))
                .into_response()
        })?
    };
    let advance_window = req.cutover_ts.is_some();
    let tenant_id = resolve_deployment_tenant_id();
    start_with_store_for_tenant(store, tenant_id, req, advance_window)
        .await
        .map_err(IntoResponse::into_response)
}

/// Response body for `POST /api/internal/storage-migration/pause`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct InternalPauseStorageMigrationResponse {
    pub tenant_id: String,
    pub paused_tables: Vec<String>,
    pub paused_job_ids: Vec<Uuid>,
}

/// Store-agnostic core logic for `POST /api/internal/storage-migration/pause`.
///
/// Authenticates `X-Nano-Internal-Token` BEFORE parsing the JSON body and pauses
/// every running job for the deployment tenant (or the single requested table).
/// Idempotent when no running job exists.
pub(crate) async fn pause_internal_with_store(
    store: &dyn StorageMigrationStore,
    presented_token: Option<&str>,
    configured_token: Option<&str>,
    body: &[u8],
) -> Result<InternalPauseStorageMigrationResponse, Response> {
    if let Err(status) = authorize_internal_start(presented_token, configured_token) {
        return Err(status.into_response());
    }
    let req: PauseStorageMigrationRequest = if body.iter().all(|b| b.is_ascii_whitespace()) {
        PauseStorageMigrationRequest { source_table: None }
    } else {
        serde_json::from_slice(body).map_err(|e| {
            ApiError::BadRequest(format!("invalid storage migration pause request: {e}"))
                .into_response()
        })?
    };
    let tables: Vec<String> = match req.source_table.as_deref() {
        Some(raw) => vec![validate_source_table(Some(raw))
            .map_err(|e| map_migration_error(e).into_response())?],
        None => ALLOWED_SOURCE_TABLES.iter().map(|s| (*s).to_string()).collect(),
    };
    let tenant_id = resolve_deployment_tenant_id();
    let mut paused_tables = Vec::new();
    let mut paused_job_ids = Vec::new();
    for table in tables {
        let Some(job) = store
            .get_job(&tenant_id, &table)
            .await
            .map_err(|e| map_migration_error(e).into_response())?
        else {
            continue;
        };
        if job.status == MigrationStatus::Running {
            if let Some(updated) = store
                .set_status_if_running(job.id, MigrationStatus::Paused, None)
                .await
                .map_err(|e| map_migration_error(e).into_response())?
            {
                paused_tables.push(updated.source_table);
                paused_job_ids.push(updated.id);
            }
        }
    }
    Ok(InternalPauseStorageMigrationResponse {
        tenant_id,
        paused_tables,
        paused_job_ids,
    })
}

pub(crate) async fn pause_with_store(
    store: &dyn StorageMigrationStore,
    auth: &AuthContext,
    req: PauseStorageMigrationRequest,
) -> Result<StorageMigrationStatusResponse, ApiError> {
    ensure_migration_admin(auth)?;
    let tenant_id = ensure_deployment_tenant(auth)?;
    let source_table =
        validate_source_table(req.source_table.as_deref()).map_err(map_migration_error)?;
    let job = store
        .get_job(&tenant_id, &source_table)
        .await
        .map_err(map_migration_error)?
        .ok_or_else(|| {
            ApiError::NotFound(format!(
                "No storage migration job found for table {source_table}"
            ))
        })?;

    if job.status == MigrationStatus::Completed {
        return Err(ApiError::Conflict(
            "Cannot pause a completed storage migration job".to_string(),
        ));
    }

    let updated = store
        .set_status(job.id, MigrationStatus::Paused, job.last_error.as_deref())
        .await
        .map_err(map_migration_error)?;
    let parity = store
        .list_daily_parity(updated.id)
        .await
        .map_err(map_migration_error)?;
    Ok(StorageMigrationStatusResponse::from_job(
        updated,
        parity,
        false,
        true,
        Utc::now(),
    ))
}

pub(crate) async fn prioritize_with_store(
    store: &dyn StorageMigrationStore,
    auth: &AuthContext,
    req: PrioritizeMigrationRangeRequest,
) -> Result<StorageMigrationStatusResponse, ApiError> {
    ensure_migration_prioritize(auth)?;
    let tenant_id = ensure_deployment_tenant(auth)?;
    if req.priority_from_ts >= req.priority_to_ts {
        return Err(ApiError::BadRequest(
            "priority_from_ts must be strictly earlier than priority_to_ts".to_string(),
        ));
    }
    let can_admin = ensure_migration_admin(auth).is_ok();
    let job = if let Some(raw_table) = req.source_table.as_deref() {
        let table = validate_source_table(Some(raw_table)).map_err(map_migration_error)?;
        store
            .get_job(&tenant_id, &table)
            .await
            .map_err(map_migration_error)?
    } else {
        store
            .get_latest_job_for_tenant(&tenant_id)
            .await
            .map_err(map_migration_error)?
    }
    .ok_or_else(|| {
        ApiError::NotFound("No active storage migration job found to prioritize".to_string())
    })?;

    if job.status == MigrationStatus::Completed {
        return Err(ApiError::Conflict(
            "Storage migration is already complete".to_string(),
        ));
    }

    let updated = store
        .set_priority_range(job.id, req.priority_from_ts, req.priority_to_ts)
        .await
        .map_err(map_migration_error)?;
    let parity = store
        .list_daily_parity(updated.id)
        .await
        .map_err(map_migration_error)?;
    let running = is_background_drainer_running(&updated.tenant_id, &updated.source_table);
    Ok(StorageMigrationStatusResponse::from_job(
        updated,
        parity,
        running,
        can_admin,
        Utc::now(),
    ))
}

pub(crate) async fn throttle_with_store(
    store: &dyn StorageMigrationStore,
    auth: &AuthContext,
    req: UpdateMigrationThrottleRequest,
) -> Result<StorageMigrationStatusResponse, ApiError> {
    ensure_migration_admin(auth)?;
    let tenant_id = ensure_deployment_tenant(auth)?;
    let (max_eps, max_mb_per_sec) =
        validate_throttle_limits(req.max_eps, req.max_mb_per_sec).map_err(map_migration_error)?;
    let source_table =
        validate_source_table(req.source_table.as_deref()).map_err(map_migration_error)?;
    let job = store
        .get_job(&tenant_id, &source_table)
        .await
        .map_err(map_migration_error)?
        .ok_or_else(|| {
            ApiError::NotFound(format!(
                "No storage migration job found for table {source_table}"
            ))
        })?;

    let updated = store
        .update_throttle(job.id, max_eps, max_mb_per_sec)
        .await
        .map_err(map_migration_error)?;
    let parity = store
        .list_daily_parity(updated.id)
        .await
        .map_err(map_migration_error)?;
    let running = is_background_drainer_running(&updated.tenant_id, &updated.source_table);
    Ok(StorageMigrationStatusResponse::from_job(
        updated,
        parity,
        running,
        true,
        Utc::now(),
    ))
}

/// Store-agnostic core logic for `POST /api/admin/storage-migration/dismiss`.
///
/// - No job yet: `200` idle status (idempotent no-op).
/// - Completed + verified job: persists the dismissal and returns
///   `decommission_dismissed: true` (repeat calls keep the first timestamp).
/// - Job still running / paused / failed / unverified: `409 Conflict`.
pub(crate) async fn dismiss_with_store(
    store: &dyn StorageMigrationStore,
    auth: &AuthContext,
    req: DismissStorageMigrationRequest,
) -> Result<StorageMigrationStatusResponse, ApiError> {
    ensure_migration_admin(auth)?;
    let tenant_id = ensure_deployment_tenant(auth)?;
    let source_table = match req.source_table.as_deref() {
        Some(raw) => Some(validate_source_table(Some(raw)).map_err(map_migration_error)?),
        None => store
            .get_latest_job_for_tenant(&tenant_id)
            .await
            .map_err(map_migration_error)?
            .map(|job| job.source_table),
    };
    let Some(source_table) = source_table else {
        return Ok(StorageMigrationStatusResponse::idle(
            tenant_id,
            DEFAULT_SOURCE_TABLE.to_string(),
            true,
        ));
    };

    let Some(job) = store
        .dismiss_decommission_banner(&tenant_id, &source_table)
        .await
        .map_err(map_migration_error)?
    else {
        return Ok(StorageMigrationStatusResponse::idle(
            tenant_id,
            source_table,
            true,
        ));
    };

    let parity = store
        .list_daily_parity(job.id)
        .await
        .map_err(map_migration_error)?;
    let running = is_background_drainer_running(&job.tenant_id, &job.source_table);
    Ok(StorageMigrationStatusResponse::from_job(
        job,
        parity,
        running,
        true,
        Utc::now(),
    ))
}

// =============================================================================
// Axum HTTP Handlers
// =============================================================================

/// Get ClickHouse -> `nanostore` background migration status and daily parity progress.
#[utoipa::path(
    get,
    path = "/api/admin/storage-migration/status",
    tag = "settings",
    params(StorageMigrationStatusQuery),
    responses(
        (status = 200, description = "Current storage migration status and progress metrics", body = StorageMigrationStatusResponse),
        (status = 400, description = "Invalid source_table parameter", body = ErrorResponse),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden — missing search or settings view permission", body = ErrorResponse),
        (status = 500, description = "Database error", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_migration_status(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(query): Query<StorageMigrationStatusQuery>,
) -> Result<Json<StorageMigrationStatusResponse>, ApiError> {
    let store = PgStorageMigrationStore::new(state.pool.clone());
    let mut resp = status_with_store(&store, &auth, query).await?;
    if !resp.drainer_running && resp.job_id.is_some() {
        resp.drainer_running =
            is_background_drainer_lock_held(&state.pool, &resp.tenant_id, &resp.source_table).await;
    }
    Ok(Json(resp))
}

/// Start or resume newest-first ClickHouse -> `nanostore` background draining.
#[utoipa::path(
    post,
    path = "/api/admin/storage-migration/start",
    tag = "settings",
    request_body = StartStorageMigrationRequest,
    responses(
        (status = 200, description = "Storage migration started or resumed", body = StorageMigrationStatusResponse),
        (status = 400, description = "Invalid migration parameters", body = ErrorResponse),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden — admin settings permission required", body = ErrorResponse),
        (status = 500, description = "Database error", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn start_migration(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    payload: Option<Json<StartStorageMigrationRequest>>,
) -> Result<Json<StorageMigrationStatusResponse>, ApiError> {
    let req = payload.map(|Json(v)| v).unwrap_or_default();
    let store = PgStorageMigrationStore::new(state.pool.clone());
    let mut resp = start_with_store(&store, &auth, req).await?;

    if resp.status == MigrationStatus::Running {
        let running = ensure_background_drainer_running_with_backend(
            state.pool.clone(),
            resp.tenant_id.clone(),
            resp.source_table.clone(),
            state.nano_ocsf.clone(),
        )
        .await;
        resp.drainer_running = running;
    }

    emit_migration_audit(
        &state,
        &auth,
        &client,
        STORAGE_MIGRATION_STARTED,
        resp.job_id,
        json!({
            "tenant_id": resp.tenant_id,
            "source_table": resp.source_table,
            "max_eps": resp.max_eps,
            "max_mb_per_sec": resp.max_mb_per_sec,
            "cutover_ts": resp.cutover_ts,
            "retention_floor_ts": resp.retention_floor_ts,
            "drainer_running": resp.drainer_running,
        }),
    );

    Ok(Json(resp))
}

/// Pause an active ClickHouse -> `nanostore` background migration cleanly.
#[utoipa::path(
    post,
    path = "/api/admin/storage-migration/pause",
    tag = "settings",
    request_body = PauseStorageMigrationRequest,
    responses(
        (status = 200, description = "Storage migration paused cleanly", body = StorageMigrationStatusResponse),
        (status = 400, description = "Invalid source_table", body = ErrorResponse),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden — admin settings permission required", body = ErrorResponse),
        (status = 404, description = "Storage migration job not found", body = ErrorResponse),
        (status = 409, description = "Cannot pause a completed migration", body = ErrorResponse),
        (status = 500, description = "Database error", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn pause_migration(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    payload: Option<Json<PauseStorageMigrationRequest>>,
) -> Result<Json<StorageMigrationStatusResponse>, ApiError> {
    let req = payload.map(|Json(v)| v).unwrap_or_default();
    let store = PgStorageMigrationStore::new(state.pool.clone());
    let resp = pause_with_store(&store, &auth, req).await?;

    stop_background_drainer_task(&resp.tenant_id, &resp.source_table);

    emit_migration_audit(
        &state,
        &auth,
        &client,
        STORAGE_MIGRATION_PAUSED,
        resp.job_id,
        json!({
            "tenant_id": resp.tenant_id,
            "source_table": resp.source_table,
            "min_ts_migrated": resp.min_ts_migrated,
            "rows_migrated": resp.rows_migrated,
        }),
    );

    Ok(Json(resp))
}

/// Prioritize draining an analyst's requested historical date window ahead of the main cursor.
#[utoipa::path(
    post,
    path = "/api/admin/storage-migration/prioritize",
    tag = "settings",
    request_body = PrioritizeMigrationRangeRequest,
    responses(
        (status = 200, description = "Priority date range recorded for immediate newest-first draining", body = StorageMigrationStatusResponse),
        (status = 400, description = "Invalid priority time range", body = ErrorResponse),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden — analyst search or admin permission required", body = ErrorResponse),
        (status = 404, description = "No active migration job found", body = ErrorResponse),
        (status = 409, description = "Migration is already completed", body = ErrorResponse),
        (status = 500, description = "Database error", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn prioritize_migration_range(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Json(req): Json<PrioritizeMigrationRangeRequest>,
) -> Result<Json<StorageMigrationStatusResponse>, ApiError> {
    let store = PgStorageMigrationStore::new(state.pool.clone());
    let mut resp = prioritize_with_store(&store, &auth, req).await?;
    if !resp.drainer_running && resp.job_id.is_some() {
        resp.drainer_running =
            is_background_drainer_lock_held(&state.pool, &resp.tenant_id, &resp.source_table).await;
    }

    emit_migration_audit(
        &state,
        &auth,
        &client,
        STORAGE_MIGRATION_PRIORITIZED,
        resp.job_id,
        json!({
            "tenant_id": resp.tenant_id,
            "source_table": resp.source_table,
            "priority_from_ts": resp.priority_from_ts,
            "priority_to_ts": resp.priority_to_ts,
        }),
    );

    Ok(Json(resp))
}

/// Live-adjust background drainer `max_eps` and `max_mb_per_sec` throttle ceilings.
#[utoipa::path(
    post,
    path = "/api/admin/storage-migration/throttle",
    tag = "settings",
    request_body = UpdateMigrationThrottleRequest,
    responses(
        (status = 200, description = "Live throttle limits updated", body = StorageMigrationStatusResponse),
        (status = 400, description = "Invalid throttle bounds", body = ErrorResponse),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden — admin settings permission required", body = ErrorResponse),
        (status = 404, description = "Storage migration job not found", body = ErrorResponse),
        (status = 500, description = "Database error", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn update_migration_throttle(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Json(req): Json<UpdateMigrationThrottleRequest>,
) -> Result<Json<StorageMigrationStatusResponse>, ApiError> {
    let store = PgStorageMigrationStore::new(state.pool.clone());
    let mut resp = throttle_with_store(&store, &auth, req).await?;
    if !resp.drainer_running && resp.job_id.is_some() {
        resp.drainer_running =
            is_background_drainer_lock_held(&state.pool, &resp.tenant_id, &resp.source_table).await;
    }

    emit_migration_audit(
        &state,
        &auth,
        &client,
        STORAGE_MIGRATION_THROTTLED,
        resp.job_id,
        json!({
            "tenant_id": resp.tenant_id,
            "source_table": resp.source_table,
            "max_eps": resp.max_eps,
            "max_mb_per_sec": resp.max_mb_per_sec,
        }),
    );

    Ok(Json(resp))
}

/// Dismiss the "migration complete, safe to decommission ClickHouse" banner for every admin.
///
/// Persisted server-side (`storage_migration_jobs.decommission_dismissed_at`) so the
/// banner stays dismissed across browsers, devices and cleared site storage. It
/// re-arms only when a newer cutover restarts the migration window.
#[utoipa::path(
    post,
    path = "/api/admin/storage-migration/dismiss",
    tag = "settings",
    request_body = DismissStorageMigrationRequest,
    responses(
        (status = 200, description = "Banner dismissed (or no migration job exists yet: idempotent idle status)", body = StorageMigrationStatusResponse),
        (status = 400, description = "Invalid source_table", body = ErrorResponse),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden — admin settings permission required", body = ErrorResponse),
        (status = 409, description = "Migration is not yet completed and verified", body = ErrorResponse),
        (status = 500, description = "Database error", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn dismiss_migration_banner(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    payload: Option<Json<DismissStorageMigrationRequest>>,
) -> Result<Json<StorageMigrationStatusResponse>, ApiError> {
    let req = payload.map(|Json(v)| v).unwrap_or_default();
    let store = PgStorageMigrationStore::new(state.pool.clone());
    let mut resp = dismiss_with_store(&store, &auth, req).await?;
    if !resp.drainer_running && resp.job_id.is_some() {
        resp.drainer_running =
            is_background_drainer_lock_held(&state.pool, &resp.tenant_id, &resp.source_table).await;
    }

    if resp.decommission_dismissed {
        emit_migration_audit(
            &state,
            &auth,
            &client,
            STORAGE_MIGRATION_DECOMMISSION_DISMISSED,
            resp.job_id,
            json!({
                "tenant_id": resp.tenant_id,
                "source_table": resp.source_table,
                "decommission_reclaim_bytes": resp.decommission_reclaim_bytes,
            }),
        );
    }

    Ok(Json(resp))
}

/// Start or resume ClickHouse -> `nanostore` background draining from internal cutover tooling.
///
/// Called automatically by `install.sh --cutover-to-nanostore` over the internal Compose network
/// when historical rows exist in ClickHouse. Exempt from user-session auth (`PUBLIC_ENDPOINTS`),
/// the IP allowlist, and the backup mutation fence; THIS handler's constant-time
/// `X-Nano-Internal-Token` check against `NANO_INTERNAL_CONTROL_TOKEN` is the only gate
/// (returning `404 Not Found` when unset, fail closed). Every nginx edge also returns `404` for
/// `/api/internal/*` (`config/nginx/nginx.opensource*.conf`).
#[utoipa::path(
    post,
    path = "/api/internal/storage-migration/start",
    tag = "settings",
    params(
        ("X-Nano-Internal-Token" = String, Header, description = "Shared internal control token matching NANO_INTERNAL_CONTROL_TOKEN")
    ),
    request_body = StartStorageMigrationRequest,
    responses(
        (status = 200, description = "Storage migration started, resumed, or already completed for the deployment tenant", body = StorageMigrationStatusResponse),
        (status = 400, description = "Invalid migration parameters", body = ErrorResponse),
        (status = 401, description = "Missing or invalid X-Nano-Internal-Token header"),
        (status = 404, description = "Internal storage migration trigger is not configured (NANO_INTERNAL_CONTROL_TOKEN unset)"),
        (status = 500, description = "Database error", body = ErrorResponse),
        (status = 503, description = "Migration job persisted but background drainer could not be started", body = StorageMigrationStatusResponse),
    )
)]
pub async fn start_migration_internal(
    State(state): State<AppState>,
    client: Option<Extension<ClientContext>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let presented = headers
        .get(INTERNAL_CONTROL_TOKEN_HEADER)
        .and_then(|value| value.to_str().ok());
    let configured = resolve_internal_control_token();
    let store = PgStorageMigrationStore::new(state.pool.clone());
    // Authenticate before parsing the JSON body so an unauthenticated caller
    // learns nothing about the body schema and triggers zero DB work.
    let mut resp = match start_internal_with_store(&store, presented, configured.as_deref(), &body)
        .await
    {
        Ok(resp) => resp,
        Err(err_response) => return err_response,
    };

    if resp.status == MigrationStatus::Running {
        let running = ensure_background_drainer_running_with_backend(
            state.pool.clone(),
            resp.tenant_id.clone(),
            resp.source_table.clone(),
            state.nano_ocsf.clone(),
        )
        .await;
        resp.drainer_running = running;
        if !running {
            // Do not report 200 OK or emit a started audit when no drainer is actually running.
            return (StatusCode::SERVICE_UNAVAILABLE, Json(resp)).into_response();
        }
        let client = client.map(|Extension(c)| c).unwrap_or_default();
        let event = AuditEvent::builder(AuditSource::Settings, STORAGE_MIGRATION_STARTED)
            .actor(None, Some("system:cutover".to_string()))
            .resource("storage_migration", resp.job_id, None)
            .client_context(&client)
            .details(json!({
                "actor": "system:cutover",
                "trigger": "internal_cutover",
                "tenant_id": resp.tenant_id,
                "source_table": resp.source_table,
                "max_eps": resp.max_eps,
                "max_mb_per_sec": resp.max_mb_per_sec,
                "cutover_ts": resp.cutover_ts,
                "retention_floor_ts": resp.retention_floor_ts,
                "total_estimated_rows": resp.total_estimated_rows,
                "drainer_running": resp.drainer_running,
            }))
            .build();
        state.emit_audit(event);
    }

    Json(resp).into_response()
}

/// Pause running ClickHouse -> `nanostore` background draining from internal rollback tooling.
///
/// Called automatically by `install.sh --rollback-to-clickhouse` over loopback while `nano-api`
/// is still running so any active drainer stops before ClickHouse/Vector containers are recreated
/// and `storage_migration_jobs` does not remain stuck in `running` on a rolled-back install.
#[utoipa::path(
    post,
    path = "/api/internal/storage-migration/pause",
    tag = "settings",
    params(
        ("X-Nano-Internal-Token" = String, Header, description = "Shared internal control token matching NANO_INTERNAL_CONTROL_TOKEN")
    ),
    request_body = PauseStorageMigrationRequest,
    responses(
        (status = 200, description = "Running storage migration jobs paused for the deployment tenant (idempotent no-op when none are running)", body = InternalPauseStorageMigrationResponse),
        (status = 400, description = "Invalid pause parameters", body = ErrorResponse),
        (status = 401, description = "Missing or invalid X-Nano-Internal-Token header"),
        (status = 404, description = "Internal storage migration trigger is not configured (NANO_INTERNAL_CONTROL_TOKEN unset)"),
        (status = 500, description = "Database error", body = ErrorResponse),
    )
)]
pub async fn pause_migration_internal(
    State(state): State<AppState>,
    client: Option<Extension<ClientContext>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let presented = headers
        .get(INTERNAL_CONTROL_TOKEN_HEADER)
        .and_then(|value| value.to_str().ok());
    let configured = resolve_internal_control_token();
    let store = PgStorageMigrationStore::new(state.pool.clone());
    let resp = match pause_internal_with_store(&store, presented, configured.as_deref(), &body).await
    {
        Ok(resp) => resp,
        Err(err_response) => return err_response,
    };

    for table in &resp.paused_tables {
        stop_background_drainer_task(&resp.tenant_id, table);
    }

    if !resp.paused_job_ids.is_empty() {
        let client = client.map(|Extension(c)| c).unwrap_or_default();
        for (job_id, table) in resp.paused_job_ids.iter().zip(resp.paused_tables.iter()) {
            let event = AuditEvent::builder(AuditSource::Settings, STORAGE_MIGRATION_PAUSED)
                .actor(None, Some("system:cutover-rollback".to_string()))
                .resource("storage_migration", Some(*job_id), None)
                .client_context(&client)
                .details(json!({
                    "actor": "system:cutover-rollback",
                    "trigger": "internal_rollback",
                    "tenant_id": resp.tenant_id,
                    "source_table": table,
                }))
                .build();
            state.emit_audit(event);
        }
    }

    Json(resp).into_response()
}

/// Sub-document registering all `/api/admin/storage-migration/*` and
/// `/api/internal/storage-migration/{start,pause}` OpenAPI operations.
#[derive(OpenApi)]
#[openapi(
    paths(
        get_migration_status,
        start_migration,
        pause_migration,
        prioritize_migration_range,
        update_migration_throttle,
        dismiss_migration_banner,
        start_migration_internal,
        pause_migration_internal,
    ),
    components(schemas(
        StartStorageMigrationRequest,
        PauseStorageMigrationRequest,
        InternalPauseStorageMigrationResponse,
        PrioritizeMigrationRangeRequest,
        UpdateMigrationThrottleRequest,
        DismissStorageMigrationRequest,
        StorageMigrationStatusResponse,
        MigrationStatus,
        DailyParityRecord,
    ))
)]
pub struct StorageMigrationApiDoc;

// =============================================================================
// Handler RBAC, Tenant Isolation & OpenAPI Unit Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_migration::InMemoryStorageMigrationStore;
    use chrono::TimeZone;
    use nanosiem_core::auth::TokenClaims;

    fn auth_for(roles: &[&str], perms: &[&str]) -> AuthContext {
        AuthContext::from_jwt(TokenClaims {
            sid: Some(Uuid::now_v7()),
            iss: "nanosiem".to_string(),
            aud: "nanosiem".to_string(),
            sub: Uuid::now_v7(),
            roles: roles.iter().map(|s| (*s).to_string()).collect(),
            permissions: perms.iter().map(|s| (*s).to_string()).collect(),
            exp: i64::MAX,
            iat: 0,
            jti: Uuid::now_v7(),
            purpose: "access".to_string(),
        })
    }

    #[tokio::test]
    async fn rbac_gates_admin_vs_analyst_vs_unprivileged_callers() {
        let store = InMemoryStorageMigrationStore::new();
        let unprivileged = auth_for(&["guest"], &[]);
        let analyst = auth_for(&["analyst"], &[permissions::SEARCH_VIEW, permissions::SEARCH_EXECUTE]);
        let admin = auth_for(&["admin"], &[permissions::SETTINGS_SYSTEM, permissions::SEARCH_VIEW]);

        // Unprivileged cannot even read status
        assert!(matches!(
            status_with_store(&store, &unprivileged, StorageMigrationStatusQuery::default()).await,
            Err(ApiError::Forbidden(_))
        ));

        // Analyst can read idle status cleanly (200 idle)
        let idle = status_with_store(&store, &analyst, StorageMigrationStatusQuery::default())
            .await
            .unwrap();
        assert_eq!(idle.status, MigrationStatus::Idle);
        assert!(!idle.can_admin);

        // Analyst CANNOT start, pause, or throttle
        assert!(matches!(
            start_with_store(&store, &analyst, StartStorageMigrationRequest::default()).await,
            Err(ApiError::Forbidden(_))
        ));
        assert!(matches!(
            pause_with_store(&store, &analyst, PauseStorageMigrationRequest::default()).await,
            Err(ApiError::Forbidden(_))
        ));
        assert!(matches!(
            throttle_with_store(
                &store,
                &analyst,
                UpdateMigrationThrottleRequest {
                    source_table: None,
                    max_eps: 500,
                    max_mb_per_sec: 10,
                }
            )
            .await,
            Err(ApiError::Forbidden(_))
        ));

        // Admin starts migration
        let cutover = Utc.with_ymd_and_hms(2026, 11, 10, 0, 0, 0).unwrap();
        let floor = Utc.with_ymd_and_hms(2026, 10, 10, 0, 0, 0).unwrap();
        let started = start_with_store(
            &store,
            &admin,
            StartStorageMigrationRequest {
                source_table: Some("ocsf_logs".to_string()),
                cutover_ts: Some(cutover),
                retention_floor_ts: Some(floor),
                total_estimated_rows: Some(100_000),
                max_eps: Some(3_000),
                max_mb_per_sec: Some(25),
            },
        )
        .await
        .unwrap();
        assert_eq!(started.status, MigrationStatus::Running);
        assert!(started.can_admin);
        assert_eq!(started.max_eps, 3_000);
        assert_eq!(started.max_mb_per_sec, 25);

        // Analyst CAN prioritize their searched window
        let prio_from = Utc.with_ymd_and_hms(2026, 10, 20, 0, 0, 0).unwrap();
        let prio_to = Utc.with_ymd_and_hms(2026, 10, 22, 0, 0, 0).unwrap();
        let prio = prioritize_with_store(
            &store,
            &analyst,
            PrioritizeMigrationRangeRequest {
                source_table: None,
                priority_from_ts: prio_from,
                priority_to_ts: prio_to,
            },
        )
        .await
        .unwrap();
        assert!(prio.priority_active);
        assert_eq!(prio.priority_from_ts, Some(prio_from));
        assert_eq!(prio.priority_to_ts, Some(prio_to));

        // Admin CAN live-adjust throttle & pause
        let throttled = throttle_with_store(
            &store,
            &admin,
            UpdateMigrationThrottleRequest {
                source_table: None,
                max_eps: 1_500,
                max_mb_per_sec: 12,
            },
        )
        .await
        .unwrap();
        assert_eq!(throttled.max_eps, 1_500);
        assert_eq!(throttled.max_mb_per_sec, 12);

        let paused = pause_with_store(&store, &admin, PauseStorageMigrationRequest::default())
            .await
            .unwrap();
        assert_eq!(paused.status, MigrationStatus::Paused);
    }

    #[tokio::test]
    async fn deployment_tenant_gate_live_drainer_status_and_input_validation_are_enforced() {
        let store = InMemoryStorageMigrationStore::new();
        let deployment_admin = auth_for(&["admin"], &[permissions::SETTINGS_SYSTEM, permissions::SEARCH_VIEW]);
        let tenant_a_admin = auth_for(&["tenant:acme", "admin"], &[permissions::SETTINGS_SYSTEM, permissions::SEARCH_VIEW]);
        let tenant_b_admin = auth_for(&["tenant:globex", "admin"], &[permissions::SETTINGS_SYSTEM, permissions::SEARCH_VIEW]);
        let ts = Utc.with_ymd_and_hms(2026, 11, 1, 0, 0, 0).unwrap();

        // P0: Non-deployment tenants MUST be rejected with 403 Forbidden on ALL endpoints
        // so they can never import or control cluster-wide historical ClickHouse logs.
        for foreign in [&tenant_a_admin, &tenant_b_admin] {
            assert!(matches!(
                status_with_store(&store, foreign, StorageMigrationStatusQuery::default()).await,
                Err(ApiError::Forbidden(_))
            ));
            assert!(matches!(
                start_with_store(&store, foreign, StartStorageMigrationRequest::default()).await,
                Err(ApiError::Forbidden(_))
            ));
            assert!(matches!(
                pause_with_store(&store, foreign, PauseStorageMigrationRequest::default()).await,
                Err(ApiError::Forbidden(_))
            ));
            assert!(matches!(
                prioritize_with_store(
                    &store,
                    foreign,
                    PrioritizeMigrationRangeRequest {
                        source_table: None,
                        priority_from_ts: ts - Duration::hours(1),
                        priority_to_ts: ts,
                    }
                )
                .await,
                Err(ApiError::Forbidden(_))
            ));
            assert!(matches!(
                throttle_with_store(
                    &store,
                    foreign,
                    UpdateMigrationThrottleRequest {
                        source_table: None,
                        max_eps: 500,
                        max_mb_per_sec: 10,
                    }
                )
                .await,
                Err(ApiError::Forbidden(_))
            ));
        }

        // Deployment tenant starts migration cleanly
        let started = start_with_store(
            &store,
            &deployment_admin,
            StartStorageMigrationRequest::default(),
        )
        .await
        .unwrap();
        assert_eq!(started.status, MigrationStatus::Running);
        // P0: `drainer_running` MUST reflect live `active_drainer_handles()`, NOT `job.status == Running`!
        assert!(
            !started.drainer_running,
            "drainer_running must be false when no live worker handle is registered"
        );
        let status_without_handle = status_with_store(
            &store,
            &deployment_admin,
            StorageMigrationStatusQuery::default(),
        )
        .await
        .unwrap();
        assert_eq!(status_without_handle.status, MigrationStatus::Running);
        assert!(!status_without_handle.drainer_running);

        // Register a live handle in `active_drainer_handles()` -> status reports `drainer_running = true`!
        let live_handle = tokio::spawn(std::future::pending::<()>());
        {
            let mut guard = crate::storage_migration::active_drainer_handles()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.insert(
                (started.tenant_id.clone(), started.source_table.clone()),
                live_handle,
            );
        }
        let status_with_handle = status_with_store(
            &store,
            &deployment_admin,
            StorageMigrationStatusQuery::default(),
        )
        .await
        .unwrap();
        assert!(status_with_handle.drainer_running);
        stop_background_drainer_task(&started.tenant_id, &started.source_table);
        let status_after_stop = status_with_store(
            &store,
            &deployment_admin,
            StorageMigrationStatusQuery::default(),
        )
        .await
        .unwrap();
        assert!(!status_after_stop.drainer_running);

        // Reject arbitrary source_table names
        assert!(matches!(
            start_with_store(
                &store,
                &deployment_admin,
                StartStorageMigrationRequest {
                    source_table: Some("system.users".to_string()),
                    ..Default::default()
                }
            )
            .await,
            Err(ApiError::BadRequest(_))
        ));

        // Reject reversed priority range
        assert!(matches!(
            prioritize_with_store(
                &store,
                &deployment_admin,
                PrioritizeMigrationRangeRequest {
                    source_table: None,
                    priority_from_ts: ts,
                    priority_to_ts: ts,
                }
            )
            .await,
            Err(ApiError::BadRequest(_))
        ));
    }

    #[test]
    fn internal_start_auth_enforces_fail_closed_404_and_constant_time_401() {
        // Unconfigured / blank token disables the endpoint (404 fail-closed).
        assert_eq!(
            authorize_internal_start(Some("any-token"), None),
            Err(StatusCode::NOT_FOUND)
        );
        assert_eq!(
            authorize_internal_start(None, None),
            Err(StatusCode::NOT_FOUND)
        );
        assert_eq!(
            authorize_internal_start(Some("any-token"), Some("")),
            Err(StatusCode::NOT_FOUND)
        );
        assert_eq!(
            authorize_internal_start(Some("any-token"), Some("   ")),
            Err(StatusCode::NOT_FOUND)
        );

        // Configured token: missing / blank / wrong / prefixed headers -> 401.
        let token = Some("s3cr3t-control-token");
        assert_eq!(
            authorize_internal_start(None, token),
            Err(StatusCode::UNAUTHORIZED)
        );
        assert_eq!(
            authorize_internal_start(Some(""), token),
            Err(StatusCode::UNAUTHORIZED)
        );
        assert_eq!(
            authorize_internal_start(Some("   "), token),
            Err(StatusCode::UNAUTHORIZED)
        );
        assert_eq!(
            authorize_internal_start(Some("Bearer s3cr3t-control-token"), token),
            Err(StatusCode::UNAUTHORIZED)
        );
        assert_eq!(
            authorize_internal_start(Some("s3cr3t-control-tokeX"), token),
            Err(StatusCode::UNAUTHORIZED)
        );
        assert_eq!(
            authorize_internal_start(Some("s3cr3t-control"), token),
            Err(StatusCode::UNAUTHORIZED)
        );

        // Exact match (and whitespace-trimmed match) -> Ok.
        assert_eq!(
            authorize_internal_start(Some("s3cr3t-control-token"), token),
            Ok(())
        );
        assert_eq!(
            authorize_internal_start(Some("  s3cr3t-control-token  "), token),
            Ok(())
        );

        // Constant-time equality checks.
        assert!(constant_time_eq(b"abcdef012345", b"abcdef012345"));
        assert!(!constant_time_eq(b"abcdef012345", b"abcdef012346"));
        assert!(!constant_time_eq(b"abcdef012345", b"abcdef01234"));
    }

    #[tokio::test]
    async fn internal_start_authenticates_before_parsing_and_starts_deployment_job() {
        let store = InMemoryStorageMigrationStore::new();
        let bad_json = b"{not-valid-json";

        // 404 when unconfigured — even with malformed JSON body (auth runs first).
        let err_404 = start_internal_with_store(&store, Some("tok"), None, bad_json)
            .await
            .unwrap_err();
        assert_eq!(err_404.status(), StatusCode::NOT_FOUND);

        // 401 when missing or wrong token — even with malformed JSON body (auth runs first).
        let err_401_missing = start_internal_with_store(&store, None, Some("secret-tok"), bad_json)
            .await
            .unwrap_err();
        assert_eq!(err_401_missing.status(), StatusCode::UNAUTHORIZED);

        let err_401_wrong =
            start_internal_with_store(&store, Some("secret-toX"), Some("secret-tok"), bad_json)
                .await
                .unwrap_err();
        assert_eq!(err_401_wrong.status(), StatusCode::UNAUTHORIZED);

        // 400 when authorized with malformed JSON or disallowed source_table.
        let err_400_json =
            start_internal_with_store(&store, Some("secret-tok"), Some("secret-tok"), bad_json)
                .await
                .unwrap_err();
        assert_eq!(err_400_json.status(), StatusCode::BAD_REQUEST);

        let err_400_table = start_internal_with_store(
            &store,
            Some("secret-tok"),
            Some("secret-tok"),
            br#"{"source_table":"system.users"}"#,
        )
        .await
        .unwrap_err();
        assert_eq!(err_400_table.status(), StatusCode::BAD_REQUEST);

        // Valid authorized start with full cutover metadata starts the deployment tenant job.
        let cutover = Utc.with_ymd_and_hms(2026, 12, 3, 16, 59, 15).unwrap();
        let floor = Utc.with_ymd_and_hms(2026, 11, 1, 0, 0, 0).unwrap();
        let payload = serde_json::to_vec(&json!({
            "source_table": "ocsf_logs",
            "cutover_ts": cutover,
            "retention_floor_ts": floor,
            "total_estimated_rows": 42_500
        }))
        .unwrap();
        let started =
            start_internal_with_store(&store, Some("secret-tok"), Some("secret-tok"), &payload)
                .await
                .unwrap();
        assert_eq!(started.status, MigrationStatus::Running);
        assert_eq!(started.tenant_id, resolve_deployment_tenant_id());
        assert_eq!(started.source_table, "ocsf_logs");
        assert_eq!(started.cutover_ts, Some(cutover));
        assert_eq!(started.retention_floor_ts, Some(floor));
        assert_eq!(started.total_estimated_rows, 42_500);

        // Empty body is also accepted with defaults (idempotent start/resume).
        let resumed =
            start_internal_with_store(&store, Some("secret-tok"), Some("secret-tok"), b"")
                .await
                .unwrap();
        assert_eq!(resumed.status, MigrationStatus::Running);
        assert_eq!(resumed.job_id, started.job_id);
        assert_eq!(resumed.cutover_ts, Some(cutover));

        // Internal rollback pause enforces 404/401 before JSON parsing, then pauses the running job.
        assert_eq!(
            pause_internal_with_store(&store, Some("tok"), None, bad_json)
                .await
                .unwrap_err()
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            pause_internal_with_store(&store, Some("wrong"), Some("secret-tok"), bad_json)
                .await
                .unwrap_err()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let paused = pause_internal_with_store(&store, Some("secret-tok"), Some("secret-tok"), b"")
            .await
            .unwrap();
        assert_eq!(paused.paused_tables, vec!["ocsf_logs".to_string()]);
        assert_eq!(paused.paused_job_ids, vec![started.job_id.unwrap()]);
        // Idempotent second pause when no job is running.
        let paused_again =
            pause_internal_with_store(&store, Some("secret-tok"), Some("secret-tok"), b"")
                .await
                .unwrap();
        assert!(paused_again.paused_tables.is_empty());

        // Simulate prior cutover completed & verified, followed by rollback + new CH ingest + re-cutover.
        store
            .mark_completed(
                started.job_id.unwrap(),
                crate::storage_migration::DecommissionMark {
                    decommission_verified: true,
                    decommission_reclaim_bytes: 1_024,
                },
            )
            .await
            .unwrap();

        // Same cutover_ts stays completed (idempotent retry does not reopen verified backfill).
        let same_retry =
            start_internal_with_store(&store, Some("secret-tok"), Some("secret-tok"), &payload)
                .await
                .unwrap();
        assert_eq!(same_retry.status, MigrationStatus::Completed);
        assert!(same_retry.decommission_verified);

        // Strictly newer cutover_ts advances the window and re-arms the backfill so events
        // ingested into ClickHouse during rollback (T1..T2) are never skipped.
        let cutover_t2 = Utc.with_ymd_and_hms(2026, 12, 4, 10, 0, 0).unwrap();
        let payload_t2 = serde_json::to_vec(&json!({
            "source_table": "ocsf_logs",
            "cutover_ts": cutover_t2,
            "retention_floor_ts": floor,
            "total_estimated_rows": 55_000
        }))
        .unwrap();
        let rearmed =
            start_internal_with_store(&store, Some("secret-tok"), Some("secret-tok"), &payload_t2)
                .await
                .unwrap();
        assert_eq!(rearmed.status, MigrationStatus::Running);
        assert!(!rearmed.decommission_verified);
        assert_eq!(rearmed.cutover_ts, Some(cutover_t2));
        assert_eq!(rearmed.min_ts_migrated, Some(cutover_t2));
        assert_eq!(rearmed.total_estimated_rows, 55_000);
    }

    #[test]
    fn storage_migration_openapi_doc_registers_all_routes_with_descriptions() {
        let spec = serde_json::to_value(StorageMigrationApiDoc::openapi()).unwrap();
        let paths = spec["paths"].as_object().expect("paths object");
        for expected in [
            "/api/admin/storage-migration/status",
            "/api/admin/storage-migration/start",
            "/api/admin/storage-migration/pause",
            "/api/admin/storage-migration/prioritize",
            "/api/admin/storage-migration/throttle",
            "/api/admin/storage-migration/dismiss",
            "/api/internal/storage-migration/start",
            "/api/internal/storage-migration/pause",
        ] {
            let item = paths
                .get(expected)
                .unwrap_or_else(|| panic!("missing OpenAPI path {expected}"));
            for (method, op) in item.as_object().unwrap() {
                let responses = op["responses"].as_object().unwrap();
                assert!(!responses.is_empty(), "{method} {expected} has no responses");
                for (code, resp) in responses {
                    let desc = resp["description"].as_str().unwrap_or("");
                    assert!(
                        !desc.trim().is_empty(),
                        "{method} {expected} {code} missing OpenAPI 3.1 description"
                    );
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // POST /api/admin/storage-migration/dismiss (persistent decommission banner)
    // -------------------------------------------------------------------------

    fn dismiss_admin() -> AuthContext {
        auth_for(&["admin"], &[permissions::SETTINGS_SYSTEM, permissions::SEARCH_VIEW])
    }

    fn dismiss_req(table: Option<&str>) -> DismissStorageMigrationRequest {
        DismissStorageMigrationRequest {
            source_table: table.map(str::to_string),
        }
    }

    async fn started_job(
        store: &InMemoryStorageMigrationStore,
        cutover: DateTime<Utc>,
    ) -> StorageMigrationStatusResponse {
        start_with_store(
            store,
            &dismiss_admin(),
            StartStorageMigrationRequest {
                source_table: Some("ocsf_logs".to_string()),
                cutover_ts: Some(cutover),
                retention_floor_ts: Some(cutover - Duration::days(30)),
                total_estimated_rows: Some(1_000),
                ..Default::default()
            },
        )
        .await
        .unwrap()
    }

    async fn complete_verified(store: &InMemoryStorageMigrationStore, job_id: Uuid) {
        store
            .mark_completed(
                job_id,
                crate::storage_migration::DecommissionMark {
                    decommission_verified: true,
                    decommission_reclaim_bytes: 4_096,
                },
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn dismiss_requires_admin_permission() {
        let store = InMemoryStorageMigrationStore::new();
        let cutover = Utc.with_ymd_and_hms(2026, 11, 10, 0, 0, 0).unwrap();
        let started = started_job(&store, cutover).await;
        complete_verified(&store, started.job_id.unwrap()).await;

        for caller in [
            auth_for(&["guest"], &[]),
            auth_for(&["analyst"], &[permissions::SEARCH_VIEW, permissions::SEARCH_EXECUTE]),
            auth_for(&["viewer"], &[permissions::SETTINGS_VIEW]),
        ] {
            assert!(matches!(
                dismiss_with_store(&store, &caller, dismiss_req(None)).await,
                Err(ApiError::Forbidden(_))
            ));
        }
        // Nothing was persisted by the rejected callers.
        let status = status_with_store(&store, &dismiss_admin(), StorageMigrationStatusQuery::default())
            .await
            .unwrap();
        assert!(!status.decommission_dismissed);

        // Each admin permission alias is accepted.
        for perm in [
            permissions::SETTINGS_SYSTEM,
            permissions::SETTINGS_RETENTION,
            PERM_SETTINGS_EDIT,
        ] {
            let resp = dismiss_with_store(&store, &auth_for(&["admin"], &[perm]), dismiss_req(None))
                .await
                .unwrap();
            assert!(resp.decommission_dismissed, "{perm} must be able to dismiss");
        }
    }

    #[tokio::test]
    async fn dismiss_with_no_job_returns_idempotent_idle() {
        let store = InMemoryStorageMigrationStore::new();
        for req in [dismiss_req(None), dismiss_req(Some("ocsf_logs")), dismiss_req(Some("logs"))] {
            let resp = dismiss_with_store(&store, &dismiss_admin(), req).await.unwrap();
            assert_eq!(resp.status, MigrationStatus::Idle);
            assert!(resp.job_id.is_none());
            assert!(!resp.decommission_dismissed);
        }
        assert!(matches!(
            dismiss_with_store(&store, &dismiss_admin(), dismiss_req(Some("events"))).await,
            Err(ApiError::BadRequest(_))
        ));
    }

    #[tokio::test]
    async fn dismiss_conflicts_while_migration_is_not_completed_and_verified() {
        let store = InMemoryStorageMigrationStore::new();
        let cutover = Utc.with_ymd_and_hms(2026, 11, 10, 0, 0, 0).unwrap();
        let started = started_job(&store, cutover).await;
        let job_id = started.job_id.unwrap();

        // Running
        assert!(matches!(
            dismiss_with_store(&store, &dismiss_admin(), dismiss_req(Some("ocsf_logs"))).await,
            Err(ApiError::Conflict(_))
        ));
        // Paused
        store.set_status(job_id, MigrationStatus::Paused, None).await.unwrap();
        assert!(matches!(
            dismiss_with_store(&store, &dismiss_admin(), dismiss_req(None)).await,
            Err(ApiError::Conflict(_))
        ));
        // Completed but parity NOT verified
        store
            .mark_completed(
                job_id,
                crate::storage_migration::DecommissionMark {
                    decommission_verified: false,
                    decommission_reclaim_bytes: 0,
                },
            )
            .await
            .unwrap();
        assert!(matches!(
            dismiss_with_store(&store, &dismiss_admin(), dismiss_req(None)).await,
            Err(ApiError::Conflict(_))
        ));
        let status = status_with_store(&store, &dismiss_admin(), StorageMigrationStatusQuery::default())
            .await
            .unwrap();
        assert!(!status.decommission_dismissed);
    }

    #[tokio::test]
    async fn dismiss_persists_is_idempotent_and_survives_start_retries() {
        let store = InMemoryStorageMigrationStore::new();
        let cutover = Utc.with_ymd_and_hms(2026, 11, 10, 0, 0, 0).unwrap();
        let started = started_job(&store, cutover).await;
        let job_id = started.job_id.unwrap();
        assert!(!started.decommission_dismissed);
        complete_verified(&store, job_id).await;

        // Omitted source_table resolves the latest job.
        let dismissed = dismiss_with_store(&store, &dismiss_admin(), dismiss_req(None))
            .await
            .unwrap();
        assert_eq!(dismissed.job_id, Some(job_id));
        assert_eq!(dismissed.status, MigrationStatus::Completed);
        assert!(dismissed.decommission_verified);
        assert!(dismissed.decommission_dismissed);
        let first_at = store
            .get_job("default", "ocsf_logs")
            .await
            .unwrap()
            .unwrap()
            .decommission_dismissed_at
            .expect("dismissal timestamp persisted");

        // Repeat dismissal (explicit table) is a 200 no-op keeping the first timestamp.
        let again = dismiss_with_store(&store, &dismiss_admin(), dismiss_req(Some("ocsf_logs")))
            .await
            .unwrap();
        assert!(again.decommission_dismissed);
        let job = store.get_job("default", "ocsf_logs").await.unwrap().unwrap();
        assert_eq!(job.decommission_dismissed_at, Some(first_at));

        // Every viewer (analyst included) sees it dismissed via GET /status.
        let analyst = auth_for(&["analyst"], &[permissions::SEARCH_VIEW]);
        let seen = status_with_store(&store, &analyst, StorageMigrationStatusQuery::default())
            .await
            .unwrap();
        assert!(seen.decommission_dismissed);

        // Idempotent admin start retry and internal same-cutover retry keep it dismissed.
        let retry = started_job(&store, cutover).await;
        assert_eq!(retry.status, MigrationStatus::Completed);
        assert!(retry.decommission_dismissed);
        let payload = serde_json::to_vec(&json!({
            "source_table": "ocsf_logs",
            "cutover_ts": cutover,
            "retention_floor_ts": cutover - Duration::days(30),
        }))
        .unwrap();
        let internal_retry = start_internal_with_store(&store, Some("t"), Some("t"), &payload)
            .await
            .unwrap();
        assert_eq!(internal_retry.status, MigrationStatus::Completed);
        assert!(internal_retry.decommission_dismissed);
        let empty_retry = start_internal_with_store(&store, Some("t"), Some("t"), b"")
            .await
            .unwrap();
        assert!(empty_retry.decommission_dismissed);
    }

    #[tokio::test]
    async fn newer_cutover_rearm_clears_dismissal_so_the_banner_returns() {
        let store = InMemoryStorageMigrationStore::new();
        let t1 = Utc.with_ymd_and_hms(2026, 11, 10, 0, 0, 0).unwrap();
        let started = started_job(&store, t1).await;
        let job_id = started.job_id.unwrap();
        complete_verified(&store, job_id).await;
        dismiss_with_store(&store, &dismiss_admin(), dismiss_req(None))
            .await
            .unwrap();

        // An OLDER cutover from the internal tooling does not re-arm or clear it.
        let older = serde_json::to_vec(&json!({
            "source_table": "ocsf_logs",
            "cutover_ts": t1 - Duration::days(1),
        }))
        .unwrap();
        let resp = start_internal_with_store(&store, Some("t"), Some("t"), &older)
            .await
            .unwrap();
        assert!(resp.decommission_dismissed);

        // A strictly newer cutover re-arms the window and clears the dismissal.
        let t2 = t1 + Duration::days(3);
        let newer = serde_json::to_vec(&json!({
            "source_table": "ocsf_logs",
            "cutover_ts": t2,
        }))
        .unwrap();
        let rearmed = start_internal_with_store(&store, Some("t"), Some("t"), &newer)
            .await
            .unwrap();
        assert_eq!(rearmed.status, MigrationStatus::Running);
        assert!(!rearmed.decommission_verified);
        assert!(!rearmed.decommission_dismissed);

        // Once that new window completes + verifies, the banner can be dismissed again.
        complete_verified(&store, job_id).await;
        let redismissed = dismiss_with_store(&store, &dismiss_admin(), dismiss_req(None))
            .await
            .unwrap();
        assert!(redismissed.decommission_dismissed);
    }

    #[test]
    fn status_response_decommission_dismissed_defaults_false_when_absent() {
        // Older API payloads (pre-dismissal field) still deserialize.
        let mut v = serde_json::to_value(StorageMigrationStatusResponse::idle(
            "default".to_string(),
            "ocsf_logs".to_string(),
            false,
        ))
        .unwrap();
        assert_eq!(v["decommission_dismissed"], json!(false));
        v.as_object_mut().unwrap().remove("decommission_dismissed");
        let parsed: StorageMigrationStatusResponse = serde_json::from_value(v).unwrap();
        assert!(!parsed.decommission_dismissed);

        let req: DismissStorageMigrationRequest = serde_json::from_str("{}").unwrap();
        assert!(req.source_table.is_none());
    }

    #[test]
    fn dismiss_openapi_operation_documents_conflict_and_admin_gate() {
        let spec = serde_json::to_value(StorageMigrationApiDoc::openapi()).unwrap();
        let op = &spec["paths"]["/api/admin/storage-migration/dismiss"]["post"];
        assert!(op.is_object(), "dismiss must be a POST operation");
        for code in ["200", "403", "409"] {
            assert!(op["responses"][code].is_object(), "dismiss must document {code}");
        }
        assert!(spec["components"]["schemas"]["DismissStorageMigrationRequest"].is_object());
        assert_eq!(
            STORAGE_MIGRATION_DECOMMISSION_DISMISSED,
            "storage_migration_decommission_dismissed"
        );
    }
}
