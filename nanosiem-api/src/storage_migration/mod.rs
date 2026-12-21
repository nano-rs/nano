// SPDX-License-Identifier: AGPL-3.0-or-later

//! Zero-downtime ClickHouse -> `nanostore` background sync drainer (`NAN-6095`).
//!
//! Provides:
//! - Checkpointed PostgreSQL job & per-day parity state (`repository`)
//! - Newest-first, priority-range-aware, self-throttling, disk-pressure-yielding
//!   background drainer (`drainer`)
//! - Backfill-safe `nanostore` `/ingest` replay (`X-Nano-Replay: true`,
//!   `X-Nano-Internal-Token`, `X-Nano-Ingest-Token`, deterministic
//!   `unmapped._nano_dedup_key`) matching `scripts/nano-ch-to-nanostore.py`
//! - Verified per-day parity decommission gate

pub mod drainer;
pub mod repository;

#[cfg(test)]
mod tests;

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::str::FromStr;
use std::sync::{Arc, Mutex, OnceLock};
use thiserror::Error;
use tokio::task::JoinHandle;
use utoipa::ToSchema;
use uuid::Uuid;

pub use drainer::{
    build_dedup_key, drainer_advisory_lock_key, is_background_drainer_lock_held,
    parse_timestamp_to_iso_and_ms, transform_clickhouse_row, transform_legacy_log_row,
    transform_ocsf_row, BackgroundSyncDrainer, ClickHouseExportSource, ClickHouseHttpConfig,
    DrainerAdvisoryLock, DrainerConfig, DrainerLockGuard, DrainerLockProvider, DualRateLimiter,
    HttpClickHouseSource, HttpNanostoreSink, NanostoreHealth, NanostoreHttpConfig,
    NanostoreReplaySink, PgDrainerLockProvider, ReplayBatch, ReplayIngestResult, SliceOutcome,
    SliceQuery, DEFAULT_PARITY_FLUSH_POLL_MS, DEFAULT_PARITY_FLUSH_WAIT_SECS,
    LEGACY_UNMAPPED_MAX_BYTES,
};
pub use repository::{InMemoryStorageMigrationStore, PgStorageMigrationStore, StorageMigrationStore};

/// Default source table for ClickHouse historical backfill.
pub const DEFAULT_SOURCE_TABLE: &str = "ocsf_logs";

/// Allowed source tables that may be drained from ClickHouse (read-only).
pub const ALLOWED_SOURCE_TABLES: &[&str] = &["ocsf_logs", "logs"];

/// Default events-per-second ceiling when starting a new migration job.
pub const DEFAULT_MAX_EPS: i32 = 2_000;

/// Default megabytes-per-second ceiling when starting a new migration job.
pub const DEFAULT_MAX_MB_PER_SEC: i32 = 20;

/// Upper safety bound on `max_eps` to keep background backfill non-disruptive.
pub const MAX_ALLOWED_EPS: i32 = 500_000;

/// Upper safety bound on `max_mb_per_sec` to keep background backfill non-disruptive.
pub const MAX_ALLOWED_MB_PER_SEC: i32 = 2_048;

/// Default retention lookback window (days) when `retention_floor_ts` is omitted.
pub const DEFAULT_RETENTION_DAYS: i64 = 365;

/// Errors returned by the storage migration repository and background drainer.
#[derive(Debug, Error)]
pub enum StorageMigrationError {
    #[error("invalid storage migration input: {0}")]
    InvalidInput(String),

    #[error("storage migration job not found: {0}")]
    NotFound(String),

    #[error("storage migration state conflict: {0}")]
    Conflict(String),

    #[error("storage migration database error: {0}")]
    Database(String),

    #[error("ClickHouse export source error: {0}")]
    ClickHouse(String),

    #[error("nanostore ingest sink error: {0}")]
    Nanostore(String),

    #[error("nanostore backpressure (HTTP {status}): {detail}")]
    Backpressure {
        status: u16,
        retry_after_secs: Option<u64>,
        detail: String,
    },
}

/// Lifecycle state of a ClickHouse -> `nanostore` background migration job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum MigrationStatus {
    Idle,
    Running,
    Paused,
    Completed,
    Failed,
}

impl MigrationStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Running => "running",
            Self::Paused => "paused",
            Self::Completed => "completed",
            Self::Failed => "failed",
        }
    }

    pub const fn is_active_backfill(self) -> bool {
        matches!(self, Self::Running | Self::Paused)
    }
}

impl FromStr for MigrationStatus {
    type Err = StorageMigrationError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "idle" => Ok(Self::Idle),
            "running" => Ok(Self::Running),
            "paused" => Ok(Self::Paused),
            "completed" => Ok(Self::Completed),
            "failed" => Ok(Self::Failed),
            other => Err(StorageMigrationError::Database(format!(
                "unknown storage_migration_jobs.status value: {other}"
            ))),
        }
    }
}

/// Persistent row from `storage_migration_jobs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct StorageMigrationJob {
    pub id: Uuid,
    pub tenant_id: String,
    pub source_table: String,
    pub status: MigrationStatus,
    pub cutover_ts: DateTime<Utc>,
    pub retention_floor_ts: DateTime<Utc>,
    pub min_ts_migrated: DateTime<Utc>,
    pub priority_from_ts: Option<DateTime<Utc>>,
    pub priority_to_ts: Option<DateTime<Utc>>,
    pub rows_migrated: i64,
    pub bytes_migrated: i64,
    pub total_estimated_rows: i64,
    pub max_eps: i32,
    pub max_mb_per_sec: i32,
    pub last_error: Option<String>,
    pub decommission_verified: bool,
    pub decommission_reclaim_bytes: i64,
    /// When an admin dismissed the "safe to decommission ClickHouse" banner.
    /// Kept across idempotent start retries; cleared only when a newer cutover
    /// re-arms the job window.
    #[serde(default)]
    pub decommission_dismissed_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl StorageMigrationJob {
    /// Compute completion percentage (`0.0..=100.0`) and estimated remaining seconds.
    ///
    /// While not yet `Completed`, percentage is capped at `99.9` so the UI never
    /// signals 100% completion before the decommission parity gate passes.
    pub fn progress_metrics(&self, now: DateTime<Utc>) -> MigrationProgressMetrics {
        let priority_active = self.priority_from_ts.is_some() && self.priority_to_ts.is_some();

        if self.status == MigrationStatus::Completed {
            return MigrationProgressMetrics {
                percent_complete: 100.0,
                estimated_remaining_secs: Some(0),
                priority_active: false,
            };
        }

        let total_span_secs = (self.cutover_ts - self.retention_floor_ts).num_seconds();
        let migrated_span_secs = (self.cutover_ts - self.min_ts_migrated)
            .num_seconds()
            .max(0);

        let time_pct = if total_span_secs > 0 {
            ((migrated_span_secs as f64 / total_span_secs as f64) * 100.0).clamp(0.0, 99.9)
        } else {
            0.0
        };

        let percent_complete = if self.total_estimated_rows > 0 && self.rows_migrated > 0 {
            ((self.rows_migrated as f64 / self.total_estimated_rows as f64) * 100.0)
                .clamp(0.0, 99.9)
        } else {
            time_pct
        };

        let elapsed_secs = (now - self.created_at).num_seconds().max(0) as f64;
        let estimated_remaining_secs = if self.total_estimated_rows > 0
            && self.rows_migrated < self.total_estimated_rows
            && self.max_eps > 0
        {
            let remaining_rows = (self.total_estimated_rows - self.rows_migrated) as f64;
            let effective_eps = if self.rows_migrated > 0 && elapsed_secs >= 1.0 {
                (self.rows_migrated as f64 / elapsed_secs)
                    .min(self.max_eps as f64)
                    .max(1.0)
            } else {
                self.max_eps as f64
            };
            Some((remaining_rows / effective_eps).ceil() as u64)
        } else if total_span_secs > 0
            && migrated_span_secs > 0
            && self.min_ts_migrated > self.retention_floor_ts
            && elapsed_secs >= 1.0
        {
            let remaining_span_secs = (self.min_ts_migrated - self.retention_floor_ts)
                .num_seconds()
                .max(0) as f64;
            let rate_span_per_wall_sec = migrated_span_secs as f64 / elapsed_secs;
            if rate_span_per_wall_sec > 0.0 {
                Some((remaining_span_secs / rate_span_per_wall_sec).ceil() as u64)
            } else {
                None
            }
        } else {
            None
        };

        MigrationProgressMetrics {
            percent_complete: (percent_complete * 10.0).round() / 10.0,
            estimated_remaining_secs,
            priority_active,
        }
    }
}

/// Derived progress metrics exposed to the Search UX banner and admin status API.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct MigrationProgressMetrics {
    pub percent_complete: f64,
    pub estimated_remaining_secs: Option<u64>,
    pub priority_active: bool,
}

/// Persistent row from `storage_migration_daily_parity`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DailyParityRecord {
    pub job_id: Uuid,
    pub day_utc: NaiveDate,
    pub clickhouse_rows: i64,
    pub nanostore_rows: i64,
    pub verified: bool,
    pub verified_at: Option<DateTime<Utc>>,
}

/// Input parameters for creating or resuming a migration job.
#[derive(Debug, Clone)]
pub struct StartMigrationParams {
    pub tenant_id: String,
    pub source_table: String,
    pub cutover_ts: DateTime<Utc>,
    pub retention_floor_ts: DateTime<Utc>,
    pub total_estimated_rows: i64,
    /// Optional override on resume; defaults to `DEFAULT_MAX_EPS` on initial insert.
    pub max_eps: Option<i32>,
    /// Optional override on resume; defaults to `DEFAULT_MAX_MB_PER_SEC` on initial insert.
    pub max_mb_per_sec: Option<i32>,
}

/// Atomic progress update applied after one drained slice commits to `nanostore`.
#[derive(Debug, Clone, Default)]
pub struct SliceProgressUpdate {
    /// When `Some(ts)`, sets `min_ts_migrated = LEAST(min_ts_migrated, ts)`.
    pub new_min_ts_migrated: Option<DateTime<Utc>>,
    /// Clears `priority_from_ts` and `priority_to_ts` once the priority window completes.
    pub clear_priority: bool,
    /// Shrinks `priority_to_ts` newest-first as slices inside the priority window complete.
    pub update_priority_to_ts: Option<DateTime<Utc>>,
    pub rows_delta: i64,
    pub bytes_delta: i64,
}

/// Final decommission verification metadata recorded when the migration finishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecommissionMark {
    pub decommission_verified: bool,
    pub decommission_reclaim_bytes: i64,
}

/// Validate a ClickHouse SQL identifier (database or table name).
pub fn validate_sql_ident(value: &str, label: &str) -> Result<String, StorageMigrationError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(StorageMigrationError::InvalidInput(format!(
            "invalid SQL identifier for {label}: {value:?}"
        )));
    }
    let bytes = trimmed.as_bytes();
    let first_ok = bytes[0].is_ascii_alphabetic() || bytes[0] == b'_';
    let rest_ok = bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_');
    if !first_ok || !rest_ok {
        return Err(StorageMigrationError::InvalidInput(format!(
            "invalid SQL identifier for {label}: {value:?}"
        )));
    }
    Ok(trimmed.to_string())
}

/// Validate a ClickHouse source table against the read-only export allowlist.
pub fn validate_source_table(raw: Option<&str>) -> Result<String, StorageMigrationError> {
    let table = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_SOURCE_TABLE);
    if !ALLOWED_SOURCE_TABLES.contains(&table) {
        return Err(StorageMigrationError::InvalidInput(format!(
            "unsupported source_table {table:?}; allowed tables: {}",
            ALLOWED_SOURCE_TABLES.join(", ")
        )));
    }
    Ok(table.to_string())
}

/// Validate throttle limits (`max_eps` and `max_mb_per_sec`).
pub fn validate_throttle_limits(
    max_eps: i32,
    max_mb_per_sec: i32,
) -> Result<(i32, i32), StorageMigrationError> {
    if !(1..=MAX_ALLOWED_EPS).contains(&max_eps) {
        return Err(StorageMigrationError::InvalidInput(format!(
            "max_eps must be between 1 and {MAX_ALLOWED_EPS}, got {max_eps}"
        )));
    }
    if !(1..=MAX_ALLOWED_MB_PER_SEC).contains(&max_mb_per_sec) {
        return Err(StorageMigrationError::InvalidInput(format!(
            "max_mb_per_sec must be between 1 and {MAX_ALLOWED_MB_PER_SEC}, got {max_mb_per_sec}"
        )));
    }
    Ok((max_eps, max_mb_per_sec))
}

/// Process-local registry tracking active background drainer loops keyed by
/// `(tenant_id, source_table)`. Enables `POST /start`, `POST /pause`, and
/// `GET /status` to drive and inspect live drainer tasks cleanly.
pub(crate) fn active_drainer_handles() -> &'static Mutex<HashMap<(String, String), JoinHandle<()>>>
{
    static HANDLES: OnceLock<Mutex<HashMap<(String, String), JoinHandle<()>>>> = OnceLock::new();
    HANDLES.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Returns `true` iff a live (non-finished) background drainer task is currently
/// registered in this process for `(tenant_id, source_table)`.
pub fn is_background_drainer_running(tenant_id: &str, source_table: &str) -> bool {
    let mut guard = match active_drainer_handles().lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    let key = (tenant_id.to_string(), source_table.to_string());
    match guard.get(&key) {
        Some(handle) if !handle.is_finished() => true,
        Some(_) => {
            guard.remove(&key);
            false
        }
        None => false,
    }
}

/// Outcome of attempting to start or attach to a background storage migration drainer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnsureDrainerOutcome {
    /// A new background drainer task was spawned in this process holding the PG advisory lock.
    Spawned,
    /// A live background drainer task is already running in this process.
    AlreadyRunningLocal,
    /// Another process (e.g. `nanosiem-api` or `nanosiem-jobs`) already holds the PG advisory lock.
    AlreadyRunningRemote,
    /// Drainer could not start (missing env config, HTTP client build error, or PG lock failure).
    Unavailable,
}

impl EnsureDrainerOutcome {
    /// Returns `true` if a live drainer is running locally or in another process.
    pub const fn is_running(self) -> bool {
        matches!(
            self,
            Self::Spawned | Self::AlreadyRunningLocal | Self::AlreadyRunningRemote
        )
    }
}

/// Returns `true` if a live background drainer is running either in this process or in
/// another process holding the PostgreSQL session advisory lock for `(tenant_id, source_table)`.
pub async fn is_background_drainer_running_cluster_wide(
    pool: &sqlx::PgPool,
    tenant_id: &str,
    source_table: &str,
) -> bool {
    if is_background_drainer_running(tenant_id, source_table) {
        return true;
    }
    is_background_drainer_lock_held(pool, tenant_id, source_table).await
}

/// Ensure a background drainer task is running for `(tenant_id, source_table)` when
/// ClickHouse and `nanostore` runtime endpoints are configured in the environment.
///
/// Acquires a session-scoped PostgreSQL advisory lock so `nanosiem-api` and `nanosiem-jobs`
/// never spawn concurrent duplicate drainers for the same `(tenant_id, source_table)`.
///
/// Returns `true` if a live drainer task is running (locally or on another process), or
/// `false` if runtime endpoints are unconfigured (job state is still persisted in PG).
pub async fn ensure_background_drainer_running(
    pool: sqlx::PgPool,
    tenant_id: String,
    source_table: String,
) -> bool {
    ensure_background_drainer_running_with_backend(pool, tenant_id, source_table, None).await
}

/// Variant of [`ensure_background_drainer_running`] attaching an optional in-process
/// [`nanosiem_search::NanoOcsfBackend`] for authoritative live daily-parity queries.
pub async fn ensure_background_drainer_running_with_backend(
    pool: sqlx::PgPool,
    tenant_id: String,
    source_table: String,
    nano_backend: Option<Arc<nanosiem_search::NanoOcsfBackend>>,
) -> bool {
    ensure_background_drainer_running_with_backend_outcome(pool, tenant_id, source_table, nano_backend)
        .await
        .is_running()
}

/// Detailed variant of [`ensure_background_drainer_running_with_backend`] distinguishing
/// newly spawned local drainers from already-running local/remote drainers.
pub async fn ensure_background_drainer_running_with_backend_outcome(
    pool: sqlx::PgPool,
    tenant_id: String,
    source_table: String,
    nano_backend: Option<Arc<nanosiem_search::NanoOcsfBackend>>,
) -> EnsureDrainerOutcome {
    if is_background_drainer_running(&tenant_id, &source_table) {
        return EnsureDrainerOutcome::AlreadyRunningLocal;
    }

    let ch_cfg = match ClickHouseHttpConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            tracing::warn!(
                tenant_id = %tenant_id,
                source_table = %source_table,
                error = %err,
                "Storage migration drainer not started: ClickHouse HTTP config unavailable"
            );
            return if is_background_drainer_lock_held(&pool, &tenant_id, &source_table).await {
                EnsureDrainerOutcome::AlreadyRunningRemote
            } else {
                EnsureDrainerOutcome::Unavailable
            };
        }
    };
    let ns_cfg = match NanostoreHttpConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            tracing::warn!(
                tenant_id = %tenant_id,
                source_table = %source_table,
                error = %err,
                "Storage migration drainer not started: nanostore HTTP config unavailable"
            );
            return if is_background_drainer_lock_held(&pool, &tenant_id, &source_table).await {
                EnsureDrainerOutcome::AlreadyRunningRemote
            } else {
                EnsureDrainerOutcome::Unavailable
            };
        }
    };

    let ch_source = match HttpClickHouseSource::new(ch_cfg.clone()) {
        Ok(src) => src,
        Err(err) => {
            tracing::warn!(
                tenant_id = %tenant_id,
                source_table = %source_table,
                error = %err,
                "Storage migration drainer not started: failed to build ClickHouse HTTP source"
            );
            return EnsureDrainerOutcome::Unavailable;
        }
    };

    let store = Arc::new(PgStorageMigrationStore::new(pool.clone()));
    let ns_sink = match HttpNanostoreSink::new(ns_cfg) {
        Ok(sink) => sink,
        Err(err) => {
            tracing::warn!(
                tenant_id = %tenant_id,
                source_table = %source_table,
                error = %err,
                "Storage migration drainer not started: failed to build nanostore HTTP sink"
            );
            return EnsureDrainerOutcome::Unavailable;
        }
    };
    let ns_sink = ns_sink
        .with_database(ch_cfg.database.clone())
        .with_store(store.clone(), source_table.clone())
        .with_nano_backend(nano_backend);

    // Acquire cross-process session advisory lock BEFORE spawning so `nanosiem-api` and
    // `nanosiem-jobs` never run dual drainers for the same `(tenant_id, source_table)`.
    let lock = match DrainerAdvisoryLock::try_acquire(&pool, &tenant_id, &source_table).await {
        Ok(Some(lock)) => lock,
        Ok(None) => {
            tracing::info!(
                tenant_id = %tenant_id,
                source_table = %source_table,
                lock_key = drainer_advisory_lock_key(&tenant_id, &source_table),
                "Storage migration drainer already owned by another process; skipping duplicate spawn"
            );
            return EnsureDrainerOutcome::AlreadyRunningRemote;
        }
        Err(err) => {
            tracing::warn!(
                tenant_id = %tenant_id,
                source_table = %source_table,
                error = %err,
                "Storage migration drainer not started: failed to acquire PostgreSQL advisory lock"
            );
            return EnsureDrainerOutcome::Unavailable;
        }
    };

    let key = (tenant_id.clone(), source_table.clone());
    let mut drainer_cfg = DrainerConfig::default();
    drainer_cfg.database = ch_cfg.database;
    let drainer = BackgroundSyncDrainer::new(
        store,
        Arc::new(ch_source),
        Arc::new(ns_sink),
        drainer_cfg,
    );

    let spawn_result = {
        let mut guard = match active_drainer_handles().lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if guard.get(&key).is_some_and(|existing| !existing.is_finished()) {
            Err(lock)
        } else {
            guard.remove(&key);
            let tenant_for_task = tenant_id.clone();
            let table_for_task = source_table.clone();
            let key_for_cleanup = key.clone();
            let handle = tokio::spawn(async move {
                drainer
                    .run_until_stopped_with_lock(
                        &tenant_for_task,
                        &table_for_task,
                        Some(Box::new(lock)),
                    )
                    .await;
                if let Some(my_id) = tokio::task::try_id() {
                    let mut handles = match active_drainer_handles().lock() {
                        Ok(g) => g,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    if handles
                        .get(&key_for_cleanup)
                        .is_some_and(|h| h.id() == my_id)
                    {
                        handles.remove(&key_for_cleanup);
                    }
                }
            });
            guard.insert(key, handle);
            Ok(())
        }
    };

    match spawn_result {
        Ok(()) => EnsureDrainerOutcome::Spawned,
        Err(unused_lock) => {
            unused_lock.unlock_and_drop().await;
            EnsureDrainerOutcome::AlreadyRunningLocal
        }
    }
}

/// Resume any `status = 'running'` migration jobs belonging to the deployment tenant.
///
/// Called automatically on leader startup (and periodically under leadership) so a
/// crash, rolling deploy, or leader failover resumes in-flight historical backfills
/// without requiring manual operator intervention. Skips any job whose PostgreSQL
/// advisory lock is already owned by another process (`nanosiem-api` or another replica).
pub async fn resume_running_migration_jobs(
    pool: sqlx::PgPool,
    nano_backend: Option<Arc<nanosiem_search::NanoOcsfBackend>>,
) -> usize {
    let store = PgStorageMigrationStore::new(pool.clone());
    let deployment_tenant = crate::handlers::parsers_forge::resolve_deployment_tenant_id();
    let running_jobs = match store.list_running_jobs().await {
        Ok(jobs) => jobs,
        Err(err) => {
            tracing::warn!(
                error = %err,
                "Failed to query running storage_migration_jobs during leader resume"
            );
            return 0;
        }
    };

    let mut resumed = 0usize;
    for job in running_jobs {
        if !job.tenant_id.eq_ignore_ascii_case(&deployment_tenant) {
            tracing::warn!(
                job_id = %job.id,
                job_tenant = %job.tenant_id,
                deployment_tenant = %deployment_tenant,
                "Skipping non-deployment-tenant storage migration job during leader resume"
            );
            continue;
        }
        if is_background_drainer_running(&job.tenant_id, &job.source_table) {
            continue;
        }
        if ensure_background_drainer_running_with_backend_outcome(
            pool.clone(),
            job.tenant_id.clone(),
            job.source_table.clone(),
            nano_backend.clone(),
        )
        .await
            == EnsureDrainerOutcome::Spawned
        {
            resumed += 1;
            tracing::info!(
                job_id = %job.id,
                tenant_id = %job.tenant_id,
                source_table = %job.source_table,
                min_ts_migrated = %job.min_ts_migrated,
                "Resumed running ClickHouse -> nanostore background migration drainer on leader"
            );
        }
    }
    resumed
}

/// Abort any process-local background drainer task for `(tenant_id, source_table)`.
/// The authoritative state is already persisted as `paused` in PostgreSQL.
pub fn stop_background_drainer_task(tenant_id: &str, source_table: &str) {
    let mut guard = match active_drainer_handles().lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    if let Some(handle) = guard.remove(&(tenant_id.to_string(), source_table.to_string())) {
        handle.abort();
    }
}

/// Abort all process-local background drainer tasks (e.g. on leader step-down or shutdown).
pub fn stop_all_background_drainer_tasks() {
    let mut guard = match active_drainer_handles().lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    for (_, handle) in guard.drain() {
        handle.abort();
    }
}
