// SPDX-License-Identifier: AGPL-3.0-or-later

//! Checkpointed PostgreSQL (and in-memory test) storage for `storage_migration_jobs`
//! and `storage_migration_daily_parity` (`NAN-6095`).

use async_trait::async_trait;
use chrono::{DateTime, NaiveDate, Utc};
use sqlx::{PgPool, Row};
use std::collections::{BTreeMap, HashMap};
use std::str::FromStr;
use std::sync::RwLock;
use uuid::Uuid;

use super::{
    DailyParityRecord, DecommissionMark, MigrationStatus, SliceProgressUpdate,
    StartMigrationParams, StorageMigrationError, StorageMigrationJob,
};

/// Persistence boundary for background storage migration checkpoints and daily parity.
#[async_trait]
pub trait StorageMigrationStore: Send + Sync {
    async fn get_job(
        &self,
        tenant_id: &str,
        source_table: &str,
    ) -> Result<Option<StorageMigrationJob>, StorageMigrationError>;

    async fn get_latest_job_for_tenant(
        &self,
        tenant_id: &str,
    ) -> Result<Option<StorageMigrationJob>, StorageMigrationError>;

    async fn list_running_jobs(&self) -> Result<Vec<StorageMigrationJob>, StorageMigrationError>;

    async fn upsert_start_job(
        &self,
        params: StartMigrationParams,
    ) -> Result<StorageMigrationJob, StorageMigrationError>;

    /// Start or resume a migration job from automated cutover tooling.
    /// When `advance_cutover_window` is `true` and `params.cutover_ts` is strictly newer
    /// than an existing job's `cutover_ts` (post-rollback re-cutover with new ClickHouse
    /// events ingested during the rollback interval), re-arms the job window from the new
    /// `cutover_ts` and clears `decommission_verified` so no intervening events are skipped.
    async fn upsert_start_job_for_cutover(
        &self,
        params: StartMigrationParams,
        _advance_cutover_window: bool,
    ) -> Result<StorageMigrationJob, StorageMigrationError> {
        self.upsert_start_job(params).await
    }

    async fn set_status(
        &self,
        job_id: Uuid,
        status: MigrationStatus,
        last_error: Option<&str>,
    ) -> Result<StorageMigrationJob, StorageMigrationError>;

    /// Conditionally update status ONLY when the row is currently `status = 'running'`.
    /// Returns `Ok(None)` if a concurrent `POST /pause` or terminal transition already moved
    /// the job out of `running`, preventing background failure paths from clobbering `paused`.
    async fn set_status_if_running(
        &self,
        job_id: Uuid,
        status: MigrationStatus,
        last_error: Option<&str>,
    ) -> Result<Option<StorageMigrationJob>, StorageMigrationError> {
        self.set_status(job_id, status, last_error).await.map(Some)
    }

    async fn set_priority_range(
        &self,
        job_id: Uuid,
        from_ts: DateTime<Utc>,
        to_ts: DateTime<Utc>,
    ) -> Result<StorageMigrationJob, StorageMigrationError>;

    async fn clear_priority_range(
        &self,
        job_id: Uuid,
    ) -> Result<StorageMigrationJob, StorageMigrationError>;

    async fn update_throttle(
        &self,
        job_id: Uuid,
        max_eps: i32,
        max_mb_per_sec: i32,
    ) -> Result<StorageMigrationJob, StorageMigrationError>;

    async fn record_slice_progress(
        &self,
        job_id: Uuid,
        update: SliceProgressUpdate,
    ) -> Result<StorageMigrationJob, StorageMigrationError>;

    async fn upsert_daily_parity(
        &self,
        record: DailyParityRecord,
    ) -> Result<(), StorageMigrationError>;

    /// Durably accumulate per-UTC-day accepted `nanostore` row counts on each
    /// committed slice so pause/resume and restarts retain accurate daily parity
    /// counts even when live `nanostore` search count endpoints are unavailable.
    async fn add_daily_nanostore_rows(
        &self,
        job_id: Uuid,
        deltas: &[(NaiveDate, i64)],
    ) -> Result<(), StorageMigrationError>;

    async fn list_daily_parity(
        &self,
        job_id: Uuid,
    ) -> Result<Vec<DailyParityRecord>, StorageMigrationError>;

    async fn mark_completed(
        &self,
        job_id: Uuid,
        mark: DecommissionMark,
    ) -> Result<StorageMigrationJob, StorageMigrationError>;

    /// Persist an admin dismissal of the "migration complete, safe to
    /// decommission ClickHouse" banner. Atomic and idempotent: the first
    /// dismissal time is kept (`COALESCE`).
    ///
    /// - `Ok(Some(job))`: the job is `completed` + `decommission_verified` and is now dismissed.
    /// - `Ok(None)`: no job exists for `(tenant_id, source_table)`.
    /// - `Err(Conflict)`: the job exists but is not completed and verified yet.
    async fn dismiss_decommission_banner(
        &self,
        tenant_id: &str,
        source_table: &str,
    ) -> Result<Option<StorageMigrationJob>, StorageMigrationError>;
}

/// Error for a dismissal attempted before the decommission gate passed.
fn dismiss_not_ready(job: &StorageMigrationJob) -> StorageMigrationError {
    StorageMigrationError::Conflict(format!(
        "migration for {} is {} (decommission_verified={}); the decommission banner can only be \
         dismissed once the migration is completed and verified",
        job.source_table,
        job.status.as_str(),
        job.decommission_verified
    ))
}

// =============================================================================
// PostgreSQL Implementation
// =============================================================================

/// PostgreSQL-backed [`StorageMigrationStore`] over `storage_migration_jobs` and
/// `storage_migration_daily_parity`.
#[derive(Clone)]
pub struct PgStorageMigrationStore {
    pool: PgPool,
}

impl PgStorageMigrationStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

macro_rules! job_select_columns {
    () => {
        "id, tenant_id, source_table, status, cutover_ts, retention_floor_ts, \
         min_ts_migrated, priority_from_ts, priority_to_ts, rows_migrated, \
         bytes_migrated, total_estimated_rows, max_eps, max_mb_per_sec, \
         last_error, decommission_verified, decommission_reclaim_bytes, \
         decommission_dismissed_at, created_at, updated_at"
    };
}

fn map_job_row(row: &sqlx::postgres::PgRow) -> Result<StorageMigrationJob, StorageMigrationError> {
    let map_err = |e: sqlx::Error| {
        StorageMigrationError::Database(format!("decode storage_migration_jobs row: {e}"))
    };
    let status_raw: String = row.try_get("status").map_err(map_err)?;
    let status = MigrationStatus::from_str(&status_raw)?;
    Ok(StorageMigrationJob {
        id: row.try_get("id").map_err(map_err)?,
        tenant_id: row.try_get("tenant_id").map_err(map_err)?,
        source_table: row.try_get("source_table").map_err(map_err)?,
        status,
        cutover_ts: row.try_get("cutover_ts").map_err(map_err)?,
        retention_floor_ts: row.try_get("retention_floor_ts").map_err(map_err)?,
        min_ts_migrated: row.try_get("min_ts_migrated").map_err(map_err)?,
        priority_from_ts: row.try_get("priority_from_ts").map_err(map_err)?,
        priority_to_ts: row.try_get("priority_to_ts").map_err(map_err)?,
        rows_migrated: row.try_get("rows_migrated").map_err(map_err)?,
        bytes_migrated: row.try_get("bytes_migrated").map_err(map_err)?,
        total_estimated_rows: row.try_get("total_estimated_rows").map_err(map_err)?,
        max_eps: row.try_get("max_eps").map_err(map_err)?,
        max_mb_per_sec: row.try_get("max_mb_per_sec").map_err(map_err)?,
        last_error: row.try_get("last_error").map_err(map_err)?,
        decommission_verified: row.try_get("decommission_verified").map_err(map_err)?,
        decommission_reclaim_bytes: row.try_get("decommission_reclaim_bytes").map_err(map_err)?,
        decommission_dismissed_at: row.try_get("decommission_dismissed_at").map_err(map_err)?,
        created_at: row.try_get("created_at").map_err(map_err)?,
        updated_at: row.try_get("updated_at").map_err(map_err)?,
    })
}

fn map_parity_row(row: &sqlx::postgres::PgRow) -> Result<DailyParityRecord, StorageMigrationError> {
    let map_err = |e: sqlx::Error| {
        StorageMigrationError::Database(format!("decode storage_migration_daily_parity row: {e}"))
    };
    Ok(DailyParityRecord {
        job_id: row.try_get("job_id").map_err(map_err)?,
        day_utc: row.try_get("day_utc").map_err(map_err)?,
        clickhouse_rows: row.try_get("clickhouse_rows").map_err(map_err)?,
        nanostore_rows: row.try_get("nanostore_rows").map_err(map_err)?,
        verified: row.try_get("verified").map_err(map_err)?,
        verified_at: row.try_get("verified_at").map_err(map_err)?,
    })
}

#[async_trait]
impl StorageMigrationStore for PgStorageMigrationStore {
    async fn get_job(
        &self,
        tenant_id: &str,
        source_table: &str,
    ) -> Result<Option<StorageMigrationJob>, StorageMigrationError> {
        const SQL: &str = concat!(
            "SELECT ",
            job_select_columns!(),
            " FROM storage_migration_jobs \
             WHERE lower(tenant_id) = lower($1) AND source_table = $2 \
             ORDER BY (tenant_id = $1) DESC, updated_at DESC, created_at DESC LIMIT 1"
        );
        let row = sqlx::query(SQL)
            .bind(tenant_id)
            .bind(source_table)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| StorageMigrationError::Database(format!("get migration job: {e}")))?;
        row.as_ref().map(map_job_row).transpose()
    }

    async fn get_latest_job_for_tenant(
        &self,
        tenant_id: &str,
    ) -> Result<Option<StorageMigrationJob>, StorageMigrationError> {
        const SQL: &str = concat!(
            "SELECT ",
            job_select_columns!(),
            " FROM storage_migration_jobs WHERE lower(tenant_id) = lower($1) \
             ORDER BY updated_at DESC, created_at DESC LIMIT 1"
        );
        let row = sqlx::query(SQL)
            .bind(tenant_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| {
                StorageMigrationError::Database(format!("get latest migration job: {e}"))
            })?;
        row.as_ref().map(map_job_row).transpose()
    }

    async fn list_running_jobs(&self) -> Result<Vec<StorageMigrationJob>, StorageMigrationError> {
        const SQL: &str = concat!(
            "SELECT ",
            job_select_columns!(),
            " FROM storage_migration_jobs WHERE status = 'running' \
             ORDER BY updated_at ASC, created_at ASC"
        );
        let rows = sqlx::query(SQL)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| {
                StorageMigrationError::Database(format!("list running migration jobs: {e}"))
            })?;
        rows.iter().map(map_job_row).collect()
    }

    async fn upsert_start_job(
        &self,
        params: StartMigrationParams,
    ) -> Result<StorageMigrationJob, StorageMigrationError> {
        self.upsert_start_job_for_cutover(params, false).await
    }

    async fn upsert_start_job_for_cutover(
        &self,
        params: StartMigrationParams,
        advance_cutover_window: bool,
    ) -> Result<StorageMigrationJob, StorageMigrationError> {
        if params.retention_floor_ts > params.cutover_ts {
            return Err(StorageMigrationError::InvalidInput(
                "retention_floor_ts must be <= cutover_ts".to_string(),
            ));
        }
        let job_id = Uuid::new_v4();
        // Reuse any pre-upgrade mixed-case tenant row (e.g. `"Acme"`) instead of inserting a
        // duplicate `"acme"` job alongside it on `ON CONFLICT (tenant_id, source_table)`.
        let existing_tenant: Option<String> = sqlx::query_scalar(
            "SELECT tenant_id FROM storage_migration_jobs \
             WHERE lower(tenant_id) = lower($1) AND source_table = $2 \
             ORDER BY (tenant_id = $1) DESC, updated_at DESC, created_at DESC LIMIT 1",
        )
        .bind(&params.tenant_id)
        .bind(&params.source_table)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| {
            StorageMigrationError::Database(format!("lookup existing migration job tenant: {e}"))
        })?;
        let effective_tenant = existing_tenant.as_deref().unwrap_or(&params.tenant_id);
        const SQL: &str = concat!(
            "INSERT INTO storage_migration_jobs ( \
                 id, tenant_id, source_table, status, cutover_ts, retention_floor_ts, \
                 min_ts_migrated, total_estimated_rows, max_eps, max_mb_per_sec, \
                 last_error, created_at, updated_at \
             ) \
             VALUES ($1, $2, $3, 'running', $4, $5, $4, $6, $7, $8, NULL, NOW(), NOW()) \
             ON CONFLICT (tenant_id, source_table) DO UPDATE SET \
                 status = CASE \
                     WHEN $11 AND EXCLUDED.cutover_ts > storage_migration_jobs.cutover_ts THEN 'running' \
                     WHEN storage_migration_jobs.status = 'completed' \
                          AND storage_migration_jobs.decommission_verified THEN 'completed' \
                     ELSE 'running' \
                 END, \
                 decommission_verified = CASE \
                     WHEN $11 AND EXCLUDED.cutover_ts > storage_migration_jobs.cutover_ts THEN FALSE \
                     ELSE storage_migration_jobs.decommission_verified \
                 END, \
                 decommission_dismissed_at = CASE \
                     WHEN $11 AND EXCLUDED.cutover_ts > storage_migration_jobs.cutover_ts THEN NULL \
                     ELSE storage_migration_jobs.decommission_dismissed_at \
                 END, \
                 cutover_ts = CASE \
                     WHEN storage_migration_jobs.status = 'idle' \
                          OR ($11 AND EXCLUDED.cutover_ts > storage_migration_jobs.cutover_ts) \
                     THEN EXCLUDED.cutover_ts \
                     ELSE storage_migration_jobs.cutover_ts \
                 END, \
                 retention_floor_ts = CASE \
                     WHEN storage_migration_jobs.status = 'idle' THEN EXCLUDED.retention_floor_ts \
                     WHEN $11 AND EXCLUDED.cutover_ts > storage_migration_jobs.cutover_ts \
                     THEN LEAST(storage_migration_jobs.retention_floor_ts, EXCLUDED.retention_floor_ts) \
                     ELSE storage_migration_jobs.retention_floor_ts \
                 END, \
                 min_ts_migrated = CASE \
                     WHEN storage_migration_jobs.status = 'idle' \
                          OR ($11 AND EXCLUDED.cutover_ts > storage_migration_jobs.cutover_ts) \
                     THEN EXCLUDED.min_ts_migrated \
                     ELSE storage_migration_jobs.min_ts_migrated \
                 END, \
                 total_estimated_rows = CASE \
                     WHEN $11 AND EXCLUDED.cutover_ts > storage_migration_jobs.cutover_ts \
                     THEN GREATEST(storage_migration_jobs.total_estimated_rows, EXCLUDED.total_estimated_rows) \
                     WHEN EXCLUDED.total_estimated_rows > 0 THEN EXCLUDED.total_estimated_rows \
                     ELSE storage_migration_jobs.total_estimated_rows \
                 END, \
                 max_eps = COALESCE($9, storage_migration_jobs.max_eps), \
                 max_mb_per_sec = COALESCE($10, storage_migration_jobs.max_mb_per_sec), \
                 last_error = CASE \
                     WHEN $11 AND EXCLUDED.cutover_ts > storage_migration_jobs.cutover_ts THEN NULL \
                     WHEN storage_migration_jobs.status = 'completed' \
                          AND storage_migration_jobs.decommission_verified \
                     THEN storage_migration_jobs.last_error \
                     ELSE NULL \
                 END, \
                 updated_at = NOW() \
             RETURNING ",
            job_select_columns!()
        );
        let initial_eps = params.max_eps.unwrap_or(super::DEFAULT_MAX_EPS);
        let initial_mb = params.max_mb_per_sec.unwrap_or(super::DEFAULT_MAX_MB_PER_SEC);
        let row = sqlx::query(SQL)
            .bind(job_id)
            .bind(effective_tenant)
            .bind(&params.source_table)
            .bind(params.cutover_ts)
            .bind(params.retention_floor_ts)
            .bind(params.total_estimated_rows.max(0))
            .bind(initial_eps)
            .bind(initial_mb)
            .bind(params.max_eps)
            .bind(params.max_mb_per_sec)
            .bind(advance_cutover_window)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| StorageMigrationError::Database(format!("upsert start job: {e}")))?;
        map_job_row(&row)
    }

    async fn set_status(
        &self,
        job_id: Uuid,
        status: MigrationStatus,
        last_error: Option<&str>,
    ) -> Result<StorageMigrationJob, StorageMigrationError> {
        const SQL: &str = concat!(
            "UPDATE storage_migration_jobs \
             SET status = $2, last_error = $3, updated_at = NOW() \
             WHERE id = $1 \
             RETURNING ",
            job_select_columns!()
        );
        let row = sqlx::query(SQL)
            .bind(job_id)
            .bind(status.as_str())
            .bind(last_error)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| StorageMigrationError::Database(format!("set migration status: {e}")))?
            .ok_or_else(|| StorageMigrationError::NotFound(format!("job {job_id}")))?;
        map_job_row(&row)
    }

    async fn set_status_if_running(
        &self,
        job_id: Uuid,
        status: MigrationStatus,
        last_error: Option<&str>,
    ) -> Result<Option<StorageMigrationJob>, StorageMigrationError> {
        const SQL: &str = concat!(
            "UPDATE storage_migration_jobs \
             SET status = $2, last_error = $3, updated_at = NOW() \
             WHERE id = $1 AND status = 'running' \
             RETURNING ",
            job_select_columns!()
        );
        let row = sqlx::query(SQL)
            .bind(job_id)
            .bind(status.as_str())
            .bind(last_error)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| {
                StorageMigrationError::Database(format!("set migration status if running: {e}"))
            })?;
        row.as_ref().map(map_job_row).transpose()
    }

    async fn set_priority_range(
        &self,
        job_id: Uuid,
        from_ts: DateTime<Utc>,
        to_ts: DateTime<Utc>,
    ) -> Result<StorageMigrationJob, StorageMigrationError> {
        if from_ts >= to_ts {
            return Err(StorageMigrationError::InvalidInput(
                "priority_from_ts must be strictly earlier than priority_to_ts".to_string(),
            ));
        }
        const SQL: &str = concat!(
            "UPDATE storage_migration_jobs \
             SET priority_from_ts = $2, priority_to_ts = $3, updated_at = NOW() \
             WHERE id = $1 \
             RETURNING ",
            job_select_columns!()
        );
        let row = sqlx::query(SQL)
            .bind(job_id)
            .bind(from_ts)
            .bind(to_ts)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| StorageMigrationError::Database(format!("set priority range: {e}")))?
            .ok_or_else(|| StorageMigrationError::NotFound(format!("job {job_id}")))?;
        map_job_row(&row)
    }

    async fn clear_priority_range(
        &self,
        job_id: Uuid,
    ) -> Result<StorageMigrationJob, StorageMigrationError> {
        const SQL: &str = concat!(
            "UPDATE storage_migration_jobs \
             SET priority_from_ts = NULL, priority_to_ts = NULL, updated_at = NOW() \
             WHERE id = $1 \
             RETURNING ",
            job_select_columns!()
        );
        let row = sqlx::query(SQL)
            .bind(job_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| StorageMigrationError::Database(format!("clear priority range: {e}")))?
            .ok_or_else(|| StorageMigrationError::NotFound(format!("job {job_id}")))?;
        map_job_row(&row)
    }

    async fn update_throttle(
        &self,
        job_id: Uuid,
        max_eps: i32,
        max_mb_per_sec: i32,
    ) -> Result<StorageMigrationJob, StorageMigrationError> {
        const SQL: &str = concat!(
            "UPDATE storage_migration_jobs \
             SET max_eps = $2, max_mb_per_sec = $3, updated_at = NOW() \
             WHERE id = $1 \
             RETURNING ",
            job_select_columns!()
        );
        let row = sqlx::query(SQL)
            .bind(job_id)
            .bind(max_eps)
            .bind(max_mb_per_sec)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| StorageMigrationError::Database(format!("update throttle: {e}")))?
            .ok_or_else(|| StorageMigrationError::NotFound(format!("job {job_id}")))?;
        map_job_row(&row)
    }

    async fn record_slice_progress(
        &self,
        job_id: Uuid,
        update: SliceProgressUpdate,
    ) -> Result<StorageMigrationJob, StorageMigrationError> {
        const SQL: &str = concat!(
            "UPDATE storage_migration_jobs \
             SET min_ts_migrated = CASE \
                     WHEN $2::TIMESTAMPTZ IS NOT NULL \
                     THEN LEAST(min_ts_migrated, $2::TIMESTAMPTZ) \
                     ELSE min_ts_migrated \
                 END, \
                 priority_from_ts = CASE \
                     WHEN $3::BOOL THEN NULL \
                     ELSE priority_from_ts \
                 END, \
                 priority_to_ts = CASE \
                     WHEN $3::BOOL THEN NULL \
                     WHEN $4::TIMESTAMPTZ IS NOT NULL THEN $4::TIMESTAMPTZ \
                     ELSE priority_to_ts \
                 END, \
                 rows_migrated = rows_migrated + $5, \
                 bytes_migrated = bytes_migrated + $6, \
                 last_error = NULL, \
                 updated_at = NOW() \
             WHERE id = $1 \
             RETURNING ",
            job_select_columns!()
        );
        let row = sqlx::query(SQL)
            .bind(job_id)
            .bind(update.new_min_ts_migrated)
            .bind(update.clear_priority)
            .bind(update.update_priority_to_ts)
            .bind(update.rows_delta.max(0))
            .bind(update.bytes_delta.max(0))
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| {
                StorageMigrationError::Database(format!("record slice progress: {e}"))
            })?
            .ok_or_else(|| StorageMigrationError::NotFound(format!("job {job_id}")))?;
        map_job_row(&row)
    }

    async fn upsert_daily_parity(
        &self,
        record: DailyParityRecord,
    ) -> Result<(), StorageMigrationError> {
        sqlx::query(
            "INSERT INTO storage_migration_daily_parity ( \
                 job_id, day_utc, clickhouse_rows, nanostore_rows, verified, verified_at \
             ) \
             VALUES ($1, $2, $3, $4, $5, $6) \
             ON CONFLICT (job_id, day_utc) DO UPDATE SET \
                 clickhouse_rows = EXCLUDED.clickhouse_rows, \
                 nanostore_rows = EXCLUDED.nanostore_rows, \
                 verified = EXCLUDED.verified, \
                 verified_at = EXCLUDED.verified_at",
        )
        .bind(record.job_id)
        .bind(record.day_utc)
        .bind(record.clickhouse_rows)
        .bind(record.nanostore_rows)
        .bind(record.verified)
        .bind(record.verified_at)
        .execute(&self.pool)
        .await
        .map_err(|e| StorageMigrationError::Database(format!("upsert daily parity: {e}")))?;
        Ok(())
    }

    async fn add_daily_nanostore_rows(
        &self,
        job_id: Uuid,
        deltas: &[(NaiveDate, i64)],
    ) -> Result<(), StorageMigrationError> {
        for &(day_utc, delta) in deltas {
            if delta <= 0 {
                continue;
            }
            sqlx::query(
                "INSERT INTO storage_migration_daily_parity ( \
                     job_id, day_utc, clickhouse_rows, nanostore_rows, verified, verified_at \
                 ) \
                 VALUES ($1, $2, 0, $3, FALSE, NULL) \
                 ON CONFLICT (job_id, day_utc) DO UPDATE SET \
                     nanostore_rows = storage_migration_daily_parity.nanostore_rows + EXCLUDED.nanostore_rows",
            )
            .bind(job_id)
            .bind(day_utc)
            .bind(delta)
            .execute(&self.pool)
            .await
            .map_err(|e| {
                StorageMigrationError::Database(format!("accumulate daily nanostore rows: {e}"))
            })?;
        }
        Ok(())
    }

    async fn list_daily_parity(
        &self,
        job_id: Uuid,
    ) -> Result<Vec<DailyParityRecord>, StorageMigrationError> {
        let rows = sqlx::query(
            "SELECT job_id, day_utc, clickhouse_rows, nanostore_rows, verified, verified_at \
             FROM storage_migration_daily_parity \
             WHERE job_id = $1 \
             ORDER BY day_utc DESC",
        )
        .bind(job_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| StorageMigrationError::Database(format!("list daily parity: {e}")))?;
        rows.iter().map(map_parity_row).collect()
    }

    async fn mark_completed(
        &self,
        job_id: Uuid,
        mark: DecommissionMark,
    ) -> Result<StorageMigrationJob, StorageMigrationError> {
        const SQL: &str = concat!(
            "UPDATE storage_migration_jobs \
             SET status = 'completed', \
                 priority_from_ts = NULL, \
                 priority_to_ts = NULL, \
                 last_error = NULL, \
                 decommission_verified = $2, \
                 decommission_reclaim_bytes = $3, \
                 updated_at = NOW() \
             WHERE id = $1 \
             RETURNING ",
            job_select_columns!()
        );
        let row = sqlx::query(SQL)
            .bind(job_id)
            .bind(mark.decommission_verified)
            .bind(mark.decommission_reclaim_bytes.max(0))
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| StorageMigrationError::Database(format!("mark completed: {e}")))?
            .ok_or_else(|| StorageMigrationError::NotFound(format!("job {job_id}")))?;
        map_job_row(&row)
    }

    async fn dismiss_decommission_banner(
        &self,
        tenant_id: &str,
        source_table: &str,
    ) -> Result<Option<StorageMigrationJob>, StorageMigrationError> {
        const SQL: &str = concat!(
            "UPDATE storage_migration_jobs \
             SET decommission_dismissed_at = COALESCE(decommission_dismissed_at, NOW()), \
                 updated_at = NOW() \
             WHERE lower(tenant_id) = lower($1) AND source_table = $2 \
               AND status = 'completed' AND decommission_verified = TRUE \
             RETURNING ",
            job_select_columns!()
        );
        let row = sqlx::query(SQL)
            .bind(tenant_id)
            .bind(source_table)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| {
                StorageMigrationError::Database(format!("dismiss decommission banner: {e}"))
            })?;
        if let Some(row) = row {
            return map_job_row(&row).map(Some);
        }
        match self.get_job(tenant_id, source_table).await? {
            None => Ok(None),
            Some(job)
                if job.status == MigrationStatus::Completed && job.decommission_verified =>
            {
                // Narrow TOCTOU: drainer marked the job completed + verified between
                // our UPDATE and get_job; retry the guarded UPDATE once.
                if let Some(row) = sqlx::query(SQL)
                    .bind(tenant_id)
                    .bind(source_table)
                    .fetch_optional(&self.pool)
                    .await
                    .map_err(|e| {
                        StorageMigrationError::Database(format!(
                            "dismiss decommission banner retry: {e}"
                        ))
                    })?
                {
                    return map_job_row(&row).map(Some);
                }
                match self.get_job(tenant_id, source_table).await? {
                    None => Ok(None),
                    Some(current) => Err(dismiss_not_ready(&current)),
                }
            }
            Some(job) => Err(dismiss_not_ready(&job)),
        }
    }
}

// =============================================================================
// In-Memory Implementation (Deterministic Unit Tests)
// =============================================================================

/// Deterministic in-memory [`StorageMigrationStore`] with PostgreSQL-identical
/// unique key and monotonic-cursor semantics for unit & handler tests.
#[derive(Default)]
pub struct InMemoryStorageMigrationStore {
    jobs: RwLock<HashMap<Uuid, StorageMigrationJob>>,
    by_key: RwLock<HashMap<(String, String), Uuid>>,
    parity: RwLock<BTreeMap<(Uuid, NaiveDate), DailyParityRecord>>,
}

impl InMemoryStorageMigrationStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Directly seed a job record in tests (for simulating paused/completed/idle states).
    pub fn seed_job(&self, job: StorageMigrationJob) {
        let mut jobs = self.jobs.write().unwrap_or_else(|e| e.into_inner());
        let mut by_key = self.by_key.write().unwrap_or_else(|e| e.into_inner());
        by_key.insert(
            (job.tenant_id.trim().to_ascii_lowercase(), job.source_table.clone()),
            job.id,
        );
        jobs.insert(job.id, job);
    }
}

#[async_trait]
impl StorageMigrationStore for InMemoryStorageMigrationStore {
    async fn get_job(
        &self,
        tenant_id: &str,
        source_table: &str,
    ) -> Result<Option<StorageMigrationJob>, StorageMigrationError> {
        let by_key = self.by_key.read().unwrap_or_else(|e| e.into_inner());
        let Some(id) = by_key.get(&(tenant_id.trim().to_ascii_lowercase(), source_table.to_string())) else {
            return Ok(None);
        };
        let jobs = self.jobs.read().unwrap_or_else(|e| e.into_inner());
        Ok(jobs.get(id).cloned())
    }

    async fn get_latest_job_for_tenant(
        &self,
        tenant_id: &str,
    ) -> Result<Option<StorageMigrationJob>, StorageMigrationError> {
        let jobs = self.jobs.read().unwrap_or_else(|e| e.into_inner());
        Ok(jobs
            .values()
            .filter(|j| j.tenant_id.eq_ignore_ascii_case(tenant_id))
            .max_by_key(|j| (j.updated_at, j.created_at))
            .cloned())
    }

    async fn list_running_jobs(&self) -> Result<Vec<StorageMigrationJob>, StorageMigrationError> {
        let jobs = self.jobs.read().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<StorageMigrationJob> = jobs
            .values()
            .filter(|j| j.status == MigrationStatus::Running)
            .cloned()
            .collect();
        out.sort_by_key(|j| (j.updated_at, j.created_at));
        Ok(out)
    }

    async fn upsert_start_job(
        &self,
        params: StartMigrationParams,
    ) -> Result<StorageMigrationJob, StorageMigrationError> {
        self.upsert_start_job_for_cutover(params, false).await
    }

    async fn upsert_start_job_for_cutover(
        &self,
        params: StartMigrationParams,
        advance_cutover_window: bool,
    ) -> Result<StorageMigrationJob, StorageMigrationError> {
        if params.retention_floor_ts > params.cutover_ts {
            return Err(StorageMigrationError::InvalidInput(
                "retention_floor_ts must be <= cutover_ts".to_string(),
            ));
        }
        let now = Utc::now();
        let mut by_key = self.by_key.write().unwrap_or_else(|e| e.into_inner());
        let mut jobs = self.jobs.write().unwrap_or_else(|e| e.into_inner());
        let key = (
            params.tenant_id.trim().to_ascii_lowercase(),
            params.source_table.clone(),
        );

        if let Some(existing_id) = by_key.get(&key).copied() {
            let job = jobs.get_mut(&existing_id).ok_or_else(|| {
                StorageMigrationError::Database("in-memory index out of sync".to_string())
            })?;
            let rearm_newer_cutover = advance_cutover_window && params.cutover_ts > job.cutover_ts;
            if !rearm_newer_cutover
                && job.status == MigrationStatus::Completed
                && job.decommission_verified
            {
                if let Some(eps) = params.max_eps {
                    job.max_eps = eps;
                }
                if let Some(mb) = params.max_mb_per_sec {
                    job.max_mb_per_sec = mb;
                }
                job.updated_at = now;
                return Ok(job.clone());
            }
            if rearm_newer_cutover {
                job.cutover_ts = params.cutover_ts;
                job.retention_floor_ts = job.retention_floor_ts.min(params.retention_floor_ts);
                job.min_ts_migrated = params.cutover_ts;
                job.decommission_verified = false;
                job.decommission_dismissed_at = None;
                job.total_estimated_rows = job.total_estimated_rows.max(params.total_estimated_rows);
            } else {
                if job.status == MigrationStatus::Idle {
                    job.cutover_ts = params.cutover_ts;
                    job.retention_floor_ts = params.retention_floor_ts;
                    job.min_ts_migrated = params.cutover_ts;
                }
                if params.total_estimated_rows > 0 {
                    job.total_estimated_rows = params.total_estimated_rows;
                }
            }
            job.status = MigrationStatus::Running;
            if let Some(eps) = params.max_eps {
                job.max_eps = eps;
            }
            if let Some(mb) = params.max_mb_per_sec {
                job.max_mb_per_sec = mb;
            }
            job.last_error = None;
            job.updated_at = now;
            return Ok(job.clone());
        }

        let job = StorageMigrationJob {
            id: Uuid::new_v4(),
            tenant_id: params.tenant_id,
            source_table: params.source_table,
            status: MigrationStatus::Running,
            cutover_ts: params.cutover_ts,
            retention_floor_ts: params.retention_floor_ts,
            min_ts_migrated: params.cutover_ts,
            priority_from_ts: None,
            priority_to_ts: None,
            rows_migrated: 0,
            bytes_migrated: 0,
            total_estimated_rows: params.total_estimated_rows.max(0),
            max_eps: params.max_eps.unwrap_or(super::DEFAULT_MAX_EPS),
            max_mb_per_sec: params.max_mb_per_sec.unwrap_or(super::DEFAULT_MAX_MB_PER_SEC),
            last_error: None,
            decommission_verified: false,
            decommission_reclaim_bytes: 0,
            decommission_dismissed_at: None,
            created_at: now,
            updated_at: now,
        };
        by_key.insert(key, job.id);
        jobs.insert(job.id, job.clone());
        Ok(job)
    }

    async fn set_status(
        &self,
        job_id: Uuid,
        status: MigrationStatus,
        last_error: Option<&str>,
    ) -> Result<StorageMigrationJob, StorageMigrationError> {
        let mut jobs = self.jobs.write().unwrap_or_else(|e| e.into_inner());
        let job = jobs
            .get_mut(&job_id)
            .ok_or_else(|| StorageMigrationError::NotFound(format!("job {job_id}")))?;
        job.status = status;
        job.last_error = last_error.map(str::to_string);
        job.updated_at = Utc::now();
        Ok(job.clone())
    }

    async fn set_status_if_running(
        &self,
        job_id: Uuid,
        status: MigrationStatus,
        last_error: Option<&str>,
    ) -> Result<Option<StorageMigrationJob>, StorageMigrationError> {
        let mut jobs = self.jobs.write().unwrap_or_else(|e| e.into_inner());
        let Some(job) = jobs.get_mut(&job_id) else {
            return Ok(None);
        };
        if job.status != MigrationStatus::Running {
            return Ok(None);
        }
        job.status = status;
        job.last_error = last_error.map(str::to_string);
        job.updated_at = Utc::now();
        Ok(Some(job.clone()))
    }

    async fn set_priority_range(
        &self,
        job_id: Uuid,
        from_ts: DateTime<Utc>,
        to_ts: DateTime<Utc>,
    ) -> Result<StorageMigrationJob, StorageMigrationError> {
        if from_ts >= to_ts {
            return Err(StorageMigrationError::InvalidInput(
                "priority_from_ts must be strictly earlier than priority_to_ts".to_string(),
            ));
        }
        let mut jobs = self.jobs.write().unwrap_or_else(|e| e.into_inner());
        let job = jobs
            .get_mut(&job_id)
            .ok_or_else(|| StorageMigrationError::NotFound(format!("job {job_id}")))?;
        job.priority_from_ts = Some(from_ts);
        job.priority_to_ts = Some(to_ts);
        job.updated_at = Utc::now();
        Ok(job.clone())
    }

    async fn clear_priority_range(
        &self,
        job_id: Uuid,
    ) -> Result<StorageMigrationJob, StorageMigrationError> {
        let mut jobs = self.jobs.write().unwrap_or_else(|e| e.into_inner());
        let job = jobs
            .get_mut(&job_id)
            .ok_or_else(|| StorageMigrationError::NotFound(format!("job {job_id}")))?;
        job.priority_from_ts = None;
        job.priority_to_ts = None;
        job.updated_at = Utc::now();
        Ok(job.clone())
    }

    async fn update_throttle(
        &self,
        job_id: Uuid,
        max_eps: i32,
        max_mb_per_sec: i32,
    ) -> Result<StorageMigrationJob, StorageMigrationError> {
        let mut jobs = self.jobs.write().unwrap_or_else(|e| e.into_inner());
        let job = jobs
            .get_mut(&job_id)
            .ok_or_else(|| StorageMigrationError::NotFound(format!("job {job_id}")))?;
        job.max_eps = max_eps;
        job.max_mb_per_sec = max_mb_per_sec;
        job.updated_at = Utc::now();
        Ok(job.clone())
    }

    async fn record_slice_progress(
        &self,
        job_id: Uuid,
        update: SliceProgressUpdate,
    ) -> Result<StorageMigrationJob, StorageMigrationError> {
        let mut jobs = self.jobs.write().unwrap_or_else(|e| e.into_inner());
        let job = jobs
            .get_mut(&job_id)
            .ok_or_else(|| StorageMigrationError::NotFound(format!("job {job_id}")))?;
        if let Some(new_min) = update.new_min_ts_migrated {
            if new_min < job.min_ts_migrated {
                job.min_ts_migrated = new_min;
            }
        }
        if update.clear_priority {
            job.priority_from_ts = None;
            job.priority_to_ts = None;
        } else if let Some(new_prio_to) = update.update_priority_to_ts {
            job.priority_to_ts = Some(new_prio_to);
        }
        job.rows_migrated = job.rows_migrated.saturating_add(update.rows_delta.max(0));
        job.bytes_migrated = job.bytes_migrated.saturating_add(update.bytes_delta.max(0));
        job.last_error = None;
        job.updated_at = Utc::now();
        Ok(job.clone())
    }

    async fn upsert_daily_parity(
        &self,
        record: DailyParityRecord,
    ) -> Result<(), StorageMigrationError> {
        let mut parity = self.parity.write().unwrap_or_else(|e| e.into_inner());
        parity.insert((record.job_id, record.day_utc), record);
        Ok(())
    }

    async fn add_daily_nanostore_rows(
        &self,
        job_id: Uuid,
        deltas: &[(NaiveDate, i64)],
    ) -> Result<(), StorageMigrationError> {
        let mut parity = self.parity.write().unwrap_or_else(|e| e.into_inner());
        for &(day_utc, delta) in deltas {
            if delta <= 0 {
                continue;
            }
            let entry = parity
                .entry((job_id, day_utc))
                .or_insert_with(|| DailyParityRecord {
                    job_id,
                    day_utc,
                    clickhouse_rows: 0,
                    nanostore_rows: 0,
                    verified: false,
                    verified_at: None,
                });
            entry.nanostore_rows = entry.nanostore_rows.saturating_add(delta);
        }
        Ok(())
    }

    async fn list_daily_parity(
        &self,
        job_id: Uuid,
    ) -> Result<Vec<DailyParityRecord>, StorageMigrationError> {
        let parity = self.parity.read().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<DailyParityRecord> = parity
            .iter()
            .filter(|((id, _), _)| *id == job_id)
            .map(|(_, rec)| rec.clone())
            .collect();
        out.sort_by(|a, b| b.day_utc.cmp(&a.day_utc));
        Ok(out)
    }

    async fn mark_completed(
        &self,
        job_id: Uuid,
        mark: DecommissionMark,
    ) -> Result<StorageMigrationJob, StorageMigrationError> {
        let mut jobs = self.jobs.write().unwrap_or_else(|e| e.into_inner());
        let job = jobs
            .get_mut(&job_id)
            .ok_or_else(|| StorageMigrationError::NotFound(format!("job {job_id}")))?;
        job.status = MigrationStatus::Completed;
        job.priority_from_ts = None;
        job.priority_to_ts = None;
        job.last_error = None;
        job.decommission_verified = mark.decommission_verified;
        job.decommission_reclaim_bytes = mark.decommission_reclaim_bytes.max(0);
        job.updated_at = Utc::now();
        Ok(job.clone())
    }

    async fn dismiss_decommission_banner(
        &self,
        tenant_id: &str,
        source_table: &str,
    ) -> Result<Option<StorageMigrationJob>, StorageMigrationError> {
        let id = {
            let by_key = self.by_key.read().unwrap_or_else(|e| e.into_inner());
            match by_key.get(&(tenant_id.trim().to_ascii_lowercase(), source_table.to_string())) {
                Some(id) => *id,
                None => return Ok(None),
            }
        };
        let mut jobs = self.jobs.write().unwrap_or_else(|e| e.into_inner());
        let Some(job) = jobs.get_mut(&id) else {
            return Ok(None);
        };
        if job.status != MigrationStatus::Completed || !job.decommission_verified {
            return Err(dismiss_not_ready(job));
        }
        let now = Utc::now();
        job.decommission_dismissed_at.get_or_insert(now);
        job.updated_at = now;
        Ok(Some(job.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_migration::{
        DEFAULT_MAX_EPS, DEFAULT_MAX_MB_PER_SEC, DEFAULT_SOURCE_TABLE,
    };

    #[tokio::test]
    async fn rc3_ws3_in_memory_storage_migration_store_matches_legacy_mixed_case_tenant() {
        let store = InMemoryStorageMigrationStore::new();
        let now = Utc::now();
        let seeded_id = Uuid::new_v4();
        let seeded = StorageMigrationJob {
            id: seeded_id,
            tenant_id: "Acme".to_string(),
            source_table: DEFAULT_SOURCE_TABLE.to_string(),
            status: MigrationStatus::Running,
            cutover_ts: now,
            retention_floor_ts: now - chrono::Duration::days(7),
            min_ts_migrated: now,
            priority_from_ts: None,
            priority_to_ts: None,
            rows_migrated: 10,
            bytes_migrated: 1024,
            total_estimated_rows: 100,
            max_eps: DEFAULT_MAX_EPS,
            max_mb_per_sec: DEFAULT_MAX_MB_PER_SEC,
            last_error: None,
            decommission_verified: false,
            decommission_reclaim_bytes: 0,
            decommission_dismissed_at: None,
            created_at: now,
            updated_at: now,
        };
        store.seed_job(seeded);

        // Lowercase caller `"acme"` finds the legacy `"Acme"` job in both lookup paths.
        let found = store
            .get_job("acme", DEFAULT_SOURCE_TABLE)
            .await
            .unwrap()
            .expect("lowercase get_job must find seeded 'Acme' job");
        assert_eq!(found.id, seeded_id);

        let latest = store
            .get_latest_job_for_tenant("acme")
            .await
            .unwrap()
            .expect("lowercase get_latest_job_for_tenant must find seeded 'Acme' job");
        assert_eq!(latest.id, seeded_id);

        // Upsert with lowercase `"acme"` reuses the existing legacy job instead of creating a duplicate.
        let upserted = store
            .upsert_start_job_for_cutover(
                StartMigrationParams {
                    tenant_id: "acme".to_string(),
                    source_table: DEFAULT_SOURCE_TABLE.to_string(),
                    cutover_ts: now,
                    retention_floor_ts: now - chrono::Duration::days(7),
                    total_estimated_rows: 100,
                    max_eps: Some(DEFAULT_MAX_EPS),
                    max_mb_per_sec: Some(DEFAULT_MAX_MB_PER_SEC),
                },
                false,
            )
            .await
            .unwrap();
        assert_eq!(upserted.id, seeded_id);

        // Mark completed + verified, then dismiss banner using lowercase `"acme"`.
        store
            .mark_completed(
                seeded_id,
                DecommissionMark {
                    decommission_verified: true,
                    decommission_reclaim_bytes: 4096,
                },
            )
            .await
            .unwrap();
        let dismissed = store
            .dismiss_decommission_banner("acme", DEFAULT_SOURCE_TABLE)
            .await
            .unwrap()
            .expect("lowercase dismiss_decommission_banner must match seeded 'Acme' job");
        assert_eq!(dismissed.id, seeded_id);
        assert!(dismissed.decommission_dismissed_at.is_some());
    }
}
