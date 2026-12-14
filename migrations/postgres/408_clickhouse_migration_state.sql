-- SPDX-License-Identifier: AGPL-3.0-or-later
-- NAN-6095: Checkpointed PostgreSQL state & per-day parity verification for
-- zero-downtime ClickHouse -> nanostore background historical migration.
--
-- Supports newest-first draining from `cutover_ts` back to `retention_floor_ts`,
-- analyst-triggered priority-range jumps (`priority_from_ts` / `priority_to_ts`),
-- live EPS + MB/s self-throttling, crash-safe resume, and verified ClickHouse
-- decommission readiness (`decommission_verified`, `decommission_reclaim_bytes`).
-- Additive, forward-only, idempotent (N-1 expand/contract safe).

CREATE TABLE IF NOT EXISTS storage_migration_jobs (
    id UUID PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    source_table TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('idle', 'running', 'paused', 'completed', 'failed')),
    cutover_ts TIMESTAMPTZ NOT NULL,
    retention_floor_ts TIMESTAMPTZ NOT NULL,
    min_ts_migrated TIMESTAMPTZ NOT NULL,
    priority_from_ts TIMESTAMPTZ,
    priority_to_ts TIMESTAMPTZ,
    rows_migrated BIGINT NOT NULL DEFAULT 0,
    bytes_migrated BIGINT NOT NULL DEFAULT 0,
    total_estimated_rows BIGINT NOT NULL DEFAULT 0,
    max_eps INT NOT NULL DEFAULT 2000,
    max_mb_per_sec INT NOT NULL DEFAULT 20,
    last_error TEXT,
    decommission_verified BOOLEAN NOT NULL DEFAULT FALSE,
    decommission_reclaim_bytes BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, source_table)
);

CREATE TABLE IF NOT EXISTS storage_migration_daily_parity (
    job_id UUID NOT NULL REFERENCES storage_migration_jobs(id) ON DELETE CASCADE,
    day_utc DATE NOT NULL,
    clickhouse_rows BIGINT NOT NULL DEFAULT 0,
    nanostore_rows BIGINT NOT NULL DEFAULT 0,
    verified BOOLEAN NOT NULL DEFAULT FALSE,
    verified_at TIMESTAMPTZ,
    PRIMARY KEY (job_id, day_utc)
);

CREATE INDEX IF NOT EXISTS idx_storage_migration_jobs_tenant_status
    ON storage_migration_jobs (tenant_id, status);

CREATE INDEX IF NOT EXISTS idx_storage_migration_daily_parity_job_verified
    ON storage_migration_daily_parity (job_id, verified);

COMMENT ON TABLE storage_migration_jobs IS
    'Checkpointed newest-first ClickHouse -> nanostore background migration jobs with priority jumps, throttle limits, and decommission gate (NAN-6095)';

COMMENT ON TABLE storage_migration_daily_parity IS
    'Per-UTC-day ClickHouse vs nanostore row-count parity records gating safe ClickHouse decommission (NAN-6095)';
