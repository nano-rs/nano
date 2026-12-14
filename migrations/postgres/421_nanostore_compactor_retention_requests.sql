-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Multi-VM NanoStore compactor retention policy & manual run request queue (WS3 P0-1).
--
-- In Multi-VM mode, only `nano-spool --role compactor` enforces hot+cold retention TTLs and
-- deletes expired objects. Persisting authoritative retention policy overrides and manual
-- "Run Retention Now" trigger requests in PostgreSQL ensures UI changes and manual runs reach
-- the leader compactor without requiring shared local volumes or additional env vars, and gives
-- `nanosiem-api` an authoritative applied-state acknowledgement instead of false `synced` status.
-- Strictly additive, forward-only, idempotent (N-1 expand/contract safe).

CREATE TABLE IF NOT EXISTS nanostore_retention_policy (
    id TEXT PRIMARY KEY DEFAULT 'default' CHECK (id = 'default'),
    retention_days INTEGER NOT NULL CHECK (retention_days >= 1 AND retention_days <= 3650),
    cold_tier_retention_days INTEGER CHECK (
        cold_tier_retention_days IS NULL
        OR (cold_tier_retention_days >= 1 AND cold_tier_retention_days <= 3650)
    ),
    source TEXT NOT NULL DEFAULT 'ui',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    applied_by_holder_id TEXT,
    applied_retention_days INTEGER,
    applied_cold_tier_retention_days INTEGER,
    applied_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS nanostore_retention_run_requests (
    id UUID PRIMARY KEY,
    retention_days INTEGER NOT NULL CHECK (retention_days >= 1 AND retention_days <= 3650),
    requested_by TEXT,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (
        status IN ('pending', 'running', 'completed', 'failed')
    ),
    claimed_by TEXT,
    claimed_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    segments_tombstoned BIGINT NOT NULL DEFAULT 0,
    rows_tombstoned BIGINT NOT NULL DEFAULT 0,
    tombstones_gc_deleted BIGINT NOT NULL DEFAULT 0,
    error_message TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_nanostore_retention_run_requests_pending
    ON nanostore_retention_run_requests (created_at)
    WHERE status = 'pending';
