-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Persist `is_builtin_override` on `forged_parsers` so PG->ingest reconciliation
-- passes `is_repair = true` instead of hitting HTTP 422 `builtin_collision` after
-- ingest restarts, and persist `nano/etch` auto-heal exponential backoff /
-- circuit-breaker state across restarts and leader failovers.
--
-- Strictly additive, forward-only, and idempotent (N-1 expand/contract safe).
SET LOCAL lock_timeout = '5s';

ALTER TABLE forged_parsers
    ADD COLUMN IF NOT EXISTS is_builtin_override BOOLEAN NOT NULL DEFAULT FALSE;

COMMENT ON COLUMN forged_parsers.is_builtin_override IS
    'True when this forged parser row is an authorized tenant-scoped repair override of a built-in parser; reconciler passes is_repair=true so restarted ingest pods accept it instead of 422 builtin_collision';

CREATE TABLE IF NOT EXISTS etch_auto_heal_backoff (
    tenant_id TEXT NOT NULL,
    target_key TEXT NOT NULL,
    consecutive_failures INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
    next_retry_after TIMESTAMPTZ NOT NULL,
    circuit_open_until TIMESTAMPTZ,
    last_sample_hash TEXT,
    last_error TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, target_key)
);

CREATE INDEX IF NOT EXISTS idx_etch_auto_heal_backoff_next_retry
    ON etch_auto_heal_backoff (next_retry_after);

COMMENT ON TABLE etch_auto_heal_backoff IS
    'Durable per-(tenant, target_key) exponential backoff and circuit-breaker state for nano/etch autonomous self-healing across restarts and leader failovers';
