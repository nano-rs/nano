-- Idempotent migration for NanoStore detection watermarks, reconcile gaps, and findings outbox
-- (Carbon-18 P1-6: eliminates runtime CREATE TABLE DDL so least-privilege PG roles and concurrent
-- API/Jobs startups converge deterministically).

CREATE TABLE IF NOT EXISTS nanostore_tier0_watermarks (
    endpoint_url TEXT PRIMARY KEY,
    last_seq BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    boot_id TEXT,
    durable_through_ms BIGINT NOT NULL DEFAULT 0
);

ALTER TABLE nanostore_tier0_watermarks
    ADD COLUMN IF NOT EXISTS boot_id TEXT,
    ADD COLUMN IF NOT EXISTS durable_through_ms BIGINT NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS nanostore_tier0_reconcile_gaps (
    id TEXT PRIMARY KEY,
    gap_start_ms BIGINT NOT NULL,
    reason TEXT NOT NULL,
    detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    reconciled_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS nanostore_findings_outbox (
    id BIGSERIAL PRIMARY KEY,
    tenant_hdr TEXT,
    finding JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS nanostore_tier1_backcheck_watermarks (
    segment_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    window_start_ms BIGINT NOT NULL,
    segment_completed BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (segment_id, rule_id, window_start_ms)
);

CREATE INDEX IF NOT EXISTS idx_nanostore_tier1_backcheck_watermarks_segment
    ON nanostore_tier1_backcheck_watermarks (segment_id);
