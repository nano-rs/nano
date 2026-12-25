-- v2.7.3-rc.5 Durable Transactional Outbox for Cross-Domain Risk Signal Emission
-- (open + enterprise, N-1 expand/contract safe, strictly additive & idempotent).
--
-- Replaces fragile in-process / pre-emit CAS / post-commit inference with a single
-- durable Postgres outbox table so:
--   1. Risk emissions are never silently lost on crash, timeout, or transport outage.
--   2. Tier upgrades emit only exact positive deltas (`target_score - emitted_score`).
--   3. Per-entity 24h AI-derived risk caps (`MAX_DERIVED_RISK_PER_ENTITY_24H`) are
--      enforced consistently across horizontally scaled replicas.

SET LOCAL lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS risk_signal_outbox (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id TEXT NOT NULL DEFAULT 'default',
    source_kind TEXT NOT NULL CHECK (source_kind IN ('baseline_episode', 'hunt_lead')),
    source_id UUID NOT NULL,
    entity TEXT NOT NULL,
    target_score INTEGER NOT NULL CHECK (target_score > 0),
    emitted_score INTEGER NOT NULL DEFAULT 0 CHECK (emitted_score >= 0),
    payload_json JSONB NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'delivered', 'failed')),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT risk_signal_outbox_unique_source UNIQUE (tenant_id, source_kind, source_id)
);

CREATE INDEX IF NOT EXISTS idx_risk_signal_outbox_status_next_attempt
    ON risk_signal_outbox (status, next_attempt_at);

CREATE INDEX IF NOT EXISTS idx_risk_signal_outbox_tenant_entity_updated
    ON risk_signal_outbox (tenant_id, lower(entity), updated_at DESC);
