-- SPDX-License-Identifier: AGPL-3.0-or-later
-- NAN-6445: Deterministic 5% blind audit sampling & live precision tracking for
-- Tier-1 Decision AI auto-deflections across Cases, Hunts, and Baselines.
--
-- Strictly additive & idempotent (N-1 expand/contract safe): creates a single
-- new table + indexes without modifying or dropping any existing table/column.
SET LOCAL lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS decision_ai_audit_samples (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    surface TEXT NOT NULL CHECK (surface IN ('case', 'hunt_lead', 'baseline')),
    entity_id UUID NOT NULL,
    rule_id UUID,
    tier1_verdict TEXT NOT NULL,
    tier1_confidence DOUBLE PRECISION,
    tier1_provider TEXT,
    tier1_model TEXT,
    outcome TEXT NOT NULL DEFAULT 'pending'
        CHECK (outcome IN ('pending', 'agreed_fp', 'overturned_tp', 'inconclusive')),
    reviewed_by_kind TEXT
        CHECK (reviewed_by_kind IS NULL OR reviewed_by_kind IN ('tier2_ai', 'human')),
    reviewed_by_user_id UUID,
    overturn_reason TEXT,
    sampled_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolved_at TIMESTAMPTZ,
    UNIQUE (surface, entity_id)
);

CREATE INDEX IF NOT EXISTS idx_decision_ai_audit_samples_sampled_outcome
    ON decision_ai_audit_samples (sampled_at DESC, outcome);

CREATE INDEX IF NOT EXISTS idx_decision_ai_audit_samples_surface_outcome
    ON decision_ai_audit_samples (surface, outcome);
