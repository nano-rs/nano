-- SPDX-License-Identifier: AGPL-3.0-or-later
-- nano/etch parser change proposals, downstream impact analysis items, and
-- auto-heal impact policy settings.
--
-- Strictly additive, forward-only, and idempotent (N-1 expand/contract safe).
SET LOCAL lock_timeout = '5s';

-- 1. Extend system_settings with etch auto-heal impact policy controls.
ALTER TABLE system_settings
    ADD COLUMN IF NOT EXISTS etch_auto_heal_impact_policy TEXT NOT NULL DEFAULT 'review_required',
    ADD COLUMN IF NOT EXISTS etch_auto_heal_pivt_auto_migrate BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS etch_auto_heal_migrate_surfaces JSONB NOT NULL DEFAULT '["detection_rule","hunt","dashboard","saved_search","report"]'::jsonb;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
          FROM pg_constraint
         WHERE conname = 'system_settings_etch_auto_heal_impact_policy_check'
           AND conrelid = 'system_settings'::regclass
    ) THEN
        ALTER TABLE system_settings
            ADD CONSTRAINT system_settings_etch_auto_heal_impact_policy_check
            CHECK (etch_auto_heal_impact_policy IN ('review_required', 'pivt_auto_migrate', 'auto_promote_notify'));
    END IF;
END $$;

-- 2. Parser change proposals (gated before promotion when breaking impact exists).
CREATE TABLE IF NOT EXISTS etch_parser_change_proposals (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id TEXT NOT NULL DEFAULT 'default',
    parser_name TEXT NOT NULL,
    source_type TEXT NOT NULL,
    trigger_kind TEXT NOT NULL
        CHECK (trigger_kind IN (
            'auto_heal_drift',
            'auto_heal_quarantine',
            'manual_repair',
            'manual_promote'
        )),
    status TEXT NOT NULL DEFAULT 'pending_review'
        CHECK (status IN (
            'pending_review',
            'promoting',
            'auto_migrating',
            'promoted_auto',
            'promoted_after_review',
            'promoted_pivt_auto',
            'rejected',
            'rolling_back',
            'rollback_failed',
            'rolled_back',
            'superseded'
        )),
    prior_revision INTEGER,
    promoted_revision INTEGER,
    prior_yaml TEXT,
    candidate_yaml TEXT NOT NULL,
    candidate_fingerprints JSONB NOT NULL DEFAULT '[]'::jsonb,
    source_hint TEXT,
    is_builtin_override BOOLEAN NOT NULL DEFAULT FALSE,
    change_reason TEXT NOT NULL DEFAULT '',
    field_diff_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    breaking_count INTEGER NOT NULL DEFAULT 0,
    beneficial_count INTEGER NOT NULL DEFAULT 0,
    pivt_summary TEXT,
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    reviewed_by UUID REFERENCES users(id) ON DELETE SET NULL,
    reviewed_at TIMESTAMPTZ,
    promoted_at TIMESTAMPTZ,
    rolled_back_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_etch_proposals_tenant_status
    ON etch_parser_change_proposals (tenant_id, status, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_etch_proposals_tenant_parser
    ON etch_parser_change_proposals (tenant_id, parser_name, created_at DESC);

-- 3. Per-object downstream impact items linked to a parser change proposal.
CREATE TABLE IF NOT EXISTS etch_parser_impact_items (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    proposal_id UUID NOT NULL REFERENCES etch_parser_change_proposals(id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    object_type TEXT NOT NULL
        CHECK (object_type IN (
            'detection_rule',
            'hunt',
            'dashboard',
            'saved_search',
            'report'
        )),
    object_id UUID NOT NULL,
    sub_object_id TEXT NOT NULL DEFAULT '',
    object_name TEXT NOT NULL,
    owner_id UUID,
    impact_severity TEXT NOT NULL
        CHECK (impact_severity IN (
            'breaking',
            'beneficial',
            'informational'
        )),
    affected_fields JSONB NOT NULL DEFAULT '[]'::jsonb,
    original_query TEXT NOT NULL,
    original_meta_json JSONB,
    proposed_query TEXT,
    proposed_meta_json JSONB,
    rewrite_source TEXT
        CHECK (rewrite_source IS NULL OR rewrite_source IN (
            'deterministic_ast',
            'pivt_ai',
            'manual'
        )),
    rewrite_rationale TEXT,
    validation_status TEXT NOT NULL DEFAULT 'unvalidated'
        CHECK (validation_status IN (
            'unvalidated',
            'passed',
            'failed',
            'skipped'
        )),
    validation_report_json JSONB,
    apply_status TEXT NOT NULL DEFAULT 'pending'
        CHECK (apply_status IN (
            'pending',
            'applying',
            'applied',
            'failed',
            'skipped',
            'rolled_back',
            'rollback_failed',
            'modified_since'
        )),
    applied_at TIMESTAMPTZ,
    apply_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_etch_impact_items_proposal
    ON etch_parser_impact_items (proposal_id, impact_severity);

CREATE INDEX IF NOT EXISTS idx_etch_impact_items_object
    ON etch_parser_impact_items (object_type, object_id);
