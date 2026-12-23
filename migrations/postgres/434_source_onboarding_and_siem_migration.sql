-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Resurrected Source Onboarding Tracker (nano/spool + OCSF 1.10) and
-- SIEM Migration Hub (sessions, converted rule proof bundles, and permanent
-- Detection-as-Code positive/negative synthetic rule fixtures).
--
-- Strictly additive, forward-only, and idempotent (N-1 expand/contract safe).
SET LOCAL lock_timeout = '5s';

-- 1. Source Onboarding Tracker: user-owned planning fields; live telemetry is
--    computed dynamically from nano/spool (or ClickHouse) and never stored stale.
CREATE TABLE IF NOT EXISTS source_onboarding_items (
    tenant_id TEXT NOT NULL DEFAULT 'default',
    source_key TEXT NOT NULL
        CHECK (length(btrim(source_key)) BETWEEN 1 AND 100),
    display_name TEXT NOT NULL
        CHECK (length(btrim(display_name)) BETWEEN 1 AND 200),
    vendor TEXT NOT NULL DEFAULT ''
        CHECK (length(vendor) <= 200),
    category TEXT NOT NULL DEFAULT 'other'
        CHECK (length(category) <= 64),
    status TEXT NOT NULL DEFAULT 'planned'
        CHECK (status IN (
            'planned',
            'in_progress',
            'connected',
            'verified',
            'blocked',
            'completed'
        )),
    owner TEXT NOT NULL DEFAULT ''
        CHECK (length(owner) <= 200),
    target_date DATE,
    priority SMALLINT NOT NULL DEFAULT 2
        CHECK (priority BETWEEN 1 AND 3),
    wave TEXT NOT NULL DEFAULT ''
        CHECK (length(wave) <= 200),
    notes TEXT NOT NULL DEFAULT ''
        CHECK (length(notes) <= 10000),
    required_ocsf_classes INTEGER[] NOT NULL DEFAULT '{}',
    linked_log_source_id UUID,
    migrated_rule_ids UUID[] NOT NULL DEFAULT '{}',
    completed_at TIMESTAMPTZ,
    completed_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, source_key)
);

CREATE INDEX IF NOT EXISTS idx_source_onboarding_items_tenant_status
    ON source_onboarding_items (tenant_id, status, priority, source_key);

CREATE UNIQUE INDEX IF NOT EXISTS idx_source_onboarding_items_linked_source
    ON source_onboarding_items (tenant_id, linked_log_source_id)
    WHERE linked_log_source_id IS NOT NULL;

-- 2. SIEM Migration Hub sessions (never stores vendor credentials/tokens; only
--    the redacted scheme://host[:port] origin is recorded for auditability).
CREATE TABLE IF NOT EXISTS siem_migration_sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id TEXT NOT NULL DEFAULT 'default',
    name TEXT NOT NULL
        CHECK (length(btrim(name)) BETWEEN 1 AND 200),
    vendor TEXT NOT NULL
        CHECK (vendor IN (
            'splunk',
            'sentinel',
            'chronicle',
            'elastic',
            'wazuh',
            'datadog',
            'sumo_logic',
            'qradar',
            'sigma'
        )),
    ingest_method TEXT NOT NULL
        CHECK (ingest_method IN ('api_pull', 'manual_paste', 'file_upload')),
    source_endpoint_redacted TEXT,
    skill_version TEXT NOT NULL
        CHECK (length(btrim(skill_version)) BETWEEN 1 AND 64),
    status TEXT NOT NULL DEFAULT 'pulled'
        CHECK (status IN (
            'pulled',
            'converting',
            'reviewed',
            'partially_imported',
            'completed'
        )),
    total_rules INTEGER NOT NULL DEFAULT 0 CHECK (total_rules >= 0),
    verified_exact_count INTEGER NOT NULL DEFAULT 0 CHECK (verified_exact_count >= 0),
    adapted_count INTEGER NOT NULL DEFAULT 0 CHECK (adapted_count >= 0),
    needs_review_count INTEGER NOT NULL DEFAULT 0 CHECK (needs_review_count >= 0),
    imported_count INTEGER NOT NULL DEFAULT 0 CHECK (imported_count >= 0),
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_siem_migration_sessions_tenant_created
    ON siem_migration_sessions (tenant_id, created_at DESC);

-- 3. Per-rule conversion records & complete 4-Gate Synthetic Proof Bundles.
CREATE TABLE IF NOT EXISTS siem_migration_rule_conversions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id UUID NOT NULL REFERENCES siem_migration_sessions(id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    vendor TEXT NOT NULL
        CHECK (vendor IN (
            'splunk',
            'sentinel',
            'chronicle',
            'elastic',
            'wazuh',
            'datadog',
            'sumo_logic',
            'qradar',
            'sigma'
        )),
    vendor_rule_id TEXT NOT NULL
        CHECK (length(btrim(vendor_rule_id)) BETWEEN 1 AND 256),
    vendor_rule_name TEXT NOT NULL
        CHECK (length(btrim(vendor_rule_name)) BETWEEN 1 AND 300),
    vendor_rule_raw TEXT NOT NULL,
    vendor_metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    converted_npl TEXT,
    converted_title TEXT,
    converted_description TEXT,
    converted_severity TEXT
        CHECK (converted_severity IS NULL OR converted_severity IN (
            'critical',
            'high',
            'medium',
            'low',
            'informational'
        )),
    converted_detection_mode TEXT
        CHECK (converted_detection_mode IS NULL OR converted_detection_mode IN (
            'real-time',
            'scheduled'
        )),
    converted_schedule_cron TEXT,
    converted_lookback_minutes INTEGER,
    converted_mitre_tactics TEXT[] NOT NULL DEFAULT '{}',
    converted_mitre_techniques TEXT[] NOT NULL DEFAULT '{}',
    classification TEXT NOT NULL DEFAULT 'pending'
        CHECK (classification IN (
            'pending',
            'verified_exact',
            'adapted_with_notes',
            'needs_review'
        )),
    confidence DOUBLE PRECISION NOT NULL DEFAULT 0.0
        CHECK (confidence >= 0.0 AND confidence <= 1.0),
    adaptation_notes JSONB NOT NULL DEFAULT '[]'::jsonb,
    required_ocsf_classes INTEGER[] NOT NULL DEFAULT '{}',
    required_log_sources TEXT[] NOT NULL DEFAULT '{}',
    proof_bundle_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    imported_rule_id UUID REFERENCES detection_rules(id) ON DELETE SET NULL,
    imported_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_siem_migration_conversions_session
    ON siem_migration_rule_conversions (session_id, created_at ASC);

CREATE INDEX IF NOT EXISTS idx_siem_migration_conversions_tenant_imported
    ON siem_migration_rule_conversions (tenant_id, imported_rule_id)
    WHERE imported_rule_id IS NOT NULL;

-- 4. Permanent Detection-as-Code positive & negative synthetic test fixtures
--    attached to detection rules on import (for regression verification across
--    rule edits and parser upgrades).
CREATE TABLE IF NOT EXISTS detection_rule_synthetic_fixtures (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id TEXT NOT NULL DEFAULT 'default',
    rule_id UUID NOT NULL REFERENCES detection_rules(id) ON DELETE CASCADE,
    fixture_kind TEXT NOT NULL
        CHECK (fixture_kind IN ('positive', 'negative')),
    label TEXT NOT NULL
        CHECK (length(btrim(label)) BETWEEN 1 AND 200),
    rationale TEXT NOT NULL DEFAULT ''
        CHECK (length(rationale) <= 2000),
    events_json JSONB NOT NULL,
    expected_match BOOLEAN NOT NULL,
    last_verified_at TIMESTAMPTZ,
    last_verified_passed BOOLEAN,
    source_migration_conversion_id UUID REFERENCES siem_migration_rule_conversions(id) ON DELETE SET NULL,
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_detection_rule_synthetic_fixtures_rule
    ON detection_rule_synthetic_fixtures (tenant_id, rule_id, fixture_kind);
