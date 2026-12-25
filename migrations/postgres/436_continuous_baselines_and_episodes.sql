-- SPDX-License-Identifier: AGPL-3.0-or-later
-- 2.7.3-rc.1 WS-D: Continuous OCSF Baselines — behavioral rule pinning,
-- non-transitive hub-safe episodes, human-only ground-truth rulings,
-- per-source late-arrival watermarks, and triage trip leases.
--
-- N-1 expand/contract compatible: strictly additive DDL so existing 2.7.2
-- binaries continue running unchanged during rolling upgrades.
-- Zero raw log copies or PII payloads are persisted in Postgres: episodes store
-- statistical measurement summaries + exemplar event UID references only.
SET LOCAL lock_timeout = '5s';

-- 1. Pin behavioral detection rules (`dataset = 'deviations'`) to the baseline
--    formula/canonicalizer semantic version (`NULL` for non-deviations rules),
--    and expand `detection_rules_dataset_check` to admit `'deviations'`.
ALTER TABLE detection_rules
    ADD COLUMN IF NOT EXISTS baseline_version INTEGER;

ALTER TABLE detection_rules
    DROP CONSTRAINT IF EXISTS detection_rules_dataset_check;

ALTER TABLE detection_rules
    ADD CONSTRAINT detection_rules_dataset_check
        CHECK (dataset IS NULL OR dataset IN ('logs', 'spans', 'metrics', 'risk', 'deviations')) NOT VALID;

ALTER TABLE detection_rules
    VALIDATE CONSTRAINT detection_rules_dataset_check;

-- 2. Correlated behavioral anomaly episodes (metadata + statistical summaries +
--    exemplar event UID references ONLY — zero raw event bodies in Postgres).
CREATE TABLE IF NOT EXISTS baseline_episodes (
    id UUID PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    fingerprint TEXT NOT NULL,
    title TEXT NOT NULL,
    primary_subject TEXT NOT NULL,
    primary_subject_kind TEXT NOT NULL,
    families TEXT[] NOT NULL DEFAULT '{}',
    relations TEXT[] NOT NULL DEFAULT '{}',
    deviation_count INTEGER NOT NULL DEFAULT 0,
    max_surprise_bits DOUBLE PRECISION NOT NULL DEFAULT 0,
    priority_score DOUBLE PRECISION NOT NULL DEFAULT 0,
    coverage TEXT NOT NULL DEFAULT 'none',
    active_days INTEGER NOT NULL DEFAULT 0,
    shadow BOOLEAN NOT NULL DEFAULT FALSE,
    privileged BOOLEAN NOT NULL DEFAULT FALSE,
    status TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'triaging', 'annotated', 'escalated', 'dismissed', 'resolved')),
    origin_source_types TEXT[] NOT NULL DEFAULT '{}',
    exemplar_event_uids TEXT[] NOT NULL DEFAULT '{}',
    first_seen TIMESTAMPTZ NOT NULL,
    last_seen TIMESTAMPTZ NOT NULL,
    measurements_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    benign_checks_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    triage_summary TEXT,
    triage_verdict TEXT,
    triage_packet_json JSONB,
    triaged_at TIMESTAMPTZ,
    case_id TEXT,
    suggested_rule_id UUID,
    baseline_version INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_baseline_episodes_tenant_fingerprint
    ON baseline_episodes (tenant_id, fingerprint);

CREATE INDEX IF NOT EXISTS idx_baseline_episodes_tenant_status_last_seen
    ON baseline_episodes (tenant_id, status, last_seen DESC);

CREATE INDEX IF NOT EXISTS idx_baseline_episodes_tenant_last_seen
    ON baseline_episodes (tenant_id, last_seen DESC);

CREATE INDEX IF NOT EXISTS idx_baseline_episodes_tenant_subject_last_seen
    ON baseline_episodes (tenant_id, primary_subject, last_seen DESC);

-- 3. Human-only ground-truth rulings feeding `prior_human_ruling` checks and
--    eval calibration (AI closures are NEVER written here).
CREATE TABLE IF NOT EXISTS baseline_episode_rulings (
    id UUID PRIMARY KEY,
    episode_id UUID NOT NULL REFERENCES baseline_episodes(id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    fingerprint TEXT NOT NULL,
    primary_subject TEXT NOT NULL,
    verdict TEXT NOT NULL CHECK (verdict IN ('true_positive', 'benign', 'needs_review')),
    reason TEXT,
    ruled_by UUID NOT NULL,
    ruled_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_baseline_episode_rulings_tenant_fingerprint
    ON baseline_episode_rulings (tenant_id, fingerprint, ruled_at DESC);

CREATE INDEX IF NOT EXISTS idx_baseline_episode_rulings_tenant_subject
    ON baseline_episode_rulings (tenant_id, primary_subject, ruled_at DESC);

CREATE INDEX IF NOT EXISTS idx_baseline_episode_rulings_episode
    ON baseline_episode_rulings (episode_id, ruled_at DESC);

-- 4. Per-(tenant, source_type) watermarks for the episode correlator with a
--    30-minute late-arrival overlap buffer for CloudTrail / pull-connector lag.
CREATE TABLE IF NOT EXISTS baseline_correlator_watermarks (
    tenant_id TEXT NOT NULL DEFAULT 'default',
    source_type TEXT NOT NULL,
    last_event_time_ms BIGINT NOT NULL DEFAULT 0,
    last_ingest_time_ms BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, source_type)
);

-- 5. Triage trip lease / retry / token-budget tracking for `behavior_triage`
--    runs (mirrors `agent_detection_trips` for multi-replica SKIP LOCKED safety).
CREATE TABLE IF NOT EXISTS baseline_triage_trips (
    id UUID PRIMARY KEY,
    episode_id UUID NOT NULL UNIQUE REFERENCES baseline_episodes(id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'running', 'completed', 'failed', 'skipped')),
    attempts INTEGER NOT NULL DEFAULT 0,
    leased_by TEXT,
    leased_until TIMESTAMPTZ,
    reserved_tokens INTEGER NOT NULL DEFAULT 12000,
    tokens_used INTEGER NOT NULL DEFAULT 0,
    verdict TEXT,
    escalated BOOLEAN NOT NULL DEFAULT FALSE,
    redaction_flipped BOOLEAN NOT NULL DEFAULT FALSE,
    audit_sampled BOOLEAN NOT NULL DEFAULT FALSE,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_baseline_triage_trips_pending
    ON baseline_triage_trips (status, leased_until, updated_at)
    WHERE status IN ('pending', 'running');
