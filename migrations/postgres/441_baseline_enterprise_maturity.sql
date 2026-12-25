-- v2.7.3-rc.5 Enterprise Baselining Maturity (open + enterprise, N-1 expand/contract safe).
--
-- Strictly additive DDL:
--   1. Covering index on baseline_episode_rulings for fast 30d Precision@Escalation rollups.
--   2. baseline_entity_tags: structured Tier-0 crown-jewel & behavioral cohort registry.
--   3. baseline_change_windows: scheduled maintenance / deploy windows wired into
--      BenignCheckInputs (active_analyst_window_ref / deploy_marker_ref).
--   4. Additive columns on baseline_episodes for fused weak-signal detections, asset_tier,
--      and entity_cohort.

SET LOCAL lock_timeout = '5s';

CREATE INDEX IF NOT EXISTS idx_baseline_episode_rulings_tenant_ruled_at
    ON baseline_episode_rulings (tenant_id, ruled_at DESC);

CREATE TABLE IF NOT EXISTS baseline_entity_tags (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id TEXT NOT NULL DEFAULT 'default',
    entity_kind TEXT NOT NULL CHECK (
        entity_kind IN ('host', 'user', 'ip', 'service', 'principal', 'domain', 'app')
    ),
    entity_value TEXT NOT NULL,
    tier TEXT NOT NULL DEFAULT 'standard' CHECK (
        tier IN ('tier0', 'tier1', 'standard')
    ),
    cohort TEXT,
    notes TEXT,
    created_by UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_baseline_entity_tags_unique
    ON baseline_entity_tags (tenant_id, entity_kind, lower(entity_value));

CREATE INDEX IF NOT EXISTS idx_baseline_entity_tags_tenant_tier
    ON baseline_entity_tags (tenant_id, tier);

CREATE TABLE IF NOT EXISTS baseline_change_windows (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id TEXT NOT NULL DEFAULT 'default',
    title TEXT NOT NULL,
    window_kind TEXT NOT NULL DEFAULT 'change' CHECK (
        window_kind IN ('change', 'deploy')
    ),
    scope_kind TEXT NOT NULL CHECK (
        scope_kind IN ('tenant', 'cohort', 'entity', 'relation')
    ),
    scope_value TEXT NOT NULL,
    starts_at TIMESTAMPTZ NOT NULL,
    ends_at TIMESTAMPTZ NOT NULL CHECK (ends_at > starts_at),
    reason TEXT,
    created_by UUID NOT NULL,
    cancelled_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_baseline_change_windows_active
    ON baseline_change_windows (tenant_id, starts_at, ends_at)
    WHERE cancelled_at IS NULL;

ALTER TABLE baseline_episodes
    ADD COLUMN IF NOT EXISTS fused_signals_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS asset_tier TEXT,
    ADD COLUMN IF NOT EXISTS entity_cohort TEXT;
