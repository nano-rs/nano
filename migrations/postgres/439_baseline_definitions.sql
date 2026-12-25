-- SPDX-License-Identifier: AGPL-3.0-or-later
-- 2.7.3 GA: Dynamic Baseline Definitions & `baselines.main` signed content pack registry.
--
-- N-1 expand/contract compatible: strictly additive DDL so existing 2.7.2 / 2.7.3-rc.1
-- binaries continue running unchanged during rolling upgrades.
SET LOCAL lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS baseline_definitions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id TEXT NOT NULL DEFAULT 'default',
    slug TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    origin TEXT NOT NULL CHECK (origin IN ('builtin', 'channel', 'custom')),
    channel_id TEXT,
    upstream_sha TEXT,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    family TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('categorical', 'rate_burst', 'volume', 'cardinality')),
    privileged BOOLEAN NOT NULL DEFAULT FALSE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    shadow BOOLEAN NOT NULL DEFAULT FALSE,
    default_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    default_shadow BOOLEAN NOT NULL DEFAULT FALSE,
    spec_json JSONB,
    updated_by TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, slug)
);

CREATE INDEX IF NOT EXISTS idx_baseline_definitions_tenant_origin
    ON baseline_definitions (tenant_id, origin);
CREATE INDEX IF NOT EXISTS idx_baseline_definitions_tenant_enabled
    ON baseline_definitions (tenant_id, enabled);
