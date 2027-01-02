-- SPDX-License-Identifier: AGPL-3.0-or-later
-- NAN-6533: Per-Tenant Near-Real-Time (NRT) Entity Fusion & Autonomous Wake
-- Settings.
--
-- Open-core (AGPL-3.0-or-later): `EntityFusionWorker` reads `fusion_mode`
-- (`active` default at GA, `shadow`, or `off`) across ALL tiers including
-- open-core and Included-AI hosted plans. AI wake cap columns live alongside
-- on the same tenant settings row so settings reads/writes stay atomic while
-- enterprise AI gate/wake execution tables live in `migrations/postgres-enterprise/`.
--
-- Strictly additive & idempotent (N-1 expand/contract safe): creates a single
-- new table and seeds the default tenant row without modifying existing tables.

SET LOCAL lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS nrt_fusion_settings (
    tenant_id TEXT PRIMARY KEY DEFAULT 'default',
    fusion_mode TEXT NOT NULL DEFAULT 'active' CHECK (
        fusion_mode IN ('active', 'shadow', 'off')
    ),
    nrt_ai_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    -- Default $20.00/day (2000 cents); user-editable from $0.00 to $500.00/day.
    nrt_ai_daily_budget_cents INTEGER NOT NULL DEFAULT 2000 CHECK (
        nrt_ai_daily_budget_cents >= 0 AND nrt_ai_daily_budget_cents <= 50000
    ),
    max_gate_calls_per_day INTEGER NOT NULL DEFAULT 1500 CHECK (
        max_gate_calls_per_day >= 0 AND max_gate_calls_per_day <= 50000
    ),
    max_wakes_per_day INTEGER NOT NULL DEFAULT 200 CHECK (
        max_wakes_per_day >= 0 AND max_wakes_per_day <= 5000
    ),
    max_wakes_per_entity_24h INTEGER NOT NULL DEFAULT 3 CHECK (
        max_wakes_per_entity_24h >= 0 AND max_wakes_per_entity_24h <= 50
    ),
    -- 25% of daily cap reserved strictly for critical / high-diversity chains.
    critical_reserve_pct SMALLINT NOT NULL DEFAULT 25 CHECK (
        critical_reserve_pct >= 0 AND critical_reserve_pct <= 50
    ),
    -- Deterministic blind human audit sample percentage for gate hold/drop decisions.
    blind_audit_sample_pct SMALLINT NOT NULL DEFAULT 5 CHECK (
        blind_audit_sample_pct >= 0 AND blind_audit_sample_pct <= 25
    ),
    updated_by UUID,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO nrt_fusion_settings (tenant_id)
VALUES ('default')
ON CONFLICT (tenant_id) DO NOTHING;
