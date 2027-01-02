-- SPDX-License-Identifier: AGPL-3.0-or-later
-- NAN-6532: Zero-LLM Cross-Family Entity Fusion Memory, Durable Case Storm
-- Breaker Buckets, MSSP Fleet Sensor Storm Tracking, and Shared Stateful
-- Sensor Scan-Byte Ledger.
--
-- Open-core (AGPL-3.0-or-later): deterministic zero-LLM fusion runs across ALL
-- tiers including open-core and Included-AI hosted plans.
--
-- Strictly additive & idempotent (N-1 expand/contract safe): creates new tables
-- and indexes only; never modifies or drops existing tables or columns.

SET LOCAL lock_timeout = '5s';

-- 1. Per-(tenant, scope, entity, family) observation state.
--    Repeats update in-place via ON CONFLICT DO UPDATE:
--      * 1 vote per family per entity
--      * 1 underlying origin_id counted once (bounded seen_origin_ids ring)
--      * retains earliest first_event_time, latest last_event_time,
--        latest last_arrival_time, and up to 20 strongest evidence IDs.
CREATE TABLE IF NOT EXISTS entity_fusion_observations (
    tenant_id TEXT NOT NULL DEFAULT 'default',
    scope_hash TEXT NOT NULL DEFAULT 'public',
    entity_type TEXT NOT NULL CHECK (entity_type IN ('device', 'user', 'workload', 'ip')),
    entity_key TEXT NOT NULL,
    family TEXT NOT NULL CHECK (family IN (
        'execution',
        'identity_session',
        'credential_abuse',
        'privilege_grant',
        'lateral_fanout',
        'cluster_access',
        'cloud_exfil',
        'tampering',
        'critical_tripwire'
    )),
    domain TEXT NOT NULL,
    first_event_time TIMESTAMPTZ NOT NULL,
    last_event_time TIMESTAMPTZ NOT NULL,
    last_arrival_time TIMESTAMPTZ NOT NULL,
    evidence_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    origin_id TEXT NOT NULL,
    seen_origin_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    event_time_samples JSONB NOT NULL DEFAULT '[]'::jsonb,
    producer_lineage TEXT NOT NULL,
    observation_count BIGINT NOT NULL DEFAULT 1,
    max_severity SMALLINT NOT NULL DEFAULT 1,
    critical_tripwire_approved BOOLEAN NOT NULL DEFAULT FALSE,
    sensor_id TEXT,
    source_types TEXT[] NOT NULL DEFAULT '{}',
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, scope_hash, entity_type, entity_key, family)
);

CREATE INDEX IF NOT EXISTS idx_entity_fusion_obs_entity_event_time
    ON entity_fusion_observations (tenant_id, scope_hash, entity_type, entity_key, last_event_time DESC);

CREATE INDEX IF NOT EXISTS idx_entity_fusion_obs_tenant_last_event
    ON entity_fusion_observations (tenant_id, last_event_time DESC);

-- 2. Compact per-(tenant, scope, entity) fusion state.
--    Bounded capacity policy: up to 50,000 rows per tenant (~50 MB), evicting
--    lowest-priority non-armed rows first.
CREATE TABLE IF NOT EXISTS entity_fusion_state (
    tenant_id TEXT NOT NULL DEFAULT 'default',
    scope_hash TEXT NOT NULL DEFAULT 'public',
    entity_type TEXT NOT NULL CHECK (entity_type IN ('device', 'user', 'workload', 'ip')),
    entity_key TEXT NOT NULL,
    families_seen TEXT[] NOT NULL DEFAULT '{}',
    domains_seen TEXT[] NOT NULL DEFAULT '{}',
    first_event_time TIMESTAMPTZ NOT NULL,
    last_event_time TIMESTAMPTZ NOT NULL,
    last_arrival_time TIMESTAMPTZ NOT NULL,
    status TEXT NOT NULL DEFAULT 'cold' CHECK (
        status IN ('cold', 'warm', 'armed', 'alerted', 'cooldown')
    ),
    linked_case_id UUID,
    revision BIGINT NOT NULL DEFAULT 1,
    alerted_families TEXT[] NOT NULL DEFAULT '{}',
    suppressed_families TEXT[] NOT NULL DEFAULT '{}',
    suppressed_until TIMESTAMPTZ,
    wake_count_24h INTEGER NOT NULL DEFAULT 0,
    last_wake_at TIMESTAMPTZ,
    session_links JSONB NOT NULL DEFAULT '[]'::jsonb,
    visibility_scope JSONB NOT NULL DEFAULT '{"visibility":"public","group_ids":[],"source_types":[]}'::jsonb,
    priority_score INTEGER NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, scope_hash, entity_type, entity_key)
);

CREATE INDEX IF NOT EXISTS idx_entity_fusion_state_eviction
    ON entity_fusion_state (tenant_id, status, priority_score ASC, last_arrival_time ASC);

CREATE INDEX IF NOT EXISTS idx_entity_fusion_state_linked_case
    ON entity_fusion_state (linked_case_id)
    WHERE linked_case_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_entity_fusion_state_status_updated
    ON entity_fusion_state (tenant_id, status, updated_at DESC);

-- 3. Shadow-mode decision audit table.
--    Records would_alert / would_investigate / would_update_case transitions
--    without mutating analyst alerts or cases.
CREATE TABLE IF NOT EXISTS entity_fusion_shadow_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id TEXT NOT NULL DEFAULT 'default',
    scope_hash TEXT NOT NULL DEFAULT 'public',
    entity_type TEXT NOT NULL,
    entity_key TEXT NOT NULL,
    decision_kind TEXT NOT NULL CHECK (
        decision_kind IN ('would_alert', 'would_investigate', 'would_update_case')
    ),
    trigger_rule TEXT NOT NULL,
    families TEXT[] NOT NULL DEFAULT '{}',
    domains TEXT[] NOT NULL DEFAULT '{}',
    arrival_to_decision_ms BIGINT NOT NULL DEFAULT 0,
    evidence_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    session_links JSONB NOT NULL DEFAULT '[]'::jsonb,
    source_types TEXT[] NOT NULL DEFAULT '{}',
    event_time TIMESTAMPTZ NOT NULL,
    arrival_time TIMESTAMPTZ NOT NULL,
    decided_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_entity_fusion_shadow_tenant_decided
    ON entity_fusion_shadow_events (tenant_id, decided_at DESC);

CREATE INDEX IF NOT EXISTS idx_entity_fusion_shadow_entity
    ON entity_fusion_shadow_events (tenant_id, entity_type, entity_key, decided_at DESC);

-- 4. Durable CaseStormBreaker bucket counters shared across restarts & replicas,
--    partitioned by lane so noisy single-rule storms ('standard': 20/15m) can
--    never exhaust the dedicated >=3-family chain reserve ('high_diversity_chain': 10/15m).
CREATE TABLE IF NOT EXISTS case_storm_breaker_buckets (
    tenant_id TEXT NOT NULL DEFAULT 'global',
    lane TEXT NOT NULL DEFAULT 'standard' CHECK (
        lane IN ('standard', 'high_diversity_chain')
    ),
    rule_id UUID NOT NULL,
    window_bucket BIGINT NOT NULL,
    window_secs INTEGER NOT NULL DEFAULT 900,
    new_case_count INTEGER NOT NULL DEFAULT 0,
    overflow_attempts BIGINT NOT NULL DEFAULT 0,
    rolled_up_count BIGINT NOT NULL DEFAULT 0,
    grouping_key TEXT,
    rollup_case_id UUID,
    rollup_case_number BIGINT,
    window_started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_new_case_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, lane, rule_id, window_bucket)
);

CREATE INDEX IF NOT EXISTS idx_case_storm_breaker_buckets_updated
    ON case_storm_breaker_buckets (updated_at);

-- 5. MSSP cross-tenant fleet sensor storm detector (5+ distinct tenants within
--    10 minutes collapses a noisy non-critical sensor; critical tripwires and
--    >=3-family chains remain exempt).
CREATE TABLE IF NOT EXISTS fusion_fleet_sensor_hits (
    sensor_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    bucket_minute BIGINT NOT NULL,
    hit_count BIGINT NOT NULL DEFAULT 1,
    is_critical BOOLEAN NOT NULL DEFAULT FALSE,
    first_hit_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_hit_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (sensor_id, tenant_id, bucket_minute)
);

CREATE INDEX IF NOT EXISTS idx_fusion_fleet_sensor_hits_window
    ON fusion_fleet_sensor_hits (sensor_id, bucket_minute DESC);

CREATE INDEX IF NOT EXISTS idx_fusion_fleet_sensor_hits_last_hit
    ON fusion_fleet_sensor_hits (last_hit_at);

-- 6. Shared daily scan-byte ledger for stateful 5-minute sensors.
--    Enforces <= 128 MiB/run and <= 288 GiB/day per tenant across all stateful
--    sensors combined.
CREATE TABLE IF NOT EXISTS fusion_scan_ledger (
    tenant_id TEXT NOT NULL DEFAULT 'default',
    utc_day DATE NOT NULL,
    bytes_scanned BIGINT NOT NULL DEFAULT 0,
    run_count BIGINT NOT NULL DEFAULT 0,
    throttled_runs BIGINT NOT NULL DEFAULT 0,
    last_sensor_id TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, utc_day)
);

-- 7. Durable watermarks for EntityFusionWorker dual-backend ingestion streams
--    (entity_fusion_inbox append-only fan-out, ClickHouse signals + ocsf_logs
--    fallback streams, and stateful 5-minute sensor passes).
CREATE TABLE IF NOT EXISTS fusion_worker_watermarks (
    stream_key TEXT PRIMARY KEY,
    cursor_ts TIMESTAMPTZ,
    cursor_seq BIGINT NOT NULL DEFAULT 0,
    cursor_id TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 8. Append-only entity fusion inbox populated via best-effort fan-out from
--    BOTH NanoSignalEngine (Single-VM HTTP ring + Multi-VM PG Tier-0 + Tier-1)
--    AND ClickHouse SignalProcessor / FindingLogger.
--    Decouples fusion ingestion from destructive 250ms Tier-0/outbox work
--    queues while preserving already-resolved rule case_visibility,
--    detection_rule_case_groups, and real F-34 origin_source_types.
CREATE TABLE IF NOT EXISTS entity_fusion_inbox (
    id BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    rule_id UUID,
    rule_name TEXT NOT NULL,
    sensor_id TEXT,
    producer_lineage TEXT NOT NULL,
    event_time TIMESTAMPTZ NOT NULL,
    arrival_time TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    origin_id TEXT NOT NULL,
    evidence_id TEXT NOT NULL,
    class_uid BIGINT,
    event_code TEXT,
    severity SMALLINT NOT NULL DEFAULT 2,
    entity_type TEXT,
    entity_key TEXT,
    case_visibility TEXT NOT NULL DEFAULT 'public',
    case_group_ids UUID[] NOT NULL DEFAULT '{}',
    origin_source_types TEXT[] NOT NULL DEFAULT '{}',
    payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_entity_fusion_inbox_created_at
    ON entity_fusion_inbox (created_at);
