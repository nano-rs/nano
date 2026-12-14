-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Stateless Multi-VM NanoStore Ingest HPA Control Plane, Dynamic Node Membership,
-- PG-backed Tier-0 Signal Queue, and Multi-Replica GDPR Erasure Acknowledgements.
--
-- Enables safe HorizontalPodAutoscaler scaling on the `nanostore-ingest` StatefulSet
-- without losing pushed control-plane state, Tier-0 real-time signals, token usage
-- accounting, or GDPR physical erasure guarantees across dynamically scaled pods.
-- Strictly additive, forward-only, idempotent (N-1 expand/contract safe).

-- 1. Authoritative canonical control-plane state snapshots for domains that require
--    API-side compilation or secret hashing (dynamic ingest tokens, compiled Tier-0
--    rules, compiled VRL pipelines, Forge profile overlays). Ingest pods hydrate on
--    boot (gating `/readyz`) and converge via `LISTEN nanostore_control_plane` +
--    periodic version-counter polling.
CREATE TABLE IF NOT EXISTS nanostore_control_state (
    domain TEXT PRIMARY KEY,
    version BIGINT NOT NULL DEFAULT 1,
    payload_json JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Dynamic ingest replica membership / lease table replacing static
--    `NANO_OCSF_INGEST_URLS` blind spots under HPA. Each `--role ingest` pod
--    heartbeats every 10s, transitions to `draining` on SIGTERM, and marks
--    `stopped` on clean shutdown (or `stopped_dirty` with `dirty_pending_retries > 0`
--    if shutdown timed out with unflushed retry batches spilled to its retained PVC).
--    `headroom_json` is reserved for future per-replica headroom aggregation.
CREATE TABLE IF NOT EXISTS nanostore_ingest_nodes (
    node_id TEXT PRIMARY KEY,
    base_url TEXT NOT NULL,
    boot_id TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'starting' CHECK (
        state IN ('starting', 'ready', 'draining', 'stopped', 'stopped_dirty')
    ),
    paused BOOLEAN NOT NULL DEFAULT FALSE,
    control_version BIGINT NOT NULL DEFAULT 0,
    dirty_pending_retries BIGINT NOT NULL DEFAULT 0,
    headroom_json JSONB,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_nanostore_ingest_nodes_state_hb
    ON nanostore_ingest_nodes (state, last_heartbeat_at DESC);

-- 3. Multi-replica durable Tier-0 real-time signal queue. Multi-VM ingest pods
--    batch-flush matched Tier-0 signals (and boot/eviction gap markers) here every
--    ~250ms and on SIGTERM so `NanoSignalProcessor` never loses alerts when HPA
--    adds or removes pods. Lease-based claiming (`claimed_until`) with `attempts`
--    tracking ensures crash-safe at-least-once delivery without poison-pill stalls.
CREATE TABLE IF NOT EXISTS nanostore_tier0_signals (
    id BIGSERIAL PRIMARY KEY,
    node_id TEXT NOT NULL,
    boot_id TEXT NOT NULL DEFAULT '',
    ring_seq BIGINT NOT NULL DEFAULT 0,
    attempts INTEGER NOT NULL DEFAULT 0,
    is_gap_marker BOOLEAN NOT NULL DEFAULT FALSE,
    payload_json JSONB NOT NULL,
    claimed_until TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_nanostore_tier0_signals_dedup
    ON nanostore_tier0_signals (node_id, boot_id, ring_seq)
    WHERE ring_seq > 0;

CREATE INDEX IF NOT EXISTS idx_nanostore_tier0_signals_claim
    ON nanostore_tier0_signals (claimed_until NULLS FIRST, id);

CREATE INDEX IF NOT EXISTS idx_nanostore_tier0_signals_created
    ON nanostore_tier0_signals (created_at);

-- 4. Per-node GDPR physical erasure acknowledgements so multi-replica HPA clusters
--    record verified RAM/WAL scrubs per active/draining ingest pod while dormant
--    retained PVCs scrub recovered WAL & `.retry` records against PG on boot.
CREATE TABLE IF NOT EXISTS nanostore_gdpr_erase_node_acks (
    job_id UUID NOT NULL REFERENCES nanostore_gdpr_erase_jobs(id) ON DELETE CASCADE,
    node_id TEXT NOT NULL,
    acked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (job_id, node_id)
);
