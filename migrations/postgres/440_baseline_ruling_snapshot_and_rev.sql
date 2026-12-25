-- SPDX-License-Identifier: AGPL-3.0-or-later
-- 2.7.3 GA Ship-Fix: Optimistic concurrency revision on `baseline_episodes`,
-- immutable ruled-behavior snapshots on `baseline_episode_rulings`, correlator
-- same-millisecond tiebreaker cursor on `baseline_correlator_watermarks`, and
-- deleted custom definition version continuity (`baseline_definition_deleted_versions`).
--
-- N-1 expand/contract compatible: strictly additive DDL so existing 2.7.2 /
-- 2.7.3-rc.1 binaries continue running unchanged during rolling upgrades.
SET LOCAL lock_timeout = '5s';

-- 1. Monotonic per-episode revision for optimistic concurrency between the
--    correlator and `behavior_triage` (prevents mid-triage merges from being
--    silently overwritten by stale triage outcomes).
ALTER TABLE baseline_episodes
    ADD COLUMN IF NOT EXISTS revision BIGINT NOT NULL DEFAULT 1;

-- 2. Immutable snapshot of exact `(relation::object)` behavior tokens present
--    on the episode at the moment a human analyst recorded a ruling, so
--    subsequent merges over the 90-day precedent window can never retroactively
--    expand what the human ruled benign.
ALTER TABLE baseline_episode_rulings
    ADD COLUMN IF NOT EXISTS ruled_behaviors_json JSONB;

-- 3. Tiebreaker UID paired with `last_ingest_time_ms` on the correlator backlog
--    cursor so >5,000 deviations arriving within the same millisecond are never
--    skipped across pages or ticks.
ALTER TABLE baseline_correlator_watermarks
    ADD COLUMN IF NOT EXISTS last_deviation_uid TEXT NOT NULL DEFAULT '';

-- 4. Track the highest deleted version per `(tenant_id, slug)` for custom
--    baseline definitions so delete-then-recreate increments past prior ledger
--    namespaces (`{slug}::v{ver}::`) instead of inheriting stale v1 state.
CREATE TABLE IF NOT EXISTS baseline_definition_deleted_versions (
    tenant_id TEXT NOT NULL,
    slug TEXT NOT NULL,
    max_version INTEGER NOT NULL DEFAULT 1 CHECK (max_version >= 1),
    deleted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, slug)
);

-- 5. Align untouched seeded `web.client_cluster_route` built-in rows with
--    `nano-spool`'s `BehaviorRelation::WebClientClusterRoute::is_shadow() == true`
--    default without touching rows explicitly edited by an operator.
UPDATE baseline_definitions
   SET default_shadow = TRUE,
       shadow = TRUE,
       updated_at = NOW()
 WHERE origin = 'builtin'
   AND slug = 'web.client_cluster_route'
   AND default_shadow = FALSE
   AND shadow = FALSE
   AND updated_by IS NULL;
