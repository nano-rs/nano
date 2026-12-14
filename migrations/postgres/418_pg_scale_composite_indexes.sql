-- SPDX-License-Identifier: AGPL-3.0-or-later
-- v2.5.0-rc.8 (Track 5): Idempotent composite & partial indexes for high-write open-core
-- PostgreSQL tables audited against hot API/console queries and periodic PG hygiene sweeps so
-- joins and retention deletes stay well below the 20s console statement budget weeks after launch.
--
-- Enterprise-overlay tables (`custom_enrichment_runs`, `playbook_runs`) are indexed separately
-- in `migrations/postgres-enterprise/9000186_pg_scale_enterprise_composite_indexes.sql` so fresh
-- open-core installs that later apply the enterprise overlay receive all enterprise indexes.
--
-- Locking note: PostgreSQL's simple query protocol wraps multi-statement `-- no-transaction`
-- files into a single implicit transaction block that rejects `CREATE INDEX CONCURRENTLY`
-- (see migration `396_user_delete_fk_set_null.sql`). Following repo convention (`301`/`416`/`417`),
-- this migration bounds lock acquisition waits via `SET LOCAL lock_timeout = '5s';` so a busy
-- table fails fast and retries on next startup rather than queueing queries indefinitely.
--
-- Every index is guarded with `to_regclass('public.<table>') IS NOT NULL` and
-- `CREATE INDEX IF NOT EXISTS` so fresh installs and upgrades converge cleanly and idempotently.

SET LOCAL lock_timeout = '5s';

-- 1. `alerts`: accelerate per-rule alert lists (`list_by_rule` / `list_by_rule_limited`:
--    `WHERE rule_id = $1 ORDER BY created_at DESC LIMIT $2`), daily rule-stats rollups
--    (`WHERE rule_id IS NOT NULL AND created_at >= ...`), and SIEM health 24h/48h kind
--    rollups (`WHERE created_at >= ... AND kind <> 'hunt_finding'`).
DO $$
BEGIN
    IF to_regclass('public.alerts') IS NOT NULL THEN
        EXECUTE '
            CREATE INDEX IF NOT EXISTS idx_alerts_rule_created
                ON public.alerts (rule_id, created_at DESC)
                WHERE rule_id IS NOT NULL
        ';
        EXECUTE '
            CREATE INDEX IF NOT EXISTS idx_alerts_kind_created
                ON public.alerts (kind, created_at DESC)
        ';
    END IF;
END
$$;

-- 2. `detection_coverage_gaps`: accelerate per-rule 24h health probe
--    (`EXISTS (SELECT 1 FROM detection_coverage_gaps g WHERE g.rule_id = r.id AND g.recorded_at >= ...)`).
DO $$
BEGIN
    IF to_regclass('public.detection_coverage_gaps') IS NOT NULL THEN
        EXECUTE '
            CREATE INDEX IF NOT EXISTS idx_detection_coverage_gaps_rule_recorded
                ON public.detection_coverage_gaps (rule_id, recorded_at DESC)
        ';
    END IF;
END
$$;

-- 3. `notifications`: eliminate full-table scans during periodic notification retention sweeps
--    (`DELETE FROM notifications WHERE (read_at IS NOT NULL AND created_at < ...) OR created_at < ...`).
DO $$
BEGIN
    IF to_regclass('public.notifications') IS NOT NULL THEN
        EXECUTE '
            CREATE INDEX IF NOT EXISTS idx_notifications_created_at
                ON public.notifications (created_at)
        ';
    END IF;
END
$$;

-- 4. `system_health_outbox`: accelerate terminal-row hygiene deletes
--    (`WHERE status IN (''delivered'', ''dead'') AND updated_at < ... LIMIT $1`)
--    and dead-letter health summary counts.
DO $$
BEGIN
    IF to_regclass('public.system_health_outbox') IS NOT NULL THEN
        EXECUTE '
            CREATE INDEX IF NOT EXISTS idx_system_health_outbox_terminal_updated
                ON public.system_health_outbox (status, updated_at)
                WHERE status IN (''delivered'', ''dead'')
        ';
    END IF;
END
$$;

-- 5. `log_source_deployments`: eliminate heap sorts on per-source deployment history
--    (`WHERE log_source_id = $1 ORDER BY deployed_at DESC LIMIT $2`) and feed-monitor
--    `MIN(deployed_at)` probes.
DO $$
BEGIN
    IF to_regclass('public.log_source_deployments') IS NOT NULL THEN
        EXECUTE '
            CREATE INDEX IF NOT EXISTS idx_log_source_deployments_source_deployed
                ON public.log_source_deployments (log_source_id, deployed_at DESC)
        ';
    END IF;
END
$$;

-- 6. `leader_lease_history`: accelerate bounded PG hygiene retention sweeps
--    (`WHERE acquired_at < NOW() - make_interval(days => $2) LIMIT $1`).
DO $$
BEGIN
    IF to_regclass('public.leader_lease_history') IS NOT NULL THEN
        EXECUTE '
            CREATE INDEX IF NOT EXISTS idx_leader_lease_history_acquired_at
                ON public.leader_lease_history (acquired_at)
        ';
    END IF;
END
$$;

-- 7. `storage_migration_jobs`: accelerate leader-resume query over active migrations
--    (`WHERE status = ''running'' ORDER BY created_at ASC`).
DO $$
BEGIN
    IF to_regclass('public.storage_migration_jobs') IS NOT NULL THEN
        EXECUTE '
            CREATE INDEX IF NOT EXISTS idx_storage_migration_jobs_running
                ON public.storage_migration_jobs (created_at ASC)
                WHERE status = ''running''
        ';
    END IF;
END
$$;
