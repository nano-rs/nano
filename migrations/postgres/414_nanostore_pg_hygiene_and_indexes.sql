-- D30-16 (F-08): Idempotent PostgreSQL operational hygiene indexes & autovacuum tuning.
-- Uses `to_regclass(...) IS NOT NULL` guards so fresh clusters migrate cleanly even before
-- `nanostore_ingest_quota` and `nanostore_segments` are lazily initialized by NanoStore.

DO $$
BEGIN
    IF to_regclass('public.nanostore_ingest_quota') IS NOT NULL THEN
        EXECUTE '
            CREATE INDEX IF NOT EXISTS idx_nanostore_ingest_quota_window
                ON public.nanostore_ingest_quota (window_start_ms)
        ';
        EXECUTE '
            ALTER TABLE public.nanostore_ingest_quota
                SET (
                    autovacuum_vacuum_scale_factor = 0.05,
                    autovacuum_analyze_scale_factor = 0.02
                )
        ';
    END IF;
END
$$;

DO $$
BEGIN
    IF to_regclass('public.nanostore_segments') IS NOT NULL THEN
        -- Hot-L2 partial index accelerating tier-offload / retention scans over active
        -- compacted hot segments ordered by `max_event_time_ms` without scanning cold rows.
        EXECUTE '
            CREATE INDEX IF NOT EXISTS idx_nanostore_segments_hot_l2_time
                ON public.nanostore_segments (max_event_time_ms ASC)
                WHERE tombstoned_at_ms IS NULL AND tier = ''hot'' AND compaction_level = 2
        ';
        EXECUTE '
            ALTER TABLE public.nanostore_segments
                SET (
                    autovacuum_vacuum_scale_factor = 0.05,
                    autovacuum_analyze_scale_factor = 0.02
                )
        ';
    END IF;
END
$$;
