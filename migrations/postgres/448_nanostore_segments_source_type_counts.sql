-- NAN-6193: Persist exact per-source_type_id row counts on `nanostore_segments` so Multi-VM
-- source health, activity, hourly series, and telemetry overview resolve wholly-contained
-- segments from catalog metadata with ZERO remote `.seg` downloads.
--
-- Strictly additive & N-1 expand/contract safe:
-- - `ADD COLUMN IF NOT EXISTS ... NOT NULL DEFAULT '{}'::jsonb` is O(1) metadata-only in PG 11+.
-- - Old N-1 binaries ignore the new column cleanly; new N binaries infer single-source legacy
--   rows (`{}`) via `CatalogSegmentRecord::effective_source_type_counts()`.
-- - Guarded by `to_regclass('public.nanostore_segments') IS NOT NULL` so fresh clusters migrate
--   cleanly before NanoStore lazily initializes `nanostore_segments`.

DO $$
BEGIN
    IF to_regclass('public.nanostore_segments') IS NOT NULL THEN
        EXECUTE '
            ALTER TABLE public.nanostore_segments
                ADD COLUMN IF NOT EXISTS source_type_counts JSONB NOT NULL DEFAULT ''{}''::jsonb
        ';
    END IF;
END
$$;
