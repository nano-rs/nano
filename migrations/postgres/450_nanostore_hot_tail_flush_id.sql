-- SPDX-License-Identifier: AGPL-3.0-or-later
-- NAN-6224: NanoStore Multi-VM Mirrored In-Memory Hot Tail (Phase 2) flush_id tracking.
--
-- Strictly additive & N-1 expand/contract safe:
-- - `ADD COLUMN IF NOT EXISTS flush_id TEXT` (nullable) is an O(1) metadata-only DDL operation in
--   PostgreSQL 11+ with zero table rewrite and zero lock amplification.
-- - No secondary index is created on `nanostore_segments.flush_id`: no SQL query filters
--   `nanostore_segments` by `flush_id`, and omitting a non-concurrent `CREATE INDEX` avoids taking
--   a `SHARE` lock against live ingest/compactor writes on multi-million-row tables.
-- - `nanostore_committed_flushes` retains recently committed `flush_id`s across rapid L1->L2
--   compaction and tombstone GC so search hot-tail mirrors NEVER double-count compacted flushes
--   during the 60s hot-tail grace window.
-- - Guarded by `to_regclass('public.nanostore_segments') IS NOT NULL` so fresh clusters migrate
--   cleanly before NanoStore lazily initializes `nanostore_segments`.

SET LOCAL lock_timeout = '5s';

DO $$
BEGIN
    IF to_regclass('public.nanostore_segments') IS NOT NULL THEN
        EXECUTE '
            ALTER TABLE public.nanostore_segments
                ADD COLUMN IF NOT EXISTS flush_id TEXT
        ';
    END IF;
END
$$;

CREATE TABLE IF NOT EXISTS public.nanostore_committed_flushes (
    flush_id TEXT PRIMARY KEY,
    committed_at_ms BIGINT NOT NULL,
    updated_seq BIGINT NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_nanostore_committed_flushes_updated_seq
    ON public.nanostore_committed_flushes (updated_seq ASC);

CREATE INDEX IF NOT EXISTS idx_nanostore_committed_flushes_committed_at
    ON public.nanostore_committed_flushes (committed_at_ms ASC);
