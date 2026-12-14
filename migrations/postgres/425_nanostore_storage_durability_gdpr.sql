-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Astra Track 2A: NanoStore catalog durability, GDPR physical erasure obligations,
-- prevalence erasure generation, commit-ordered unique monotonic catalog revisions (with N-1
-- legacy-writer serialization triggers), WAL frame provenance, and N-1 rollback-safe per-tier
-- retention provenance (`hot_tier_forever` / `cold_tier_forever` with 3650d N-1 encoding).
--
-- Strictly additive, forward-only, idempotent (N-1 expand/contract safe).

-- 1. P0-04: Durable physical deletion obligations for GDPR-rewritten/tombstoned predecessors.
--    Persisted atomically in the swap/tombstone transaction (and enrolled for pre-upgrade /
--    compaction tombstones) so transient object-store DELETE failures are never forgotten on
--    retry and GDPR jobs never finalize `done` before verified physical absence.
CREATE TABLE IF NOT EXISTS nanostore_gdpr_pending_deletes (
    id BIGSERIAL PRIMARY KEY,
    job_id TEXT NOT NULL DEFAULT '',
    tenant_id TEXT NOT NULL,
    object_key TEXT NOT NULL,
    bucket_tier TEXT NOT NULL DEFAULT 'hot' CHECK (bucket_tier IN ('hot', 'cold')),
    created_at_ms BIGINT NOT NULL DEFAULT ((EXTRACT(EPOCH FROM NOW()) * 1000)::BIGINT),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, object_key, bucket_tier)
);

CREATE INDEX IF NOT EXISTS idx_nanostore_gdpr_pending_deletes_tenant
    ON nanostore_gdpr_pending_deletes (tenant_id, created_at ASC);

-- 2. P0-06: Durable monotonic prevalence erasure generation per namespace so a stale
--    compactor can never republish erased prevalence data after an ingest GDPR scrub.
CREATE TABLE IF NOT EXISTS nanostore_prevalence_erasure_state (
    namespace TEXT PRIMARY KEY,
    erasure_generation BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. P1-04: Durable WAL frame provenance committed atomically with live segment registration
--    and retained until WAL file retirement, preventing duplicate segment registration when a
--    pod crashes after catalog commit and before local WAL receipt write/sync.
CREATE TABLE IF NOT EXISTS nanostore_wal_frame_receipts (
    node_id TEXT NOT NULL,
    wal_seq BIGINT NOT NULL,
    frame_offset BIGINT NOT NULL,
    frame_checksum BIGINT NOT NULL,
    tenant_id TEXT NOT NULL,
    class_uid INTEGER NOT NULL,
    ocsf_version TEXT NOT NULL,
    day_bucket BIGINT NOT NULL,
    segment_id TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    PRIMARY KEY (
        node_id,
        wal_seq,
        frame_offset,
        frame_checksum,
        tenant_id,
        class_uid,
        ocsf_version,
        day_bucket
    )
);

CREATE INDEX IF NOT EXISTS idx_nanostore_wal_frame_receipts_node_seq
    ON nanostore_wal_frame_receipts (node_id, wal_seq);

-- 4. P1-12 & NEW-P1-03: Transactional singleton revision counter ensuring commit-ordered,
--    strictly UNIQUE per-row `updated_seq` allocation across BOTH HEAD and legacy `rc.16`/`rc.17`
--    writers:
--    - HEAD allocates a contiguous unique block under the `nanostore_catalog_revision (id = 1)`
--      `FOR UPDATE` row lock and sets `SET LOCAL nanostore.revision_allocated = '1'`.
--    - Legacy `rc.16`/`rc.17` writers (which call `nextval(...)` directly) are serialized by a
--      statement-level `BEFORE INSERT OR UPDATE` trigger that acquires the SAME `FOR UPDATE` row
--      lock BEFORE PostgreSQL locks any rows in `nanostore_segments` (preventing deadlocks),
--      followed by a row-level `BEFORE INSERT OR UPDATE` trigger that assigns strictly unique
--      monotonic `updated_seq` values and an `AFTER` statement trigger that keeps the underlying
--      BIGSERIAL sequence synchronized.
--    - Because every row receives a strictly unique `updated_seq` AND every writer commits in
--      strict revision order, BOTH legacy (`WHERE updated_seq > $last LIMIT 10000`) and HEAD
--      tuple-cursor readers paginate 11,000+ rows with ZERO skipped rows and ZERO missed commits.
CREATE TABLE IF NOT EXISTS nanostore_catalog_revision (
    id SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    last_seq BIGINT NOT NULL DEFAULT 0
);

CREATE OR REPLACE FUNCTION public.nanostore_segments_lock_revision_stmt()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    seq_name TEXT;
    seq_val BIGINT := 0;
BEGIN
    IF current_setting('nanostore.revision_allocated', true) IS DISTINCT FROM '1' THEN
        INSERT INTO public.nanostore_catalog_revision (id, last_seq)
        VALUES (1, 0)
        ON CONFLICT (id) DO NOTHING;
        PERFORM 1 FROM public.nanostore_catalog_revision WHERE id = 1 FOR UPDATE;

        seq_name := pg_get_serial_sequence(
            format('%I.%I', TG_TABLE_SCHEMA, TG_TABLE_NAME),
            'updated_seq'
        );
        IF seq_name IS NOT NULL THEN
            EXECUTE format(
                'SELECT CASE WHEN is_called THEN last_value ELSE last_value - 1 END FROM %s',
                seq_name
            ) INTO seq_val;
            IF COALESCE(seq_val, 0) > 0 THEN
                UPDATE public.nanostore_catalog_revision
                SET last_seq = GREATEST(last_seq, seq_val)
                WHERE id = 1;
            END IF;
        END IF;
    END IF;
    RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION public.nanostore_segments_alloc_revision_row()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    alloc_seq BIGINT;
BEGIN
    IF current_setting('nanostore.revision_allocated', true) = '1' THEN
        RETURN NEW;
    END IF;

    UPDATE public.nanostore_catalog_revision
    SET last_seq = last_seq + 1
    WHERE id = 1
    RETURNING last_seq INTO alloc_seq;

    IF alloc_seq IS NULL THEN
        INSERT INTO public.nanostore_catalog_revision (id, last_seq)
        VALUES (1, 1)
        ON CONFLICT (id) DO UPDATE
            SET last_seq = public.nanostore_catalog_revision.last_seq + 1
        RETURNING last_seq INTO alloc_seq;
    END IF;

    NEW.updated_seq := alloc_seq;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.nanostore_segments_sync_seq_stmt()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    cur_last BIGINT;
    seq_name TEXT;
    seq_val BIGINT := 0;
BEGIN
    IF current_setting('nanostore.revision_allocated', true) = '1' THEN
        RETURN NULL;
    END IF;

    seq_name := pg_get_serial_sequence(
        format('%I.%I', TG_TABLE_SCHEMA, TG_TABLE_NAME),
        'updated_seq'
    );
    IF seq_name IS NOT NULL THEN
        SELECT last_seq INTO cur_last FROM public.nanostore_catalog_revision WHERE id = 1;
        IF cur_last IS NOT NULL AND cur_last > 0 THEN
            EXECUTE format(
                'SELECT CASE WHEN is_called THEN last_value ELSE last_value - 1 END FROM %s',
                seq_name
            ) INTO seq_val;
            IF cur_last > COALESCE(seq_val, 0) THEN
                PERFORM setval(seq_name, cur_last, true);
            END IF;
        END IF;
    END IF;
    RETURN NULL;
END;
$$;

DO $$
DECLARE
    max_existing BIGINT := 0;
BEGIN
    IF to_regclass('public.nanostore_segments') IS NOT NULL THEN
        EXECUTE 'SELECT COALESCE(MAX(updated_seq), 0) FROM public.nanostore_segments'
            INTO max_existing;
        EXECUTE '
            CREATE INDEX IF NOT EXISTS idx_nanostore_segments_updated_seq_id
                ON public.nanostore_segments (updated_seq ASC, segment_id ASC)
        ';
        EXECUTE 'DROP TRIGGER IF EXISTS trg_nanostore_segments_01_lock_rev ON public.nanostore_segments';
        EXECUTE '
            CREATE TRIGGER trg_nanostore_segments_01_lock_rev
            BEFORE INSERT OR UPDATE ON public.nanostore_segments
            FOR EACH STATEMENT
            EXECUTE FUNCTION public.nanostore_segments_lock_revision_stmt()
        ';
        EXECUTE 'DROP TRIGGER IF EXISTS trg_nanostore_segments_02_alloc_rev ON public.nanostore_segments';
        EXECUTE '
            CREATE TRIGGER trg_nanostore_segments_02_alloc_rev
            BEFORE INSERT OR UPDATE ON public.nanostore_segments
            FOR EACH ROW
            EXECUTE FUNCTION public.nanostore_segments_alloc_revision_row()
        ';
        EXECUTE 'DROP TRIGGER IF EXISTS trg_nanostore_segments_03_sync_seq ON public.nanostore_segments';
        EXECUTE '
            CREATE TRIGGER trg_nanostore_segments_03_sync_seq
            AFTER INSERT OR UPDATE ON public.nanostore_segments
            FOR EACH STATEMENT
            EXECUTE FUNCTION public.nanostore_segments_sync_seq_stmt()
        ';
    END IF;
    INSERT INTO public.nanostore_catalog_revision (id, last_seq)
    VALUES (1, max_existing)
    ON CONFLICT (id) DO UPDATE
        SET last_seq = GREATEST(public.nanostore_catalog_revision.last_seq, EXCLUDED.last_seq);
END
$$;

-- 5. NEW-P0-02, P0-10 & P1-15: N-1 rollback-safe per-tier retention provenance and `forever`
--    representation on `nanostore_retention_policy`.
--    - Adds `hot_tier_source`, `cold_tier_source`, `hot_tier_forever`, `cold_tier_forever`,
--      `applied_hot_tier_forever`, and `applied_cold_tier_forever`.
--    - When HEAD stores `Forever` (`0`) for hot or cold retention, it persists `3650` in the
--      numeric `*_retention_days` column AND sets `*_tier_forever = TRUE` so:
--      1. Migration 421's `retention_days >= 1 AND <= 3650` CHECK remains satisfied.
--      2. If the cluster rolls back to `rc.16`/`rc.17`, older compactors read `3650` (> 0!)
--         instead of `0` (which older compactors discarded as absent, falling through to 30d
--         all-tier expiry and deleting cold archives!).
--      3. HEAD reads `*_tier_forever = TRUE` as true `Forever` (zero expiry).
--    - A lightweight `BEFORE INSERT OR UPDATE` trigger keeps legacy `rc.16`/`rc.17` writes
--      synchronized with `hot_tier_source` / `hot_tier_forever` / `cold_tier_forever` and
--      normalizes any raw `0` write to `(3650, TRUE)`.
CREATE OR REPLACE FUNCTION public.nanostore_retention_policy_n1_compat()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.cold_tier_retention_days = 0 THEN
        NEW.cold_tier_forever := TRUE;
        NEW.cold_tier_retention_days := 3650;
    END IF;
    IF NEW.applied_cold_tier_retention_days = 0 THEN
        NEW.applied_cold_tier_forever := TRUE;
        NEW.applied_cold_tier_retention_days := 3650;
    END IF;

    IF TG_OP = 'INSERT' THEN
        IF NEW.source IS NOT NULL
           AND NEW.source <> 'deployment'
           AND NEW.hot_tier_source = 'deployment'
        THEN
            NEW.hot_tier_source := NEW.source;
        END IF;
    ELSIF TG_OP = 'UPDATE' THEN
        IF NEW.source IS DISTINCT FROM OLD.source
           AND NEW.hot_tier_source = OLD.hot_tier_source
        THEN
            NEW.hot_tier_source := NEW.source;
            IF NEW.source = 'ui' AND NEW.hot_tier_forever = OLD.hot_tier_forever THEN
                NEW.hot_tier_forever := FALSE;
            END IF;
        END IF;
        IF NEW.retention_days IS DISTINCT FROM OLD.retention_days
           AND NEW.retention_days <> 3650
           AND NEW.hot_tier_forever = OLD.hot_tier_forever
        THEN
            NEW.hot_tier_forever := FALSE;
        END IF;
        IF NEW.cold_tier_retention_days IS DISTINCT FROM OLD.cold_tier_retention_days
           AND NEW.cold_tier_retention_days IS DISTINCT FROM 3650
           AND NEW.cold_tier_forever = OLD.cold_tier_forever
        THEN
            NEW.cold_tier_forever := FALSE;
        END IF;
        IF NEW.applied_retention_days IS DISTINCT FROM OLD.applied_retention_days
           AND NEW.applied_retention_days IS DISTINCT FROM 3650
           AND NEW.applied_hot_tier_forever = OLD.applied_hot_tier_forever
        THEN
            NEW.applied_hot_tier_forever := FALSE;
        END IF;
        IF NEW.applied_cold_tier_retention_days IS DISTINCT FROM OLD.applied_cold_tier_retention_days
           AND NEW.applied_cold_tier_retention_days IS DISTINCT FROM 3650
           AND NEW.applied_cold_tier_forever = OLD.applied_cold_tier_forever
        THEN
            NEW.applied_cold_tier_forever := FALSE;
        END IF;
    END IF;

    RETURN NEW;
END;
$$;

DO $$
DECLARE
    con_name TEXT;
    had_hot_tier_source BOOLEAN := FALSE;
BEGIN
    IF to_regclass('public.nanostore_retention_policy') IS NOT NULL THEN
        SELECT EXISTS (
            SELECT 1
            FROM information_schema.columns
            WHERE table_schema = 'public'
              AND table_name = 'nanostore_retention_policy'
              AND column_name = 'hot_tier_source'
        ) INTO had_hot_tier_source;

        EXECUTE '
            ALTER TABLE public.nanostore_retention_policy
                ADD COLUMN IF NOT EXISTS hot_tier_source TEXT NOT NULL DEFAULT ''deployment'',
                ADD COLUMN IF NOT EXISTS cold_tier_source TEXT NOT NULL DEFAULT ''deployment'',
                ADD COLUMN IF NOT EXISTS hot_tier_forever BOOLEAN NOT NULL DEFAULT FALSE,
                ADD COLUMN IF NOT EXISTS cold_tier_forever BOOLEAN NOT NULL DEFAULT FALSE,
                ADD COLUMN IF NOT EXISTS applied_hot_tier_forever BOOLEAN NOT NULL DEFAULT FALSE,
                ADD COLUMN IF NOT EXISTS applied_cold_tier_forever BOOLEAN NOT NULL DEFAULT FALSE
        ';

        IF NOT had_hot_tier_source THEN
            -- Preserve existing hot-tier provenance (`source`) on first migration while keeping
            -- `cold_tier_source = 'deployment'` (pre-425 UI updates only persisted hot retention).
            EXECUTE '
                UPDATE public.nanostore_retention_policy
                SET hot_tier_source = COALESCE(NULLIF(BTRIM(source), ''''), ''deployment'')
            ';
        END IF;

        -- Upgrade any pre-fix dev row that stored literal `0` into N-1-safe `(3650, TRUE)`.
        EXECUTE '
            UPDATE public.nanostore_retention_policy
            SET cold_tier_forever = TRUE,
                cold_tier_retention_days = 3650
            WHERE cold_tier_retention_days = 0
        ';
        EXECUTE '
            UPDATE public.nanostore_retention_policy
            SET applied_cold_tier_forever = TRUE,
                applied_cold_tier_retention_days = 3650
            WHERE applied_cold_tier_retention_days = 0
        ';

        -- Keep `cold_tier_retention_days` CHECK accepting `NULL` or `0..=3650` (the trigger above
        -- normalizes any raw `0` into `(3650, cold_tier_forever = TRUE)` so N-1 readers never see `0`).
        FOR con_name IN
            SELECT c.conname
            FROM pg_constraint c
            JOIN pg_class t ON t.oid = c.conrelid
            JOIN pg_namespace n ON n.oid = t.relnamespace
            WHERE n.nspname = 'public'
              AND t.relname = 'nanostore_retention_policy'
              AND c.contype = 'c'
              AND pg_get_constraintdef(c.oid) LIKE '%cold_tier_retention_days%'
              AND pg_get_constraintdef(c.oid) NOT LIKE '%applied_cold_tier_retention_days%'
        LOOP
            EXECUTE format(
                'ALTER TABLE public.nanostore_retention_policy DROP CONSTRAINT IF EXISTS %I',
                con_name
            );
        END LOOP;

        EXECUTE '
            ALTER TABLE public.nanostore_retention_policy
                ADD CONSTRAINT nanostore_retention_policy_cold_tier_retention_days_check
                CHECK (
                    cold_tier_retention_days IS NULL
                    OR (cold_tier_retention_days >= 0 AND cold_tier_retention_days <= 3650)
                )
        ';

        EXECUTE 'DROP TRIGGER IF EXISTS trg_nanostore_retention_policy_n1_compat ON public.nanostore_retention_policy';
        EXECUTE '
            CREATE TRIGGER trg_nanostore_retention_policy_n1_compat
            BEFORE INSERT OR UPDATE ON public.nanostore_retention_policy
            FOR EACH ROW
            EXECUTE FUNCTION public.nanostore_retention_policy_n1_compat()
        ';
    END IF;
END
$$;

-- NEW-P0-02 (Forever rollback protection): Fence legacy `rc.16`/`rc.17` TTL tombstoning of
-- `Forever`-protected tiers while allowing HEAD verified TTL (`nanostore.ttl_policy_verified='1'`),
-- compaction/reparse replacements (same-TX segment INSERT), and active GDPR erasures!
CREATE OR REPLACE FUNCTION public.trg_nanostore_segments_protect_forever_ttl()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    hot_forever BOOLEAN := FALSE;
    cold_forever BOOLEAN := FALSE;
    tier_protected BOOLEAN := FALSE;
    has_same_tx_replacement BOOLEAN := FALSE;
    has_active_gdpr_job BOOLEAN := FALSE;
BEGIN
    IF OLD.tombstoned_at_ms IS NOT NULL OR NEW.tombstoned_at_ms IS NULL THEN
        RETURN NEW;
    END IF;

    IF current_setting('nanostore.ttl_policy_verified', true) = '1' THEN
        RETURN NEW;
    END IF;

    IF to_regclass('public.nanostore_retention_policy') IS NULL THEN
        RETURN NEW;
    END IF;

    SELECT COALESCE(p.hot_tier_forever, FALSE), COALESCE(p.cold_tier_forever, FALSE)
    INTO hot_forever, cold_forever
    FROM public.nanostore_retention_policy p
    WHERE p.id = 'default';

    tier_protected :=
        (OLD.tier = 'cold' AND cold_forever)
        OR (OLD.tier = 'hot' AND hot_forever);

    IF NOT tier_protected THEN
        RETURN NEW;
    END IF;

    -- Allow compaction, reparse, and GDPR segment rewrites that insert replacement segment(s) in
    -- the same transaction, as well as explicit GDPR erasure sweeps!
    SELECT EXISTS (
        SELECT 1
        FROM public.nanostore_segments s
        WHERE s.xmin::text = txid_current()::text
          AND s.tombstoned_at_ms IS NULL
    ) INTO has_same_tx_replacement;

    IF has_same_tx_replacement THEN
        RETURN NEW;
    END IF;

    IF to_regclass('public.nanostore_gdpr_erase_jobs') IS NOT NULL THEN
        SELECT EXISTS (
            SELECT 1
            FROM public.nanostore_gdpr_erase_jobs j
            WHERE j.status IN ('pending', 'running')
        ) INTO has_active_gdpr_job;
        IF has_active_gdpr_job THEN
            RETURN NEW;
        END IF;
    END IF;

    RAISE EXCEPTION
        'Forever retention policy blocks unverified legacy TTL tombstoning of % segment %',
        OLD.tier,
        OLD.segment_id
        USING ERRCODE = 'P0001';
END;
$$;

DO $$
BEGIN
    IF to_regclass('public.nanostore_segments') IS NOT NULL THEN
        EXECUTE 'DROP TRIGGER IF EXISTS trg_nanostore_segments_protect_forever_ttl ON public.nanostore_segments';
        EXECUTE '
            CREATE TRIGGER trg_nanostore_segments_protect_forever_ttl
            BEFORE UPDATE OF tombstoned_at_ms ON public.nanostore_segments
            FOR EACH ROW
            EXECUTE FUNCTION public.trg_nanostore_segments_protect_forever_ttl()
        ';
    END IF;
END
$$;
