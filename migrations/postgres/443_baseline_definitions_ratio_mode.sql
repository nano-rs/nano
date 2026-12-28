-- SPDX-License-Identifier: AGPL-3.0-or-later
-- 2.7.4 (NAN-6148): Allow `ratio` scoring mode on `baseline_definitions`.
--
-- N-1 expand/contract compatible: relaxes the CHECK constraint additively via
-- `NOT VALID` (sub-millisecond metadata lock, zero table scan) so existing
-- v2.7.3 binaries continue running unchanged while v2.7.4 automatically detects
-- live pre-2.7.4 ingest replicas and gates `ratio` / v2 writes until upgrade completes.
SET LOCAL lock_timeout = '5s';

DO $$
DECLARE
    constraint_name TEXT;
    already_allows_ratio BOOLEAN := FALSE;
BEGIN
    SELECT EXISTS (
        SELECT 1
          FROM pg_constraint
         WHERE conrelid = 'baseline_definitions'::regclass
           AND contype = 'c'
           AND pg_get_constraintdef(oid) LIKE '%mode%'
           AND pg_get_constraintdef(oid) LIKE '%ratio%'
    ) INTO already_allows_ratio;

    IF NOT already_allows_ratio THEN
        SELECT conname
          INTO constraint_name
          FROM pg_constraint
         WHERE conrelid = 'baseline_definitions'::regclass
           AND contype = 'c'
           AND pg_get_constraintdef(oid) LIKE '%mode%categorical%rate_burst%volume%cardinality%';

        IF constraint_name IS NOT NULL THEN
            EXECUTE format(
                'ALTER TABLE baseline_definitions DROP CONSTRAINT %I',
                constraint_name
            );
        END IF;

        -- Existing rows already satisfy the stricter v2.7.3 subset; NOT VALID enforces
        -- the expanded CHECK on all subsequent inserts/updates without a full-table scan
        -- under the constraint-replacement lock.
        ALTER TABLE baseline_definitions
            ADD CONSTRAINT baseline_definitions_mode_check
            CHECK (mode IN ('categorical', 'rate_burst', 'volume', 'cardinality', 'ratio'))
            NOT VALID;
    END IF;
END $$;

-- Affirmative API-fleet readiness flag (`P1-4`): remains FALSE by default during mixed-version
-- v2.7.3 -> v2.7.4 rolling upgrades so ratio / Engine v2 writes stay fail-closed until BOTH all
-- active nano-spool ingest nodes (boot_id-bound) AND the API replica fleet affirm v2.7.4+.
-- Instant metadata-only DDL in PostgreSQL 11+ (N-1 safe).
ALTER TABLE system_settings
    ADD COLUMN IF NOT EXISTS baselines_v2_api_ready BOOLEAN NOT NULL DEFAULT FALSE;
