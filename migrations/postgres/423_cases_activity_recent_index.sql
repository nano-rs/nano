-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Accelerate `CaseRepository::list` recency-first pagination
-- (`ORDER BY COALESCE(last_activity_at, created_at) DESC`)
-- so open/active case inbox loads avoid scanning and sorting the entire `cases` table.
--
-- Following repo convention (`418_pg_scale_composite_indexes.sql`), lock waits are
-- bounded with `SET LOCAL lock_timeout = '5s';` and the index is guarded with
-- `to_regclass('public.cases') IS NOT NULL` + `CREATE INDEX IF NOT EXISTS`.

SET LOCAL lock_timeout = '5s';

DO $$
BEGIN
    IF to_regclass('public.cases') IS NOT NULL THEN
        EXECUTE '
            CREATE INDEX IF NOT EXISTS idx_cases_activity_recent
                ON public.cases ((COALESCE(last_activity_at, created_at)) DESC)
        ';
    END IF;
END
$$;
