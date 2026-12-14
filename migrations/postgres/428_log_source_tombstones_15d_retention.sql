-- Extend `log_source_tombstones` retention from 7 days to 21 days so deleted
-- log sources remain hidden across the full 15-day SIEM Health baseline window
-- (24h current + 14d trailing baseline).
--
-- Without this, `prune_log_source_tombstones()` (introduced in migration 398
-- for the legacy 48h health window) deleted tombstones after 7 days, allowing
-- deleted sources whose events still sit inside days 8..=14 of the baseline
-- window to resurface as false `silent_sources` alarms.
--
-- N-1 / rolling-upgrade safe:
--   - `CREATE OR REPLACE FUNCTION` does not lock `log_sources` or alter any
--     table/column schema.
--   - Older N-1 binaries still filter `log_source_tombstones` by their own
--     `deleted_at > now() - make_interval(hours => 50)` predicate (indexed by
--     `log_source_tombstones_deleted_at`), so keeping rows for 21 days is a
--     transparent no-op for N-1 readers and safe under rollback.

SET LOCAL lock_timeout = '5s';

CREATE OR REPLACE FUNCTION public.prune_log_source_tombstones()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    DELETE FROM public.log_source_tombstones
    WHERE deleted_at < now() - INTERVAL '21 days';
    RETURN NULL;
END;
$$;
