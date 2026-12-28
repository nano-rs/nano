-- SPDX-License-Identifier: AGPL-3.0-or-later
-- NAN-6182: repair an interrupted CONCURRENTLY build from 445.
--
-- A concurrent build that dies part way leaves an INVALID index. 445 then runs
-- again on the next start, but its `IF NOT EXISTS` sees the invalid index and
-- does nothing. This rebuilds an invalid (or missing) one. On a normal install
-- it only reads the catalog and takes no lock on baseline_episodes; the rare
-- repair takes the plain build's SHARE lock, bounded by lock_timeout.
SET LOCAL lock_timeout = '5s';

DO $$
DECLARE
    index_name CONSTANT TEXT := 'idx_baseline_episodes_tenant_lower_subject_last_seen';
    valid BOOLEAN;
BEGIN
    SELECT i.indisvalid INTO valid
      FROM pg_catalog.pg_class c
      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      JOIN pg_catalog.pg_index i ON i.indexrelid = c.oid
     WHERE n.nspname = current_schema()
       AND c.relname = index_name;

    IF valid IS TRUE THEN
        RETURN;
    END IF;
    IF valid IS FALSE THEN
        RAISE NOTICE 'NAN-6182: rebuilding invalid index %.%', current_schema(), index_name;
        EXECUTE format('DROP INDEX %I.%I', current_schema(), index_name);
    END IF;
    EXECUTE format(
        'CREATE INDEX %I ON %I.baseline_episodes (tenant_id, lower(primary_subject), last_seen DESC)',
        index_name, current_schema());
END $$;
