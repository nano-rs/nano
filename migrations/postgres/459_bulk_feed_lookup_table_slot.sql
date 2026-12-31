-- SPDX-License-Identifier: AGPL-3.0-or-later
-- NAN-6430: Allow declarative `lookup_table` BulkFeed installations alongside
-- `ip_geo`, `ip_context`, and `ioc`, and record BulkFeed ownership on
-- `lookup_tables_registry` so managed lookup feeds can never overwrite or drop
-- user-created tables or collide with sibling packs.
--
-- Strictly expanding and idempotent (N-1 expand/contract safe):
--   * Existing `ip_geo`, `ip_context`, and `ioc` rows continue operating unchanged.
--   * `replaces_slot` intentionally stays restricted to ('ip_geo', 'ip_context', 'ioc')
--     because lookup_table feeds never override enrichment slots.
--   * `lookup_tables_registry.managed_by_bulk_feed_slug` is nullable (`DEFAULT NULL`),
--     so existing user-managed lookup tables stay `NULL` and older readers/writers
--     continue operating unchanged.
SET LOCAL lock_timeout = '5s';

ALTER TABLE bulk_feed_installs
    DROP CONSTRAINT IF EXISTS bulk_feed_installs_slot_check;

ALTER TABLE bulk_feed_installs
    ADD CONSTRAINT bulk_feed_installs_slot_check
    CHECK (slot IN ('ip_geo', 'ip_context', 'ioc', 'lookup_table'));

ALTER TABLE lookup_tables_registry
    ADD COLUMN IF NOT EXISTS managed_by_bulk_feed_slug TEXT;

CREATE INDEX IF NOT EXISTS idx_lookup_tables_registry_bulk_feed_slug
    ON lookup_tables_registry (managed_by_bulk_feed_slug)
    WHERE managed_by_bulk_feed_slug IS NOT NULL;
