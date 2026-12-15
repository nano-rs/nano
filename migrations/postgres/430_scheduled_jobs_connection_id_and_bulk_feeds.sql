-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Backward-compatible connection vault consolidation for scheduled lookup jobs
-- (`scheduled_jobs.connection_id`) and declarative BulkFeed installations
-- (`bulk_feed_installs`).
--
-- Strictly additive, forward-only, and idempotent (N-1 expand/contract safe):
--   * `scheduled_jobs.connection_id` is nullable (DEFAULT NULL), so existing
--     jobs using inline `auth_headers` continue operating unchanged.
--   * `bulk_feed_installs` is an additive table supporting declarative YAML
--     bulk IP/IOC feeds (e.g. IPinfo Lite, ThreatFox, Tor, Spur).
SET LOCAL lock_timeout = '5s';

-- 1. Link scheduled lookup ingestion jobs to vault credentials (`cloud_credentials`).
ALTER TABLE scheduled_jobs
    ADD COLUMN IF NOT EXISTS connection_id UUID REFERENCES cloud_credentials(id) ON DELETE RESTRICT;

CREATE INDEX IF NOT EXISTS idx_scheduled_jobs_connection_id
    ON scheduled_jobs (connection_id)
    WHERE connection_id IS NOT NULL;

-- 2. Installed declarative BulkFeed specifications and runtime sync metadata.
CREATE TABLE IF NOT EXISTS bulk_feed_installs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug TEXT NOT NULL UNIQUE,
    catalog_id UUID REFERENCES marketplace_catalog(id) ON DELETE SET NULL,
    spec_yaml TEXT NOT NULL CHECK (octet_length(spec_yaml) <= 1048576),
    connection_id UUID REFERENCES cloud_credentials(id) ON DELETE RESTRICT,
    soar_connection_id UUID,
    slot TEXT NOT NULL CHECK (slot IN ('ip_geo', 'ip_context', 'ioc')),
    replaces_slot TEXT CHECK (replaces_slot IS NULL OR replaces_slot IN ('ip_geo', 'ip_context', 'ioc')),
    enabled BOOLEAN NOT NULL DEFAULT true,
    last_sync_at TIMESTAMPTZ,
    last_sync_status TEXT,
    last_sync_error TEXT,
    last_record_count BIGINT NOT NULL DEFAULT 0,
    last_artifact_sha256 TEXT,
    next_sync_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Additive N-1 safe column guard if table was already created on an earlier RC build.
ALTER TABLE bulk_feed_installs
    ADD COLUMN IF NOT EXISTS next_sync_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_bulk_feed_installs_connection_id
    ON bulk_feed_installs (connection_id)
    WHERE connection_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_bulk_feed_installs_slot_enabled
    ON bulk_feed_installs (slot, enabled);

-- At most one enabled BulkFeed may claim a `replaces_slot` override (e.g. `ip_geo`) at once.
CREATE UNIQUE INDEX IF NOT EXISTS idx_bulk_feed_installs_unique_ip_geo
    ON bulk_feed_installs (replaces_slot)
    WHERE enabled = true AND replaces_slot IS NOT NULL;

-- 3. Permit declarative `bulk_feed` marketplace catalog entries alongside existing backends.
ALTER TABLE marketplace_catalog
    DROP CONSTRAINT IF EXISTS marketplace_catalog_execution_backend_check;

ALTER TABLE marketplace_catalog
    ADD CONSTRAINT marketplace_catalog_execution_backend_check
    CHECK (execution_backend IN ('deno', 'native', 'identity', 'collector', 'lookup', 'bulk_feed'));
