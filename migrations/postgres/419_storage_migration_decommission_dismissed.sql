-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Persist admin dismissal of the ClickHouse migration-complete decommission banner server-side.
-- Additive, nullable, idempotent (N-1 expand/contract safe: older binaries never select it).
ALTER TABLE storage_migration_jobs
    ADD COLUMN IF NOT EXISTS decommission_dismissed_at TIMESTAMPTZ NULL;
