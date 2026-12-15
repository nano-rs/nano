-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Fable v2.6.2-rc.3 Round-1 fixes:
--   1. P2-4 (R2-14): Freeze `requires_enrichments_view` per `report_runs` row so
--      editing a report or dashboard after a run to strip `| resolve_identity`
--      cannot bypass the `enrichments:view` gate on historical artifacts.
--      Nullable so legacy pre-431 rows stay `NULL` and fail closed at read time.
--   2. P2-5 (R3-8): Enforce a single active `ip_geo` owner across both primary
--      `slot = 'ip_geo'` and override `replaces_slot = 'ip_geo'` bulk feeds.
--
-- Strictly additive, expand-only, and idempotent (N-1 expand/contract safe).
SET LOCAL lock_timeout = '5s';

ALTER TABLE report_runs
    ADD COLUMN IF NOT EXISTS requires_enrichments_view BOOLEAN NULL;

-- Fable R2 N-1: Deterministically disable duplicate active `ip_geo` claimants on
-- pre-431 rc.2/dev stacks before creating the single-active unique index so boot
-- migration never fails with 23505. Keep the single most-recently-synced enabled row.
WITH ranked_ip_geo AS (
    SELECT
        slug,
        ROW_NUMBER() OVER (
            ORDER BY
                last_sync_at DESC NULLS LAST,
                updated_at DESC NULLS LAST,
                slug ASC
        ) AS rn
    FROM bulk_feed_installs
    WHERE enabled = TRUE
      AND (slot = 'ip_geo' OR replaces_slot = 'ip_geo')
)
UPDATE bulk_feed_installs b
SET enabled = FALSE,
    updated_at = NOW()
FROM ranked_ip_geo r
WHERE b.slug = r.slug
  AND r.rn > 1;

CREATE UNIQUE INDEX IF NOT EXISTS idx_bulk_feed_installs_single_active_ip_geo
    ON bulk_feed_installs ((1))
    WHERE enabled = TRUE AND (slot = 'ip_geo' OR replaces_slot = 'ip_geo');
