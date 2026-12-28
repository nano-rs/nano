-- no-transaction
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- NAN-6182: the case entity graph looks episodes up by
-- `tenant_id = $1 AND lower(primary_subject) = ANY($2)`. The existing subject
-- index holds the raw spelling, so that lookup read every episode of the
-- tenant.
--
-- CONCURRENTLY, so the build never blocks the correlator's writes. sqlx sends
-- the file as one simple query, so it must hold exactly this one statement.
-- 446 repairs the index when this build is interrupted.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_baseline_episodes_tenant_lower_subject_last_seen
    ON baseline_episodes (tenant_id, lower(primary_subject), last_seen DESC)
