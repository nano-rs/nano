-- SPDX-License-Identifier: AGPL-3.0-or-later
-- 2.7.3-rc.1: Hard-mode Web-to-EDR process-tree breach chain & 3-tier reverse
-- front-door attribution summary (compact metadata only — zero raw HTTP bodies,
-- cookies, or PII stored in PostgreSQL).

SET LOCAL lock_timeout = '5s';

ALTER TABLE baseline_episodes
    ADD COLUMN IF NOT EXISTS front_door_attribution_json JSONB;
