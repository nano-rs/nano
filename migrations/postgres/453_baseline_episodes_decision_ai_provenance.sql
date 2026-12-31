-- SPDX-License-Identifier: AGPL-3.0-or-later
-- NAN-6284: Persist Tier-1 Decision AI provenance on continuous baseline episodes.
--
-- N-1 expand/contract safe: strictly additive nullable JSONB column so existing
-- v2.7.6 binaries continue reading and writing `baseline_episodes` unchanged.
SET LOCAL lock_timeout = '5s';

ALTER TABLE baseline_episodes
    ADD COLUMN IF NOT EXISTS decision_ai_provenance JSONB;
