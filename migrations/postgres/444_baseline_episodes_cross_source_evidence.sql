-- SPDX-License-Identifier: AGPL-3.0-or-later
-- 2.7.4 (NAN-6148): Persist authoritative cross-source correlation decisions on
-- `baseline_episodes` so routine-suppressed plane transitions are never resurrected
-- by stateless API recomputation across restarts, listing, or detail retrieval.
--
-- Strictly additive, nullable, no default, instant metadata-only DDL (N-1 safe).
SET LOCAL lock_timeout = '5s';

ALTER TABLE baseline_episodes
    ADD COLUMN IF NOT EXISTS cross_source_evidence_json JSONB;
