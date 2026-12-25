-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Persist `allow_raw_vrl` on `forged_parsers` and `forged_parser_revisions` so
-- privileged raw-VRL parsers promoted by an unrestricted platform-global admin
-- survive cold ingest precheck, fleet reconciliation, rollback, and fresh HPA pod
-- hydration from PostgreSQL without weakening the default IR-required gate for
-- ordinary rows (DEFAULT FALSE).
--
-- Strictly additive, forward-only, and idempotent (N-1 expand/contract safe).
SET LOCAL lock_timeout = '5s';

ALTER TABLE forged_parsers
    ADD COLUMN IF NOT EXISTS allow_raw_vrl BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE forged_parser_revisions
    ADD COLUMN IF NOT EXISTS allow_raw_vrl BOOLEAN NOT NULL DEFAULT FALSE;

COMMENT ON COLUMN forged_parsers.allow_raw_vrl IS
    'True ONLY when this parser was promoted with explicit privileged allow_raw_vrl authorization by an unrestricted platform-global admin; cold hydration and reconciliation honor raw VRL without declarative ir: solely for rows persisted with allow_raw_vrl = true.';

COMMENT ON COLUMN forged_parser_revisions.allow_raw_vrl IS
    'Snapshot of allow_raw_vrl authorization at the time this immutable revision was recorded, preserved across rollbacks and last-known-good fallback.';
