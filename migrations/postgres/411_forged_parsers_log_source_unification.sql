-- SPDX-License-Identifier: AGPL-3.0-or-later
-- NAN-6107 (B9): Unify OCSF Parser Forge promotions with `log_sources` / `log_source_versions`
-- as a single source of truth and persist per-revision verification provenance.
--
-- Additive, forward-only, idempotent (N-1 expand/contract safe).

ALTER TABLE forged_parsers
    ADD COLUMN IF NOT EXISTS log_source_id UUID REFERENCES log_sources(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_forged_parsers_log_source_id
    ON forged_parsers (log_source_id)
    WHERE log_source_id IS NOT NULL;

ALTER TABLE forged_parser_revisions
    ADD COLUMN IF NOT EXISTS samples_count INTEGER;

ALTER TABLE forged_parser_revisions
    ADD COLUMN IF NOT EXISTS verification_json JSONB;

COMMENT ON COLUMN forged_parsers.log_source_id IS
    'Optional foreign key linking a forged parser to its canonical PostgreSQL log_sources row (NAN-6107)';

COMMENT ON COLUMN forged_parser_revisions.samples_count IS
    'Number of raw sample events verified when this forged parser revision was persisted (NAN-6107)';

COMMENT ON COLUMN forged_parser_revisions.verification_json IS
    'Serialized 5-Gate verification report snapshot captured when this forged parser revision was persisted (NAN-6107)';
