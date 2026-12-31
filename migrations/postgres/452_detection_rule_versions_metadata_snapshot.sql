-- NAN-6288: Capture YAML frontmatter settings and AI triage hints on each
-- detection_rule_versions row so the rule editor version diff can compare
-- query, triage hints, and settings across historical versions.
--
-- N-1 expand/contract safe: nullable JSONB column with no default or table
-- rewrite; N-1 binaries continue reading and writing detection_rule_versions
-- without referencing this column.
ALTER TABLE public.detection_rule_versions
    ADD COLUMN IF NOT EXISTS metadata_snapshot JSONB;

COMMENT ON COLUMN public.detection_rule_versions.metadata_snapshot IS
    'JSONB snapshot of YAML frontmatter settings and ai_triage_hints captured when the version was recorded (NULL on pre-2.7.7 rows)';
