-- NAN-6444: Detection rule canary attack fixtures (OCSF 1.10 synthetic positive events).
--
-- N-1 expand/contract safe: strictly additive NOT NULL JSONB column with an empty
-- array default (`'[]'::jsonb`). Older N-1 binaries continue reading and writing
-- `detection_rules` unchanged without referencing this column.
ALTER TABLE detection_rules
    ADD COLUMN IF NOT EXISTS canary_events JSONB NOT NULL DEFAULT '[]'::jsonb;

COMMENT ON COLUMN detection_rules.canary_events IS
    'Bounded array (max 10 fixtures, 32 KiB each, 128 KiB total) of synthetic OCSF 1.10 attack fixtures that must continue matching the rule across edits and tuning proposals (NAN-6444)';
