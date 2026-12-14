-- NAN-6137: per-token ingest policy for the direct-OCSF door
-- (`POST /v1/direct-ocsf` on nano/spool).
--
-- `standard` (the default, and every existing token) keeps today's behavior:
-- events are parsed, run through pipelines and enriched, and the direct-OCSF
-- door refuses the token with HTTP 403. `direct_ocsf` opens that door for a
-- sender that already emits OCSF (Tenzir, Cribl Stream); only such a token may
-- skip tenant pipelines or local enrichment.
--
-- Additive: the previous release inserts and reads tokens without these
-- columns and gets `standard`. Forward-only and idempotent.
SET LOCAL lock_timeout = '5s';

ALTER TABLE ingest_tokens
    ADD COLUMN IF NOT EXISTS ingest_mode TEXT NOT NULL DEFAULT 'standard',
    ADD COLUMN IF NOT EXISTS skip_enrichment BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS skip_pipelines BOOLEAN NOT NULL DEFAULT FALSE;

-- One constraint for both rules: a known mode, and no skip on a standard token.
DO $$
BEGIN
    ALTER TABLE ingest_tokens
        ADD CONSTRAINT ingest_tokens_direct_ocsf_policy CHECK (
            ingest_mode = 'direct_ocsf'
            OR (ingest_mode = 'standard' AND NOT skip_enrichment AND NOT skip_pipelines)
        );
EXCEPTION WHEN duplicate_object THEN
    NULL;
END $$;
