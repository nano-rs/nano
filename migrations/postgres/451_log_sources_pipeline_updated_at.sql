-- SPDX-License-Identifier: AGPL-3.0-or-later
-- NAN-6239: Decouple pending-deploy detection from `log_sources.updated_at`
-- via a dedicated `pipeline_updated_at` column maintained by PostgreSQL.
--
-- Why: `log_sources.updated_at` is bumped unconditionally by the
-- `log_sources_updated_at` BEFORE UPDATE trigger (required for optimistic-lock
-- CAS via `expected_updated_at`). Comparing `updated_at > deployed_at` caused
-- every non-pipeline write (OCSF validation attestations, validation status
-- updates, render quarantine / unrouted notes, `auto_heal_enabled`, stale
-- alert settings, descriptions) to falsely flag cleanly deployed sources as
-- having unapplied pipeline edits, while advancing `deployed_at` on non-deploy
-- writes would corrupt `active_parser_published_at` (NAN-6222), UI deploy
-- timestamps, and `SourceHealthCacheKey`.
--
-- Strictly additive & N-1 expand/contract safe:
-- - `ADD COLUMN IF NOT EXISTS pipeline_updated_at TIMESTAMPTZ` (nullable) is
--   an O(1) metadata-only DDL operation in PostgreSQL 11+.
-- - Old N-1 binaries ignore `pipeline_updated_at`; the BEFORE INSERT OR UPDATE
--   trigger maintains it automatically for both N-1 and N writers.
-- - Backfill runs with `log_sources_updated_at` temporarily disabled inside
--   this transaction (which already holds ACCESS EXCLUSIVE from ADD COLUMN)
--   so historical `updated_at` values are NEVER rewritten during migration
--   (preventing N-1 pending-deploy storms or optimistic-lock 409s).
-- - Backfill also auto-heals existing Etch-promoted rows that hit the 17-42ms
--   post-deploy OCSF attestation gap (`updated_at = ocsf_validated_at` within
--   10s of `deployed_at`).

SET LOCAL lock_timeout = '5s';

ALTER TABLE public.log_sources
    ADD COLUMN IF NOT EXISTS pipeline_updated_at TIMESTAMPTZ;

-- Backfill existing rows before attaching the trigger, keeping `updated_at`
-- untouched for N-1 compatibility and optimistic-lock stability.
ALTER TABLE public.log_sources DISABLE TRIGGER log_sources_updated_at;

UPDATE public.log_sources
   SET pipeline_updated_at = CASE
       WHEN deployed
        AND deployed_at IS NOT NULL
        AND ocsf_validated_at IS NOT NULL
        AND updated_at = ocsf_validated_at
        AND updated_at > deployed_at
        AND updated_at - deployed_at < INTERVAL '10 seconds'
       THEN deployed_at
       ELSE updated_at
   END
 WHERE pipeline_updated_at IS NULL;

ALTER TABLE public.log_sources ENABLE TRIGGER log_sources_updated_at;

CREATE OR REPLACE FUNCTION public.update_log_sources_pipeline_updated_at()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.pipeline_updated_at := COALESCE(NEW.pipeline_updated_at, NEW.updated_at, NOW());
        RETURN NEW;
    END IF;

    -- Bump `pipeline_updated_at` ONLY when a pipeline-deployed column actually
    -- changes (matching `vector_config_log_sources_update` plus
    -- `deployed_reset_flags` routing/draft columns). Using `IS DISTINCT FROM`
    -- guarantees no-op re-sends (e.g. NAN-5839 unchanged timezone or
    -- full-object PUTs) and pure metadata / validation / attestation / deploy
    -- writes never advance `pipeline_updated_at`.
    IF NEW.name IS DISTINCT FROM OLD.name
       OR NEW.source_type IS DISTINCT FROM OLD.source_type
       OR NEW.parser_vrl IS DISTINCT FROM OLD.parser_vrl
       OR NEW.output_fields IS DISTINCT FROM OLD.output_fields
       OR NEW.match_field IS DISTINCT FROM OLD.match_field
       OR NEW.match_pattern IS DISTINCT FROM OLD.match_pattern
       OR NEW.match_values IS DISTINCT FROM OLD.match_values
       OR NEW.enabled IS DISTINCT FROM OLD.enabled
       OR NEW.category IS DISTINCT FROM OLD.category
       OR NEW.vendor IS DISTINCT FROM OLD.vendor
       OR NEW.product IS DISTINCT FROM OLD.product
       OR NEW.namespace IS DISTINCT FROM OLD.namespace
       OR NEW.timezone IS DISTINCT FROM OLD.timezone
       OR NEW.sampling_ratio IS DISTINCT FROM OLD.sampling_ratio
       OR NEW.sampling_exclude_condition IS DISTINCT FROM OLD.sampling_exclude_condition
       OR NEW.extension_vrl IS DISTINCT FROM OLD.extension_vrl
       OR NEW.extension_enabled IS DISTINCT FROM OLD.extension_enabled
       OR NEW.dispatch_source_config_id IS DISTINCT FROM OLD.dispatch_source_config_id
       OR NEW.kind IS DISTINCT FROM OLD.kind
       OR NEW.enrich_kind IS DISTINCT FROM OLD.enrich_kind
       OR NEW.enrich_source IS DISTINCT FROM OLD.enrich_source
       OR NEW.target_table IS DISTINCT FROM OLD.target_table
       OR NEW.normalize_vrl IS DISTINCT FROM OLD.normalize_vrl
    THEN
        NEW.pipeline_updated_at := NOW();
    ELSIF NEW.pipeline_updated_at IS NULL THEN
        NEW.pipeline_updated_at := COALESCE(OLD.pipeline_updated_at, OLD.updated_at, NOW());
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS log_sources_pipeline_updated_at ON public.log_sources;
CREATE TRIGGER log_sources_pipeline_updated_at
    BEFORE INSERT OR UPDATE ON public.log_sources
    FOR EACH ROW
    EXECUTE FUNCTION public.update_log_sources_pipeline_updated_at();

COMMENT ON COLUMN public.log_sources.pipeline_updated_at IS
    'NAN-6239: timestamp of the last modification to any pipeline-deployed column; used instead of updated_at for pending-deploy detection.';
