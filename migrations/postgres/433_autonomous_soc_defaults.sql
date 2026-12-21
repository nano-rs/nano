-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Full-lifecycle autonomous SOC defaults (AI-configured deployments).
--
-- Enables full-lifecycle autonomous SOC defaults across case auto-investigation,
-- detection auto-tuning auto-apply, and nano/etch AI + pivt auto-migration.
-- All autonomous runtimes check whether an AI provider is configured before
-- executing and remain silent no-ops when no AI provider is configured.
-- Every setting remains individually configurable in Settings / Rule Editor.
--
-- Strictly additive, forward-only, and idempotent (N-1 expand/contract safe).
SET LOCAL lock_timeout = '5s';

-- 1. Cases: auto-investigate new cases when an AI provider is configured.
ALTER TABLE system_settings
    ALTER COLUMN case_auto_investigate_enabled SET DEFAULT TRUE;

UPDATE system_settings
   SET case_auto_investigate_enabled = TRUE
 WHERE id = 'default'
   AND COALESCE(case_auto_investigate_enabled, FALSE) = FALSE;

-- 2. Detection rules: auto-apply verified tuning proposals by default (subject to
--    validation proof, TP preservation, critical-rule guard, and 7-day auto-revert).
ALTER TABLE detection_rules
    ALTER COLUMN auto_apply_enabled SET DEFAULT TRUE;

UPDATE detection_rules
   SET auto_apply_enabled = TRUE
 WHERE auto_tuning_enabled = TRUE
   AND auto_apply_enabled = FALSE;

-- 3. nano/etch auto-heal: use configured AI provider (falls back to $0 offline Etch
--    when no AI provider is configured) and enable pivt auto-migration for breaking
--    parser drift (falls back to review_required when pivt / AI is unavailable).
ALTER TABLE system_settings
    ALTER COLUMN etch_auto_heal_use_ai SET DEFAULT TRUE,
    ALTER COLUMN etch_auto_heal_impact_policy SET DEFAULT 'pivt_auto_migrate',
    ALTER COLUMN etch_auto_heal_pivt_auto_migrate SET DEFAULT TRUE;

UPDATE system_settings
   SET etch_auto_heal_use_ai = TRUE,
       etch_auto_heal_impact_policy = CASE
           WHEN etch_auto_heal_impact_policy = 'review_required' THEN 'pivt_auto_migrate'
           ELSE etch_auto_heal_impact_policy
       END,
       etch_auto_heal_pivt_auto_migrate = CASE
           WHEN etch_auto_heal_impact_policy = 'review_required' THEN TRUE
           ELSE etch_auto_heal_pivt_auto_migrate
       END
 WHERE id = 'default';
