-- nano/etch automatic parser self-healing settings (ON by default, toggleable in Settings).
--
-- Stores cluster-wide auto-heal configuration and daily budget/activity counters
-- on the singleton `system_settings` row (`id = 'default'`) so `nano-jobs` (leader
-- background controller) and `nano-api` (Settings UI / API) share one consistent state
-- across single-host Compose, Multi-VM HA, and Kubernetes deployments.
--
-- Additive, forward-only, and idempotent.
SET LOCAL lock_timeout = '5s';

ALTER TABLE system_settings
    ADD COLUMN IF NOT EXISTS etch_auto_heal_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN IF NOT EXISTS etch_auto_heal_use_ai BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS etch_auto_heal_max_per_day INTEGER NOT NULL DEFAULT 20,
    ADD COLUMN IF NOT EXISTS etch_auto_heal_min_samples INTEGER NOT NULL DEFAULT 10,
    ADD COLUMN IF NOT EXISTS etch_auto_heal_day_utc DATE,
    ADD COLUMN IF NOT EXISTS etch_auto_heal_day_count INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS etch_auto_heal_last_cycle_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS etch_auto_heal_last_action TEXT;

DO $$
BEGIN
    ALTER TABLE system_settings
        ADD CONSTRAINT system_settings_etch_auto_heal_bounds CHECK (
            etch_auto_heal_max_per_day >= 1
            AND etch_auto_heal_max_per_day <= 200
            AND etch_auto_heal_min_samples >= 1
            AND etch_auto_heal_min_samples <= 10000
            AND etch_auto_heal_day_count >= 0
        );
EXCEPTION WHEN duplicate_object THEN
    NULL;
END $$;
