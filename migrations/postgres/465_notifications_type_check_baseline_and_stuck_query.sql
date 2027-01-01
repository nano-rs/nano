-- SPDX-License-Identifier: AGPL-3.0-or-later
-- NAN-6482: widen `public.notifications.notifications_type_check` to admit
-- `baseline_episode_escalated` and `stuck_query_detected` (and guarantee every
-- `NotificationType` variant in `nanosiem-core/src/models/notification.rs`).
--
-- WHY
--
-- `NotificationType::StuckQueryDetected` (`nanosiem-core/src/health/scheduler.rs`)
-- and `NotificationType::BaselineEpisodeEscalated`
-- (`nanosiem-soar/src/executor/notify_step.rs`, used by the built-in
-- "Continuous Anomaly Escalation" flow) were added in Rust without widening
-- `notifications_type_check` (last set in core migration 241, plus
-- `'internal_domains_changed'` unioned by enterprise overlay 9000074).
-- Every `INSERT INTO notifications` for either type failed with PostgreSQL 23514.
--
-- WHAT
--
-- Idempotently union the existing `notifications_type_check` literal set (so
-- enterprise overlay values like `'internal_domains_changed'` and any other
-- previously admitted literals are always preserved) with the full core
-- `NotificationType` literal set.
--
-- Strictly additive (N-1 expand/contract safe). The widened CHECK is added
-- `NOT VALID`: existing rows already satisfy it (strict superset) and no full
-- table validation scan runs under ACCESS EXCLUSIVE; PostgreSQL enforces the
-- constraint on every subsequent INSERT/UPDATE.

-- ALTER takes ACCESS EXCLUSIVE on `public.notifications`: fail fast rather than
-- queue traffic behind a long-running reader. Set inside the DO block via
-- `set_config(..., true)` so it works cleanly in both transactional sqlx runs
-- and autocommit `psql -f` invocations.
DO $nan6482$
DECLARE
    definition TEXT;
    current_values TEXT[];
    required_values CONSTANT TEXT[] := ARRAY[
        'ai_provider_down',
        'alert_assigned',
        'baseline_episode_escalated',
        'case_access_removed',
        'case_assigned',
        'case_escalated',
        'case_mention',
        'case_shared',
        'case_status_change',
        'data_feed_stale',
        'disk_pressure_partition_dropped',
        'disk_pressure_warning',
        'model_deprecated',
        'notebook_mention',
        'report_ready',
        'search_access_removed',
        'search_completed',
        'search_failed',
        'stuck_query_detected',
        'system',
        'tuning_promoted',
        'tuning_reverted',
        'tuning_staging_deployed',
        'tuning_triggered',
        'tuning_validation_complete'
    ];
    predicate TEXT;
BEGIN
    PERFORM set_config('lock_timeout', '5s', true);

    SELECT pg_catalog.pg_get_constraintdef(c.oid) INTO definition
      FROM pg_catalog.pg_constraint c
     WHERE c.conrelid = 'public.notifications'::regclass
       AND c.conname = 'notifications_type_check'
       AND c.contype = 'c';
    IF definition IS NULL THEN
        -- No CHECK at all: every notification type is already admitted.
        RETURN;
    END IF;

    SELECT array_agg(DISTINCT replace(m[1], '''''', '''') ORDER BY replace(m[1], '''''', ''''))
      INTO current_values
      FROM regexp_matches(definition, '''((?:[^'']|'''')*)''', 'g') AS m;
    IF current_values IS NULL OR array_length(current_values, 1) < 1 THEN
        RAISE EXCEPTION 'NAN-6482: notifications_type_check has no literal set: %', definition;
    END IF;

    IF current_values @> required_values THEN
        RETURN;
    END IF;

    SELECT format(
        'notification_type = ANY (ARRAY[%s]::text[])',
        string_agg(quote_literal(v), ', ' ORDER BY v)
    )
      INTO predicate
      FROM (
          SELECT DISTINCT v
            FROM unnest(current_values || required_values) AS v
      ) AS merged;

    ALTER TABLE public.notifications DROP CONSTRAINT notifications_type_check;
    EXECUTE format(
        'ALTER TABLE public.notifications ADD CONSTRAINT notifications_type_check CHECK (%s) NOT VALID',
        predicate
    );
END
$nan6482$;
