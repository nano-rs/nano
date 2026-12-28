-- NAN-6187: Per-source health alert rules ("Tell me when" on Source Detail).
--
-- Purely additive and strictly N-1 compatible:
-- - Older binaries ignore this table and continue running cleanly.
-- - Newer binaries fail open on SQLSTATE 42P01 (undefined_table) when running
--   against a database before migration 447 has been applied.
-- - Deleting a notification channel nulls out notification_channel_id rather
--   than blocking deletion from an N-1 binary.

CREATE TABLE IF NOT EXISTS log_source_health_alerts (
    log_source_id UUID PRIMARY KEY REFERENCES log_sources(id) ON DELETE CASCADE,
    silent_enabled BOOLEAN NOT NULL DEFAULT false,
    silent_minutes INTEGER NOT NULL DEFAULT 30
        CHECK (silent_minutes BETWEEN 5 AND 10080),
    volume_anomaly_enabled BOOLEAN NOT NULL DEFAULT false,
    parse_failure_enabled BOOLEAN NOT NULL DEFAULT false,
    parse_failure_pct DOUBLE PRECISION NOT NULL DEFAULT 2.0
        CHECK (parse_failure_pct >= 0.1 AND parse_failure_pct <= 100.0),
    notification_channel_id UUID NULL REFERENCES webhooks(id) ON DELETE SET NULL,
    last_silent_alert_at TIMESTAMPTZ NULL,
    last_volume_alert_at TIMESTAMPTZ NULL,
    last_parse_alert_at TIMESTAMPTZ NULL,
    last_silent_delivered_at TIMESTAMPTZ NULL,
    last_volume_delivered_at TIMESTAMPTZ NULL,
    last_parse_delivered_at TIMESTAMPTZ NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
