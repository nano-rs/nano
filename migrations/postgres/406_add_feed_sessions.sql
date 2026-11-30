-- SPDX-License-Identifier: AGPL-3.0-or-later
-- NAN-6112: Add Feed save + resume.
--
-- One row per user per unfinished Add Feed wizard. Early steps (before a draft
-- log source exists) have log_source_id NULL; once the wizard creates the draft
-- the row is attached to it, and deleting that source removes the row.
--
-- `state` is the wizard's own JSON (step, choices, samples, parser draft,
-- mode). It never holds ingest tokens or other secrets: the client never sends
-- them and the API strips secret-looking keys before writing.
--
-- Retention: rows not saved for 14 days (RETENTION_DAYS in
-- nanosiem-core/src/log_sources/add_feed_sessions.rs) are hidden and swept
-- hourly by the jobs service.
--
-- `revision` is bumped on every write so two tabs can tell they raced (last
-- write wins; the losing tab is warned).
--
-- Forward-only and idempotent.
CREATE TABLE IF NOT EXISTS add_feed_sessions (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    log_source_id UUID REFERENCES log_sources(id) ON DELETE CASCADE,
    step TEXT NOT NULL DEFAULT 'source',
    title TEXT NOT NULL DEFAULT '',
    state JSONB NOT NULL DEFAULT '{}'::jsonb,
    revision BIGINT NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_add_feed_sessions_user
    ON add_feed_sessions (user_id, updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_add_feed_sessions_log_source
    ON add_feed_sessions (log_source_id)
    WHERE log_source_id IS NOT NULL;

-- Saved progress is for drafts only. When a draft is published (by the
-- wizard, Log Sources, the detail page, another user or the API) its setup is
-- finished: drop every user's saved session for it, samples included.
CREATE OR REPLACE FUNCTION add_feed_sessions_drop_on_publish() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.lifecycle_status IS DISTINCT FROM 'draft' THEN
        DELETE FROM add_feed_sessions WHERE log_source_id = NEW.id;
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_add_feed_sessions_drop_on_publish ON log_sources;
CREATE TRIGGER trg_add_feed_sessions_drop_on_publish
    AFTER UPDATE OF lifecycle_status ON log_sources
    FOR EACH ROW
    WHEN (OLD.lifecycle_status IS DISTINCT FROM NEW.lifecycle_status)
    EXECUTE FUNCTION add_feed_sessions_drop_on_publish();

COMMENT ON TABLE add_feed_sessions IS
    'NAN-6112: saved Add Feed wizard progress, per user; attached to the draft log source once it exists. Never holds tokens or secrets.';
