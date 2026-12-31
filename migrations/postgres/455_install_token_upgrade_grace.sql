-- NAN-6309 (f031): keep the install token working on nanostore after an upgrade.
--
-- An in-place install gives nanostore `VECTOR_AUTH_TOKEN` as a fixed key, so
-- until now a publicly known or unbound install token was accepted there even
-- though Vector refuses it. A new installation refuses it from the start. An
-- installation that existed before this migration keeps accepting it for now,
-- with a system health warning; a later release will refuse it there too.
-- An install token that an admin switched off is refused everywhere.
--
-- This migration runs once per database, so it can tell the two apart. It
-- looks for the same signs as migration 290, and any one of them counts as an
-- upgrade, so a doubtful case never stops existing senders:
--   * a real (non-system) user (migrations run before the first admin);
--   * a migration applied more than an hour ago (a new installation applies
--     the whole chain in one boot);
--   * a log source or source configuration created more than an hour ago;
--   * any log source deployment record.
--
-- N-1 safe: one new column with a default, which older binaries never read.
-- Running it again changes nothing.
SET LOCAL lock_timeout = '5s';

DO $nan6309_install_grace$
DECLARE
    v_existing BOOLEAN := FALSE;
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_attribute
        WHERE attrelid = 'ingest_token_settings'::regclass
          AND attname = 'install_token_upgrade_grace' AND NOT attisdropped
    ) THEN
        RETURN;
    END IF;
    ALTER TABLE ingest_token_settings
        ADD COLUMN install_token_upgrade_grace BOOLEAN NOT NULL DEFAULT FALSE;

    IF to_regclass('users') IS NOT NULL THEN
        EXECUTE 'SELECT EXISTS (SELECT 1 FROM users WHERE status IS DISTINCT FROM ''system'')'
           INTO v_existing;
    END IF;
    IF NOT v_existing AND to_regclass('_sqlx_migrations') IS NOT NULL THEN
        EXECUTE 'SELECT EXISTS (SELECT 1 FROM _sqlx_migrations WHERE installed_on < now() - interval ''1 hour'')'
           INTO v_existing;
    END IF;
    IF NOT v_existing AND to_regclass('log_sources') IS NOT NULL THEN
        EXECUTE 'SELECT EXISTS (SELECT 1 FROM log_sources WHERE created_at < now() - interval ''1 hour'')'
           INTO v_existing;
    END IF;
    IF NOT v_existing AND to_regclass('source_configurations') IS NOT NULL THEN
        EXECUTE 'SELECT EXISTS (SELECT 1 FROM source_configurations WHERE created_at < now() - interval ''1 hour'')'
           INTO v_existing;
    END IF;
    IF NOT v_existing AND to_regclass('log_source_deployments') IS NOT NULL THEN
        EXECUTE 'SELECT EXISTS (SELECT 1 FROM log_source_deployments)'
           INTO v_existing;
    END IF;

    IF v_existing THEN
        INSERT INTO ingest_token_settings (singleton, install_token_upgrade_grace)
        VALUES (TRUE, TRUE)
        ON CONFLICT (singleton) DO UPDATE SET install_token_upgrade_grace = TRUE;
    END IF;
END
$nan6309_install_grace$;
