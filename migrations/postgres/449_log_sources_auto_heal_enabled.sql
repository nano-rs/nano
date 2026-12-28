-- SPDX-License-Identifier: AGPL-3.0-or-later
-- NAN-6208: Per-source Etch autonomous auto-heal opt-out (`auto_heal_enabled`).
--
-- Strictly additive & N-1 expand/contract safe:
-- - `ADD COLUMN IF NOT EXISTS ... BOOLEAN NOT NULL DEFAULT TRUE` is an O(1)
--   metadata-only operation in PostgreSQL 11+.
-- - Old N-1 binaries ignore the new column cleanly; inserts default to TRUE.
-- - New N binaries default to TRUE (Auto mode) and allow operators to opt any
--   source into Manual mode (`auto_heal_enabled = FALSE`).

SET LOCAL lock_timeout = '5s';

ALTER TABLE log_sources
    ADD COLUMN IF NOT EXISTS auto_heal_enabled BOOLEAN NOT NULL DEFAULT TRUE;
