-- SPDX-License-Identifier: AGPL-3.0-or-later
-- NAN-6425: Record the creating API key ID on saved_searches so an API key can
-- view (`is_owner = true`), update, delete, and share saved searches it created
-- without inheriting its owning user's UI-created or group-shared saved searches
-- (NAN-2145).
--
-- Forward-only and N-1 safe: column is nullable (NULL for all human/UI-created
-- rows and pre-upgrade rows) and ON DELETE SET NULL cleans up cleanly when a
-- key is deleted.
SET LOCAL lock_timeout = '5s';

ALTER TABLE public.saved_searches
    ADD COLUMN IF NOT EXISTS created_by_api_key_id uuid
    REFERENCES public.api_keys(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_saved_searches_created_by_api_key_id
    ON public.saved_searches (created_by_api_key_id)
    WHERE created_by_api_key_id IS NOT NULL;
