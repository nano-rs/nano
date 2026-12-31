-- SPDX-License-Identifier: AGPL-3.0-or-later
-- NAN-6301: Single-use cryptographic invite links for manual user onboarding.
--
-- N-1 expand/contract safe:
-- - Strictly additive nullable columns on `users` so existing N-1 binaries keep
--   reading and writing `users` unchanged.
-- - Pending-invite users are stored with `status = 'disabled'` and
--   `password_hash = NULL`, so N-1 binaries treat them as disabled (blocking
--   login, JWTs, API keys, OIDC linking, and admin-quorum counting) without
--   adding any new `UserStatus` enum variant.
-- - Only the SHA-256 hex digest of the invite token is persisted (`invite_token_hash`),
--   never the plaintext token.
SET LOCAL lock_timeout = '5s';

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS invite_token_hash TEXT,
    ADD COLUMN IF NOT EXISTS invite_expires_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS invite_accepted_at TIMESTAMPTZ;

CREATE UNIQUE INDEX IF NOT EXISTS idx_users_invite_token_hash
    ON users (invite_token_hash)
    WHERE invite_token_hash IS NOT NULL;
