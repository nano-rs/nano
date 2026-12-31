-- SPDX-License-Identifier: AGPL-3.0-or-later
-- NAN-6392: the credential write fence (migration 304) on
-- vector_native_client_certs.ca_key_enc — the Vector native (:6000) mTLS
-- per-sender CA private key. Its table is created by migration 415, after 304's
-- fence list ran, so the column was a rotation::TARGETS re-wrap target with no
-- write fence trigger. Open migrations run in both the open and enterprise
-- builds, so this covers both.
--
-- install_credential_write_fence is idempotent (DROP TRIGGER IF EXISTS + CREATE)
-- and a no-op when the column is absent. Forward-only and N-1 safe: the fence is
-- additive and stays in rollout mode (migration 306), so undeclared or
-- prior-release writers are still allowed.
SET LOCAL lock_timeout = '5s';

SELECT public.install_credential_write_fence(t, c) FROM (VALUES
    ('vector_native_client_certs', 'ca_key_enc')
) AS targets(t, c);
