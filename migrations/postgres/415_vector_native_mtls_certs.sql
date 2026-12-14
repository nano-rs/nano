-- Vector native (:6000) mutual-TLS client certificate lifecycle registry.
--
-- Security model (matches scripts/lib/vector-native-pki.sh):
--   * Each sender receives its own dedicated ECDSA P-256 CA anchor (`ca_cert_pem` + encrypted `ca_key_enc`).
--   * Revoking sender X excludes ONLY sender X's CA from the active client CA bundle pushed to ingest nodes,
--     so other senders continue uninterrupted with zero blast radius.
--   * Renewing sender X signs a fresh leaf certificate under the SAME sender CA (`ca_key_enc`) for
--     zero-downtime leaf rollover.
--   * Client leaf private keys are NEVER stored in PostgreSQL; only the public leaf certificate is recorded.
--   * `ca_key_enc` stores `EncryptionService` AES-256-GCM JSON envelope bytes (registered in `crypto::rotation::TARGETS`).
--   * `vector_native_ca_generation` is a single-row counter incremented inside the same transaction as
--     every mint/renew/revoke so PostgreSQL row locking serializes mutations and guarantees a strict
--     1-to-1 bijection between generation number and active CA set across concurrent API replicas.

CREATE TABLE IF NOT EXISTS vector_native_ca_generation (
    id BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
    gen BIGINT NOT NULL DEFAULT 0
);

INSERT INTO vector_native_ca_generation (id, gen)
VALUES (TRUE, 0)
ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS vector_native_client_certs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    source_slug TEXT,
    ca_cert_pem TEXT NOT NULL,
    ca_key_enc BYTEA NOT NULL,
    leaf_cert_pem TEXT NOT NULL,
    serial_hex TEXT NOT NULL,
    fingerprint_sha256 TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('generated', 'csr')),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    not_before TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    renewed_count INTEGER NOT NULL DEFAULT 0,
    last_renewed_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_vector_native_client_certs_status_created
    ON vector_native_client_certs (status, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_vector_native_client_certs_active_expires
    ON vector_native_client_certs (expires_at ASC)
    WHERE status = 'active';
