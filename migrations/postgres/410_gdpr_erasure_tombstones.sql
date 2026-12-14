-- SPDX-License-Identifier: AGPL-3.0-or-later
-- NAN-6063 / A6.1: Durable PostgreSQL tombstones for tenant-scoped GDPR Art. 17
-- read-time PII redaction on immutable nanostore segments.
--
-- Moves `gdpr_erasure_tombstones` schema creation out of runtime DDL into an
-- idempotent numbered migration so least-privilege runtime database roles never
-- execute CREATE/ALTER TABLE or acquire ACCESS EXCLUSIVE locks on live traffic.
-- Additive, forward-only, idempotent (N-1 expand/contract safe).

CREATE TABLE IF NOT EXISTS gdpr_erasure_tombstones (
    id UUID PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    subject_identifier TEXT NOT NULL,
    subject_type TEXT NOT NULL,
    request_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    subject_hash TEXT NOT NULL DEFAULT '',
    active BOOLEAN NOT NULL DEFAULT TRUE
);

ALTER TABLE gdpr_erasure_tombstones
    ADD COLUMN IF NOT EXISTS subject_hash TEXT NOT NULL DEFAULT '';

ALTER TABLE gdpr_erasure_tombstones
    ADD COLUMN IF NOT EXISTS active BOOLEAN NOT NULL DEFAULT TRUE;

CREATE INDEX IF NOT EXISTS idx_gdpr_erasure_tombstones_tenant_created
    ON gdpr_erasure_tombstones (tenant_id, created_at);

CREATE UNIQUE INDEX IF NOT EXISTS idx_gdpr_erasure_tombstones_request_tenant
    ON gdpr_erasure_tombstones (request_id, tenant_id);

CREATE INDEX IF NOT EXISTS idx_gdpr_erasure_tombstones_tenant_active
    ON gdpr_erasure_tombstones (tenant_id, created_at ASC)
    WHERE active = TRUE;

COMMENT ON TABLE gdpr_erasure_tombstones IS
    'Durable tenant-scoped GDPR Art. 17 erasure tombstones driving read-time PII redaction over immutable nanostore segments (NAN-6063 / A6.1)';
