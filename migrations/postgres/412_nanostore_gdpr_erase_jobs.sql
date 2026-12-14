-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Round 3 #7 (R2 B1 residual): durable queue of physical GDPR erasures for nanostore.
--
-- When a GDPR request completes in nanostore mode, one row is written here in the same
-- transaction. A leader-only worker in nanosiem-api posts it to every nanostore node's
-- POST /internal/storage/gdpr/erase and retries with backoff until every node reports the
-- subject verified gone. The row holds only the subject's normalized SHA-256 (trimmed,
-- ASCII-lowercased) and its byte length, never the plaintext.
-- Additive, forward-only, idempotent (N-1 expand/contract safe).

CREATE TABLE IF NOT EXISTS nanostore_gdpr_erase_jobs (
    id UUID PRIMARY KEY,
    request_id UUID NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    subject_sha256 TEXT NOT NULL,
    subject_len INTEGER NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('drop_matching_rows', 'redact_fields')),
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'done')),
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    lease_until TIMESTAMPTZ,
    last_error TEXT,
    result JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_nanostore_gdpr_erase_jobs_due
    ON nanostore_gdpr_erase_jobs (next_attempt_at)
    WHERE status = 'pending';
