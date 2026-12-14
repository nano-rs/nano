-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Persist creator/execution tenant scope on scheduled reports and runs so
-- background/scheduled report executions enforce segment-level multi-tenant
-- isolation and GDPR Art. 17 read-time redaction.
-- Strictly additive, nullable, idempotent (N-1 expand/contract safe).
ALTER TABLE report_definitions
    ADD COLUMN IF NOT EXISTS tenant_id TEXT NULL;

ALTER TABLE report_runs
    ADD COLUMN IF NOT EXISTS tenant_id TEXT NULL;
