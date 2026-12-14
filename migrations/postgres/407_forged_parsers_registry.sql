-- SPDX-License-Identifier: AGPL-3.0-or-later
-- NAN-6098: Durable Postgres registry and immutable revision history for
-- Autonomous OCSF Parser Forge.
--
-- Persisting forged parsers and every immutable revision in PostgreSQL BEFORE
-- fanning out hot-swap syncs to ingest nodes eliminates split-brain partial
-- fan-out and ephemeral pod loss, enables one-click rollback/disable/delete,
-- and allows newly started or recovering ingest pods to reconcile from PG.
-- Additive, forward-only, idempotent (N-1 expand/contract safe).

CREATE TABLE IF NOT EXISTS forged_parsers (
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    current_revision INT NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    yaml_body TEXT NOT NULL,
    ir_json JSONB,
    fingerprint TEXT,
    source_hint TEXT,
    updated_by TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, name)
);

CREATE TABLE IF NOT EXISTS forged_parser_revisions (
    id BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    parser_name TEXT NOT NULL,
    revision INT NOT NULL,
    yaml_body TEXT NOT NULL,
    ir_json JSONB,
    change_reason TEXT NOT NULL,
    created_by TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, parser_name, revision)
);

CREATE INDEX IF NOT EXISTS idx_forged_parsers_tenant_status
    ON forged_parsers (tenant_id, status);

CREATE INDEX IF NOT EXISTS idx_forged_parser_revisions_tenant_parser_rev
    ON forged_parser_revisions (tenant_id, parser_name, revision DESC);

COMMENT ON TABLE forged_parsers IS
    'Authoritative per-tenant registry of OCSF Parser Forge parsers with active/disabled lifecycle state (NAN-6098)';

COMMENT ON TABLE forged_parser_revisions IS
    'Immutable append-only revision history and deletion archive for forged parsers (NAN-6098)';
