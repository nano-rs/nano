-- SPDX-License-Identifier: AGPL-3.0-or-later
-- NAN-6447 (v2.7.8): Expiring Rule Exceptions & Allowlist TTLs with Scheduled Re-Review.
--
-- Strictly additive and idempotent (N-1 expand/contract safe):
--   * New `rule_exception_leases` table tracks time-bounded rule exceptions
--     created from Rule Tuner approvals, storing `pre_exception_query` and
--     `applied_query` snapshots for safe deterministic revert or 409 conflict
--     detection if the rule diverged.
--   * `proposal_id` FK to `tuning_proposals(id)` is attached conditionally via
--     `to_regclass('public.tuning_proposals')` so fresh open-core installs and
--     fresh enterprise installs (where the enterprise overlay runs after open
--     migrations) both apply cleanly without failing.
--   * `lookup_tables_registry.expires_at` (nullable, default NULL) and
--     `lookup_allowlist_row_ttls` (per-row optional `expires_at TIMESTAMPTZ`
--     with partial index `WHERE expires_at IS NOT NULL`) enable bounded
--     scheduled expiry for allowlist lookup tables and rows across both
--     PostgreSQL and ClickHouse lookup backends without breaking N-1 readers.

SET LOCAL lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS public.rule_exception_leases (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    rule_id UUID NOT NULL REFERENCES public.detection_rules(id) ON DELETE CASCADE,
    proposal_id UUID,
    pre_exception_query TEXT NOT NULL,
    applied_query TEXT NOT NULL,
    exclusion_summary TEXT NOT NULL,
    ttl_days INTEGER CHECK (ttl_days IS NULL OR (ttl_days >= 1 AND ttl_days <= 365)),
    expires_at TIMESTAMPTZ,
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'review_due', 'renewed', 'removed', 'permanent')),
    source_types TEXT[] NOT NULL DEFAULT '{}'::text[],
    source_types_complete BOOLEAN NOT NULL DEFAULT TRUE,
    created_by UUID REFERENCES public.users(id) ON DELETE SET NULL,
    reviewed_by UUID REFERENCES public.users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    reviewed_at TIMESTAMPTZ
);

DO $$
BEGIN
    IF to_regclass('public.tuning_proposals') IS NOT NULL
       AND NOT EXISTS (
           SELECT 1
           FROM pg_constraint
           WHERE conname = 'rule_exception_leases_proposal_id_fkey'
       )
    THEN
        ALTER TABLE public.rule_exception_leases
            ADD CONSTRAINT rule_exception_leases_proposal_id_fkey
            FOREIGN KEY (proposal_id)
            REFERENCES public.tuning_proposals(id)
            ON DELETE SET NULL;
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_rule_exception_leases_status_expires
    ON public.rule_exception_leases (status, expires_at);

CREATE INDEX IF NOT EXISTS idx_rule_exception_leases_rule_status
    ON public.rule_exception_leases (rule_id, status);

CREATE INDEX IF NOT EXISTS idx_rule_exception_leases_proposal_id
    ON public.rule_exception_leases (proposal_id)
    WHERE proposal_id IS NOT NULL;

COMMENT ON TABLE public.rule_exception_leases IS
    'Time-bounded rule exception leases created by Rule Tuner approvals, with scheduled re-review and safe revert snapshots (NAN-6447)';

-- Additive table-level expiry for allowlist lookup tables (N-1 safe: nullable, default NULL).
ALTER TABLE public.lookup_tables_registry
    ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_lookup_tables_registry_expires_at
    ON public.lookup_tables_registry (expires_at)
    WHERE expires_at IS NOT NULL;

-- Additive per-row TTL index for allowlist lookup entries across both PG and CH lookup stores.
CREATE TABLE IF NOT EXISTS public.lookup_allowlist_row_ttls (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    lookup_table_id UUID NOT NULL REFERENCES public.lookup_tables_registry(id) ON DELETE CASCADE,
    lookup_table_name TEXT NOT NULL,
    row_id BIGINT NOT NULL,
    expires_at TIMESTAMPTZ,
    created_by UUID REFERENCES public.users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (lookup_table_id, row_id)
);

CREATE INDEX IF NOT EXISTS idx_lookup_allowlist_row_ttls_expires_at
    ON public.lookup_allowlist_row_ttls (expires_at)
    WHERE expires_at IS NOT NULL;

COMMENT ON TABLE public.lookup_allowlist_row_ttls IS
    'Per-row optional TTL metadata for allowlist lookup entries expired in bounded batches by the leader sweep job (NAN-6447)';
