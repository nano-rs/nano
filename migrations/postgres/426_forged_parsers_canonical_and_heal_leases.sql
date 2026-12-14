-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Astra Track 3 (P1-09, P2-03, P2-06):
-- 1. Persist canonical parser key (`canonical_name`) and full bounded multi-shape
--    fingerprint bindings (`fingerprints`) on `forged_parsers` and `forged_parser_revisions`
--    so HPA replicas never diverge on dotted parser names (`acme.vpn_ocsf` vs `acme_vpn_ocsf`)
--    and reconstruct all warm-repair fingerprint bindings on cold PG hydration.
-- 2. Persist per-target `nano/etch` auto-heal leases (`etch_auto_heal_leases`) so outer cycle
--    cancellation (240s deadline) preserves attempt accounting and enforces bounded retry
--    windows across ticks and leader failovers.
-- 3. Add bounded versioned `outcome_json` to `nanostore_ingest_idempotency` (when present)
--    so Direct OCSF idempotency retries return the original partial-success disposition
--    (`rejected` count and indexed `errors`) across replicas.
--
-- Strictly additive, forward-only, and idempotent (N-1 expand/contract safe).
SET LOCAL lock_timeout = '5s';

-- 1. Canonical parser key & bounded multi-fingerprint set on forged_parsers / revisions (P1-09).
ALTER TABLE forged_parsers
    ADD COLUMN IF NOT EXISTS canonical_name TEXT,
    ADD COLUMN IF NOT EXISTS fingerprints JSONB NOT NULL DEFAULT '[]'::jsonb;

ALTER TABLE forged_parser_revisions
    ADD COLUMN IF NOT EXISTS fingerprints JSONB NOT NULL DEFAULT '[]'::jsonb;

-- Backfill `canonical_name` matching `nano/spool` `sanitize_parser_name` where still NULL/blank.
UPDATE forged_parsers
   SET canonical_name = NULLIF(
       LEFT(BTRIM(regexp_replace(LOWER(BTRIM(name)), '[^a-z0-9_-]', '_', 'g'), '_-'), 128),
       ''
   )
 WHERE canonical_name IS NULL
    OR BTRIM(canonical_name) = '';

-- Backfill `fingerprints` array from legacy single `fingerprint` column where still empty.
UPDATE forged_parsers
   SET fingerprints = jsonb_build_array(BTRIM(fingerprint))
 WHERE fingerprint IS NOT NULL
   AND BTRIM(fingerprint) <> ''
   AND fingerprints = '[]'::jsonb;

-- N-1 compatibility trigger (P1-09): if a legacy rc.16/rc.17 API binary inserts or updates
-- `forged_parsers` touching only the singular `fingerprint` column (without updating
-- `fingerprints` or `canonical_name`), automatically keep `canonical_name` populated and
-- sync `NEW.fingerprints` so it always includes `NEW.fingerprint`.
CREATE OR REPLACE FUNCTION forged_parsers_sync_n_minus_one_compat()
RETURNS TRIGGER AS $$
DECLARE
    norm_fp TEXT;
    computed_canonical TEXT;
BEGIN
    IF NEW.canonical_name IS NULL
       OR BTRIM(NEW.canonical_name) = ''
       OR (TG_OP = 'UPDATE'
           AND NEW.name IS DISTINCT FROM OLD.name
           AND NEW.canonical_name IS NOT DISTINCT FROM OLD.canonical_name)
    THEN
        computed_canonical := NULLIF(
            LEFT(BTRIM(regexp_replace(LOWER(BTRIM(NEW.name)), '[^a-z0-9_-]', '_', 'g'), '_-'), 128),
            ''
        );
        IF computed_canonical IS NOT NULL THEN
            NEW.canonical_name := computed_canonical;
        END IF;
    END IF;

    IF NEW.fingerprints IS NULL THEN
        NEW.fingerprints := '[]'::jsonb;
    END IF;

    norm_fp := NULLIF(BTRIM(COALESCE(NEW.fingerprint, '')), '');

    IF TG_OP = 'INSERT' THEN
        IF norm_fp IS NOT NULL
           AND jsonb_typeof(NEW.fingerprints) = 'array'
           AND NOT (NEW.fingerprints @> to_jsonb(norm_fp))
           AND jsonb_array_length(NEW.fingerprints) < 64
        THEN
            NEW.fingerprints := NEW.fingerprints || jsonb_build_array(norm_fp);
        END IF;
    ELSIF TG_OP = 'UPDATE' THEN
        IF norm_fp IS NOT NULL
           AND NEW.fingerprint IS DISTINCT FROM OLD.fingerprint
           AND NEW.fingerprints IS NOT DISTINCT FROM OLD.fingerprints
           AND jsonb_typeof(NEW.fingerprints) = 'array'
           AND NOT (NEW.fingerprints @> to_jsonb(norm_fp))
        THEN
            IF jsonb_array_length(NEW.fingerprints) < 64 THEN
                NEW.fingerprints := NEW.fingerprints || jsonb_build_array(norm_fp);
            ELSE
                NEW.fingerprints := jsonb_build_array(norm_fp);
            END IF;
        END IF;
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_forged_parsers_n_minus_one_compat ON forged_parsers;
CREATE TRIGGER trg_forged_parsers_n_minus_one_compat
    BEFORE INSERT OR UPDATE ON forged_parsers
    FOR EACH ROW
    EXECUTE FUNCTION forged_parsers_sync_n_minus_one_compat();

-- Non-unique index so legacy installs with preexisting alias rows never fail migration;
-- application writes enforce canonical alias uniqueness on upsert.
CREATE INDEX IF NOT EXISTS idx_forged_parsers_tenant_canonical
    ON forged_parsers (tenant_id, canonical_name);

COMMENT ON COLUMN forged_parsers.canonical_name IS
    'Sanitized canonical parser identifier matching nano/spool ingest registry keys (e.g., acme.vpn_ocsf -> acme_vpn_ocsf) so HPA reconciliation never orphans dotted names';

COMMENT ON COLUMN forged_parsers.fingerprints IS
    'Bounded JSON array of structural fingerprints bound to this parser revision so fresh HPA pods recover all warm-repair multi-shape fingerprint bindings';

COMMENT ON COLUMN forged_parser_revisions.fingerprints IS
    'Snapshot of bounded structural fingerprints bound to this immutable parser revision';

-- 2. Per-target nano/etch auto-heal leases & durable attempt tracking (P2-06, NEW-P2-01).
CREATE TABLE IF NOT EXISTS etch_auto_heal_leases (
    tenant_id TEXT NOT NULL,
    target_key TEXT NOT NULL,
    phase TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'in_progress'
        CHECK (status IN (
            'in_progress',
            'succeeded',
            'rejected',
            'failed',
            'timed_out',
            'aborted_stale',
            'budget_exhausted',
            'reserve_failed'
        )),
    claim_token TEXT NOT NULL DEFAULT '',
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    lease_expires_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, target_key)
);

-- Additive upgrade for pre-existing 426 dev installs that created `etch_auto_heal_leases` before `claim_token`.
ALTER TABLE etch_auto_heal_leases
    ADD COLUMN IF NOT EXISTS claim_token TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_etch_auto_heal_leases_expires
    ON etch_auto_heal_leases (lease_expires_at);

COMMENT ON TABLE etch_auto_heal_leases IS
    'Durable per-(tenant, target_key) auto-heal execution leases and terminal attempt states preventing lost daily accounting and duplicate work across 240s cycle timeouts or leader failovers';

COMMENT ON COLUMN etch_auto_heal_leases.claim_token IS
    'Unique per-acquisition UUID fencing lease release/finish so an expired former owner can never mark a successor active lease terminal (NEW-P2-01)';

-- 3. Bounded versioned partial-success outcome on nanostore_ingest_idempotency (P2-03).
-- Guarded with table existence check because `nanostore_ingest_idempotency` is created on
-- demand by `PgSharedIngestState` when shared ingest state is enabled.
CREATE OR REPLACE FUNCTION nanostore_ingest_idempotency_clear_stale_outcome()
RETURNS TRIGGER AS $$
BEGIN
    -- P2-03 (N-1 rolling-upgrade fence): ignore delayed unverified settlements from legacy
    -- rc.16/rc.17 binaries against any row owned by a HEAD (`v2:...`) claim so a stale legacy
    -- writer can NEVER overwrite a HEAD-reclaimed pending or completed idempotency key.
    IF NEW.state = 'done'
       AND OLD.claim_id LIKE 'v2:%'
       AND NEW.claim_id IS NOT DISTINCT FROM OLD.claim_id
       AND NEW.body_sha256 IS NOT DISTINCT FROM OLD.body_sha256
       AND COALESCE(current_setting('nanostore.idem_claim_verified', true), '') <> '1'
    THEN
        RETURN NULL;
    END IF;
    IF (NEW.body_sha256 IS DISTINCT FROM OLD.body_sha256
        OR NEW.claim_id IS DISTINCT FROM OLD.claim_id
        OR (OLD.state = 'done' AND NEW.state = 'pending'))
       AND NEW.outcome_json IS NOT DISTINCT FROM OLD.outcome_json
    THEN
        NEW.outcome_json := NULL;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM information_schema.tables
        WHERE table_schema = current_schema()
          AND table_name = 'nanostore_ingest_idempotency'
    ) THEN
        ALTER TABLE nanostore_ingest_idempotency
            ADD COLUMN IF NOT EXISTS outcome_json TEXT;
        DROP TRIGGER IF EXISTS trg_nanostore_ingest_idempotency_clear_stale_outcome
            ON nanostore_ingest_idempotency;
        CREATE TRIGGER trg_nanostore_ingest_idempotency_clear_stale_outcome
            BEFORE UPDATE ON nanostore_ingest_idempotency
            FOR EACH ROW
            EXECUTE FUNCTION nanostore_ingest_idempotency_clear_stale_outcome();
    END IF;
END $$;
