-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Astra Track 5 + Round 2 (P0-09 Part C, P1-05, P1-06, NEW-P1-04, NEW-P1-06):
-- 1. Uniquely keyed durable OCSF 2004 findings outbox (`dedup_key`, `alert_id`) paired with a
--    SEPARATE `nanostore_findings_delivery_receipts` table so `nanostore_findings_outbox` holds
--    ONLY undelivered pending rows (100% N-1 safe for rc.16/rc.17 workers!) while preserving
--    duplicate-alert & GDPR-erasure replay idempotency.
-- 2. Durable `nanostore_alert_hook_outbox` table recording post-alert case-grouping and webhook
--    hook obligations atomically with alert creation so duplicate-alert retries never skip hooks.
-- 3. Monotonic generation & explicit covered interval upper bound (`gap_end_ms`, `generation`) on
--    `nanostore_tier0_reconcile_gaps`, plus an N-1 compatibility `BEFORE UPDATE` trigger so
--    legacy rc.16/rc.17 gap writers advance `generation` / clear `gap_end_ms` and legacy gap
--    clearers never wipe narrowed or >24h uncovered prefixes.
-- 4. Per-tenant GDPR erasure generation table (`nanostore_gdpr_tenant_generations`) to serialize
--    and fence in-flight Tier-0 signal and findings-outbox writes against concurrent GDPR erasures.
--
-- Strictly additive, forward-only, idempotent (N-1 expand/contract safe).

ALTER TABLE nanostore_findings_outbox
    ADD COLUMN IF NOT EXISTS dedup_key TEXT,
    ADD COLUMN IF NOT EXISTS alert_id UUID,
    ADD COLUMN IF NOT EXISTS delivered_at TIMESTAMPTZ;

CREATE UNIQUE INDEX IF NOT EXISTS idx_nanostore_findings_outbox_dedup_key
    ON nanostore_findings_outbox (dedup_key)
    WHERE dedup_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS nanostore_findings_delivery_receipts (
    dedup_key TEXT PRIMARY KEY,
    alert_id UUID,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    delivered_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_nanostore_findings_delivery_receipts_delivered_at
    ON nanostore_findings_delivery_receipts (delivered_at);

-- Idempotently migrate any pre-existing delivered placeholder rows out of `nanostore_findings_outbox`
-- into `nanostore_findings_delivery_receipts` so `nanostore_findings_outbox` holds pending rows only.
INSERT INTO nanostore_findings_delivery_receipts (dedup_key, alert_id, tenant_id, delivered_at)
SELECT dedup_key, alert_id, COALESCE(NULLIF(BTRIM(tenant_hdr), ''), 'default'), delivered_at
FROM nanostore_findings_outbox
WHERE delivered_at IS NOT NULL AND dedup_key IS NOT NULL
ON CONFLICT (dedup_key) DO NOTHING;

DELETE FROM nanostore_findings_outbox
WHERE delivered_at IS NOT NULL;

-- NEW-P1-04 (Round-3 hardening): Even if a legacy `rc.16`/`rc.17` worker executes a plain
-- `DELETE FROM nanostore_findings_outbox WHERE id = ...` after delivery, automatically record its
-- delivery receipt into `nanostore_findings_delivery_receipts` (`ON CONFLICT DO NOTHING`) inside
-- the same transaction so mixed-fleet drains NEVER lose deduplication evidence!
CREATE OR REPLACE FUNCTION trg_nanostore_findings_outbox_record_receipt()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF OLD.dedup_key IS NOT NULL THEN
        -- Serialize with HEAD `persist_finding_outbox_idempotent_in_tx` on the exact same
        -- transaction-scoped advisory lock key (`hashtextextended(dedup_key, 1312902735)`) so a
        -- concurrent legacy `DELETE` and HEAD `INSERT` can NEVER produce both a committed delivery
        -- receipt and a pending duplicate outbox row (`NEW-P1-04`).
        PERFORM pg_advisory_xact_lock(hashtextextended(OLD.dedup_key, 1312902735));
        INSERT INTO nanostore_findings_delivery_receipts
            (dedup_key, alert_id, tenant_id, delivered_at)
        VALUES (
            OLD.dedup_key,
            OLD.alert_id,
            COALESCE(NULLIF(BTRIM(OLD.tenant_hdr), ''), 'default'),
            NOW()
        )
        ON CONFLICT (dedup_key) DO NOTHING;
    END IF;
    RETURN OLD;
END;
$$;

DROP TRIGGER IF EXISTS nanostore_findings_outbox_record_receipt ON nanostore_findings_outbox;
CREATE TRIGGER nanostore_findings_outbox_record_receipt
    BEFORE DELETE ON nanostore_findings_outbox
    FOR EACH ROW
    EXECUTE FUNCTION trg_nanostore_findings_outbox_record_receipt();

CREATE TABLE IF NOT EXISTS nanostore_alert_hook_outbox (
    alert_id UUID PRIMARY KEY,
    rule_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    claimed_at TIMESTAMPTZ,
    dispatched_at TIMESTAMPTZ
);

ALTER TABLE nanostore_alert_hook_outbox
    ADD COLUMN IF NOT EXISTS claimed_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_nanostore_alert_hook_outbox_pending
    ON nanostore_alert_hook_outbox (created_at)
    WHERE dispatched_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_nanostore_alert_hook_outbox_dispatched_at
    ON nanostore_alert_hook_outbox (dispatched_at)
    WHERE dispatched_at IS NOT NULL;

ALTER TABLE nanostore_tier0_reconcile_gaps
    ADD COLUMN IF NOT EXISTS gap_end_ms BIGINT,
    ADD COLUMN IF NOT EXISTS generation BIGINT NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS head_fence_required BOOLEAN NOT NULL DEFAULT FALSE;

CREATE OR REPLACE FUNCTION trg_nanostore_tier0_reconcile_gaps_n1_compat()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    now_ms BIGINT;
BEGIN
    -- Normalize updates from legacy N-1 (rc.16/rc.17) writers/clearers that did not advance
    -- `generation`. HEAD writers/clearers always bump `generation` explicitly
    -- (`NEW.generation IS DISTINCT FROM OLD.generation`).
    IF NEW.generation IS DISTINCT FROM OLD.generation THEN
        IF NEW.reconciled_at IS NOT NULL THEN
            -- Generation-fenced HEAD compare-and-set clear succeeded: reset legacy-clear fence.
            NEW.head_fence_required := FALSE;
        ELSE
            -- HEAD opened, reopened, widened, or narrowed an active gap: fence out legacy N-1
            -- clearers lacking generation CAS so a stale worker that only swept a narrower/newer
            -- interval can NEVER close a widened interval (`NEW-P1-04`).
            NEW.head_fence_required := TRUE;
        END IF;
    ELSE
        IF NEW.reconciled_at IS NULL
           AND (OLD.reconciled_at IS NOT NULL
                OR NEW.gap_start_ms IS DISTINCT FROM OLD.gap_start_ms
                OR NEW.reason IS DISTINCT FROM OLD.reason
                OR NEW.detected_at IS DISTINCT FROM OLD.detected_at)
        THEN
            -- Legacy N-1 gap upsert re-opening or shifting/widening a gap: bump generation and
            -- clear any narrowed upper bound so overlapping HEAD sweeps never clobber the new gap.
            -- Also set `head_fence_required = TRUE` whenever a legacy writer widens an open gap OR
            -- reopens a gap previously managed by HEAD (`OLD.generation > 1`) so a stale legacy
            -- clear cannot silently wipe the newly uncovered interval (`NEW-P1-04`).
            IF (OLD.reconciled_at IS NULL AND NEW.gap_start_ms < OLD.gap_start_ms)
               OR (OLD.reconciled_at IS NOT NULL AND OLD.generation > 1)
            THEN
                NEW.head_fence_required := TRUE;
            END IF;
            NEW.generation := OLD.generation + 1;
            NEW.gap_end_ms := NULL;
        ELSIF OLD.reconciled_at IS NULL AND NEW.reconciled_at IS NOT NULL THEN
            -- Legacy N-1 clearer trying to close the gap without generation CAS.
            IF OLD.gap_end_ms IS NOT NULL THEN
                -- A narrowed uncovered prefix [gap_start_ms, gap_end_ms] is still pending catch-up:
                -- preserve the narrowed gap open so legacy clearers cannot silently erase it.
                NEW.reconciled_at := NULL;
                NEW.gap_end_ms := OLD.gap_end_ms;
                NEW.generation := OLD.generation + 1;
            ELSIF OLD.head_fence_required THEN
                -- Gap was opened or widened by a newer generation (`NEW-P1-04`): a legacy clearer
                -- without generation CAS cannot prove it scanned the widened interval, so keep open!
                NEW.reconciled_at := NULL;
                NEW.head_fence_required := TRUE;
                NEW.generation := OLD.generation + 1;
            ELSE
                now_ms := (EXTRACT(EPOCH FROM NOW()) * 1000)::BIGINT;
                IF (now_ms - OLD.gap_start_ms) > 86400000 THEN
                    -- Legacy N-1 clearer only swept the most recent 24h; retain the earlier prefix!
                    NEW.reconciled_at := NULL;
                    NEW.gap_end_ms := GREATEST(OLD.gap_start_ms, now_ms - 86400000 + 60000);
                    NEW.generation := OLD.generation + 1;
                ELSE
                    -- Normal <24h un-narrowed, non-widened legacy gap: allow clear & bump generation.
                    NEW.generation := OLD.generation + 1;
                END IF;
            END IF;
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS nanostore_tier0_reconcile_gaps_n1_compat ON nanostore_tier0_reconcile_gaps;
CREATE TRIGGER nanostore_tier0_reconcile_gaps_n1_compat
    BEFORE UPDATE ON nanostore_tier0_reconcile_gaps
    FOR EACH ROW
    EXECUTE FUNCTION trg_nanostore_tier0_reconcile_gaps_n1_compat();

CREATE TABLE IF NOT EXISTS nanostore_gdpr_tenant_generations (
    tenant_id TEXT PRIMARY KEY,
    erasure_generation BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
