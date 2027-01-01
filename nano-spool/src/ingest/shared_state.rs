// SPDX-License-Identifier: AGPL-3.0-or-later

//! Shared ingest admission state across ingest replicas (R2 B9 / D3 / D-1, round 3 #4).
//!
//! Without it every replica keeps its own `Idempotency-Key` cache and tenant quota, so a retry
//! routed to another replica is stored twice and a tenant gets N x its quota behind N replicas.
//! With a [`SharedIngestState`] configured (`NANO_INGEST_SHARED_STATE_URL`, a Postgres URL; in
//! multi-VM installs normally the catalog database) both are cluster-wide:
//!
//! - Idempotency is claim-before-write: the first request with a key claims it (`pending`),
//!   writes, then marks it `done` with its accepted count. A retry with the same body gets the
//!   original answer; the same key with a different body is a conflict (HTTP 409); a retry
//!   while the first is still writing is told to retry (HTTP 409, in progress). A failed write
//!   releases the claim. The owner heartbeats its claim every [`HEARTBEAT_EVERY_MS`] while it
//!   writes; a `pending` claim whose last heartbeat is older than [`STALE_PENDING_MS`] (a
//!   replica died mid-write) can be taken over by a retry with the same body (R3-a2-5).
//! - Each claim carries a unique `claim_id`. Release and heartbeat act only on the caller's own
//!   claim, so a slow replica that finally gives up cannot delete the claim of the replica that
//!   took over (R3-a2-4).
//! - Quota is a per-tenant sliding window of `burst_secs`: usage = this window + the previous
//!   window weighted by how much of it still overlaps. Each charge is one atomic upsert, so two
//!   replicas cannot both take the last tokens.
//!
//! Unconfigured, the server keeps the per-replica cache and token bucket (single node). A
//! backend error falls back to the local state for that request and is counted
//! (`nano_ingest_shared_state_errors_total`). Each Postgres call waits at most
//! `NANO_INGEST_SHARED_STATE_TIMEOUT_MS` (default 1500); after a failure a breaker answers
//! "unavailable" at once for [`BREAKER_OPEN_MS`], then lets one probe through, so a Postgres
//! outage adds at most one timeout every few seconds instead of seconds to every request
//! (R3-a2-7). A claim that timed out but lands later is deleted again when it lands, so it
//! never leaves an orphan `pending` row.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;

/// Maximum indexed per-event rejection entries persisted inside an [`IdemOutcome`] (`P2-03`).
pub const MAX_IDEM_OUTCOME_ERRORS: usize = 20;
/// Maximum UTF-8 JSON bytes persisted for a single idempotency outcome summary (`P2-03`).
pub const MAX_IDEM_OUTCOME_JSON_BYTES: usize = 4_096;
/// Current schema version for [`IdemOutcome`].
pub const IDEM_OUTCOME_VERSION: u8 = 1;

/// One indexed per-event rejection stored in a bounded idempotency outcome summary (`P2-03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdemEventError {
    pub index: usize,
    pub error: String,
}

/// Bounded, versioned partial-success outcome persisted alongside `accepted` in local and
/// Postgres idempotency state (`P2-03`) so retries on Direct OCSF preserve `rejected` counts
/// and indexed `errors` across replicas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdemOutcome {
    pub version: u8,
    pub kind: String,
    pub accepted: usize,
    pub rejected: usize,
    #[serde(default)]
    pub malformed_events: usize,
    #[serde(default)]
    pub oversize_rejected_events: usize,
    #[serde(default)]
    pub pipeline_dropped_events: usize,
    #[serde(default)]
    pub unknown_quarantined: usize,
    #[serde(default)]
    pub errors: Vec<IdemEventError>,
    /// P2-03: SHA-256 hex digest of the exact request body that produced this outcome,
    /// binding the cached disposition to the body so rolling-upgrade legacy reclaims can never
    /// replay an earlier body's disposition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_sha256: Option<String>,
    /// P2-03: Unique claim ownership token that produced this outcome, so even an expired
    /// reclaim for the same body by a legacy binary cannot replay a stale outcome.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_id: Option<String>,
}

impl IdemOutcome {
    /// Return a copy bound to `(body_sha256, claim_id)` (`P2-03`).
    pub fn with_owner(&self, body_sha256: Option<String>, claim_id: Option<String>) -> Self {
        let mut copy = self.clone();
        if body_sha256.is_some() {
            copy.body_sha256 = body_sha256;
        }
        if claim_id.is_some() {
            copy.claim_id = claim_id;
        }
        copy
    }

    /// Serialize into a bounded JSON string (`<= MAX_IDEM_OUTCOME_JSON_BYTES`) with at most
    /// [`MAX_IDEM_OUTCOME_ERRORS`] error entries.
    pub fn encode_bounded(&self) -> Option<String> {
        let mut bounded = self.clone();
        bounded.version = IDEM_OUTCOME_VERSION;
        bounded.errors.truncate(MAX_IDEM_OUTCOME_ERRORS);
        loop {
            let encoded = serde_json::to_string(&bounded).ok()?;
            if encoded.len() <= MAX_IDEM_OUTCOME_JSON_BYTES {
                return Some(encoded);
            }
            if bounded.errors.is_empty() {
                return None;
            }
            let half = bounded.errors.len() / 2;
            bounded.errors.truncate(half);
        }
    }

    /// Parse a versioned outcome JSON string, rejecting unknown versions or malformed payloads.
    pub fn decode(raw: &str) -> Option<Self> {
        let parsed: Self = serde_json::from_str(raw).ok()?;
        (parsed.version == IDEM_OUTCOME_VERSION).then_some(parsed)
    }

    /// Parse and cryptographically bind a versioned outcome JSON string to the row's current
    /// `body_sha256` AND `claim_id` (`P2-03`). Returns `None` if either is missing or mismatched
    /// (for example when a legacy rc.16/rc.17 binary reclaimed an expired row without clearing
    /// `outcome_json`), forcing the caller to fall back cleanly to `"unknown_legacy_partial"`.
    pub fn decode_verified(
        raw: &str,
        expected_body_sha256: &str,
        expected_claim_id: Option<&str>,
    ) -> Option<Self> {
        let parsed = Self::decode(raw)?;
        if parsed.body_sha256.as_deref() != Some(expected_body_sha256) {
            return None;
        }
        match (parsed.claim_id.as_deref(), expected_claim_id) {
            (Some(actual), Some(expected)) if !actual.is_empty() && actual == expected => {
                Some(parsed)
            }
            _ => None,
        }
    }
}

/// A `pending` claim whose last heartbeat is older than this belongs to a replica that died
/// mid-write.
pub const STALE_PENDING_MS: i64 = 120_000;

/// How often the owner of a claim refreshes its heartbeat while it writes (R3-a2-5).
pub const HEARTBEAT_EVERY_MS: u64 = 20_000;

/// How long the Postgres breaker answers "unavailable" without trying (R3-a2-7).
pub const BREAKER_OPEN_MS: i64 = 5_000;

/// Default wait for one Postgres call (`NANO_INGEST_SHARED_STATE_TIMEOUT_MS`).
pub const DEFAULT_SHARED_STATE_TIMEOUT_MS: u64 = 1_500;

/// Claim ID prefix written by HEAD binaries (`P2-03`) so the `BEFORE UPDATE` Postgres trigger
/// can distinguish HEAD-owned claims from legacy `rc.16`/`rc.17` claims and reject delayed
/// unverified legacy settlements targeting a HEAD-reclaimed key.
pub const HEAD_CLAIM_ID_PREFIX: &str = "v2:";

fn new_claim_id() -> String {
    format!("{HEAD_CLAIM_ID_PREFIX}{}", uuid::Uuid::new_v4().simple())
}

/// Outcome of claiming an idempotency key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdemClaim {
    /// First use (or the old entry expired): go ahead and write, then `idem_complete`.
    Fresh,
    /// Already written with the same body: answer with the original accepted count.
    Duplicate(usize),
    /// Same key, different body: refuse (HTTP 409).
    Conflict,
    /// Same key and body, still being written by another request: retry later (HTTP 409).
    InFlight,
}

/// Detailed idempotency claim result preserving any bounded versioned [`IdemOutcome`] (`P2-03`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdemClaimDetailed {
    Fresh,
    Duplicate {
        accepted: usize,
        outcome: Option<IdemOutcome>,
    },
    Conflict,
    InFlight,
}

impl From<IdemClaim> for IdemClaimDetailed {
    fn from(c: IdemClaim) -> Self {
        match c {
            IdemClaim::Fresh => Self::Fresh,
            IdemClaim::Duplicate(accepted) => Self::Duplicate {
                accepted,
                outcome: None,
            },
            IdemClaim::Conflict => Self::Conflict,
            IdemClaim::InFlight => Self::InFlight,
        }
    }
}

impl IdemClaimDetailed {
    fn into_basic(self) -> IdemClaim {
        match self {
            Self::Fresh => IdemClaim::Fresh,
            Self::Duplicate { accepted, .. } => IdemClaim::Duplicate(accepted),
            Self::Conflict => IdemClaim::Conflict,
            Self::InFlight => IdemClaim::InFlight,
        }
    }
}

/// Cluster-wide quota limits for one charge.
#[derive(Debug, Clone, Copy)]
pub struct QuotaLimits {
    pub max_eps: u64,
    pub max_bytes_per_sec: u64,
    pub burst_secs: u64,
}

impl QuotaLimits {
    fn window_ms(&self) -> i64 {
        (self.burst_secs.max(1) as i64).saturating_mul(1_000)
    }
    fn cap_events(&self) -> f64 {
        self.max_eps.saturating_mul(self.burst_secs.max(1)) as f64
    }
    fn cap_bytes(&self) -> f64 {
        self.max_bytes_per_sec.saturating_mul(self.burst_secs.max(1)) as f64
    }
}

/// One quota charge: `events` and `bytes` to add; `need_event_headroom` asks for room for at
/// least one more event even when `events == 0` (the pre-parse byte admission).
#[derive(Debug, Clone, Copy)]
pub struct QuotaCharge {
    pub events: u64,
    pub bytes: u64,
    pub need_event_headroom: bool,
}

/// The admission rule shared by every backend, given the window usage so far.
fn quota_allows(limits: &QuotaLimits, used_events: f64, used_bytes: f64, c: &QuotaCharge) -> bool {
    let cap_e = limits.cap_events();
    let cap_b = limits.cap_bytes();
    let n = c.events as f64;
    let b = c.bytes as f64;
    let events_ok = limits.max_eps == 0
        || if c.events == 0 {
            !c.need_event_headroom || used_events + 1.0 <= cap_e
        } else {
            // An oversized batch is admitted on an empty window, as the local bucket does.
            used_events + n <= cap_e || (n > cap_e && used_events <= 0.0)
        };
    let bytes_ok = limits.max_bytes_per_sec == 0
        || c.bytes == 0
        || used_bytes + b <= cap_b
        || (b > cap_b && used_bytes <= 0.0);
    events_ok && bytes_ok
}

/// R3-a2-1: what is left of a tenant's quota debt at `now_ms`. An oversized batch (more than
/// the whole window) is admitted on an empty window, like the local token bucket, but its excess
/// over the window cap becomes debt repaid at `max_eps` / `max_bytes_per_sec`, the way the local
/// bucket goes negative. Without it the batch was admitted again two windows later (4x the
/// local bucket's admission).
fn effective_debt(limits: &QuotaLimits, debt: (f64, f64, i64), now_ms: i64) -> (f64, f64) {
    let secs = ((now_ms - debt.2).max(0)) as f64 / 1000.0;
    (
        (debt.0 - limits.max_eps as f64 * secs).max(0.0),
        (debt.1 - limits.max_bytes_per_sec as f64 * secs).max(0.0),
    )
}

/// Excess of an admitted charge over the window caps (the debt it adds).
fn charge_excess(limits: &QuotaLimits, c: &QuotaCharge) -> (f64, f64) {
    let e = if limits.max_eps > 0 { (c.events as f64 - limits.cap_events()).max(0.0) } else { 0.0 };
    let b = if limits.max_bytes_per_sec > 0 { (c.bytes as f64 - limits.cap_bytes()).max(0.0) } else { 0.0 };
    (e, b)
}

/// Window start for `now_ms` and the weight of the previous window still in the sliding span.
fn window_of(limits: &QuotaLimits, now_ms: i64) -> (i64, f64) {
    let w = limits.window_ms();
    let start = now_ms - now_ms.rem_euclid(w);
    let frac = (now_ms - start) as f64 / w as f64;
    (start, (1.0 - frac).clamp(0.0, 1.0))
}

/// Shared idempotency + quota state. Methods block (call them from a blocking context or accept
/// a short block on an async worker; the Postgres backend runs its I/O on its own runtime).
pub trait SharedIngestState: Send + Sync + fmt::Debug {
    fn backend(&self) -> &'static str;
    fn idem_claim(&self, tenant: &str, key: &str, body_sha256: &str, ttl: Duration) -> Result<IdemClaim>;
    /// Claim an idempotency key returning any persisted bounded [`IdemOutcome`] on duplicates (`P2-03`).
    fn idem_claim_detailed(
        &self,
        tenant: &str,
        key: &str,
        body_sha256: &str,
        ttl: Duration,
    ) -> Result<IdemClaimDetailed> {
        self.idem_claim(tenant, key, body_sha256, ttl)
            .map(IdemClaimDetailed::from)
    }
    /// Record the result of this instance's claim (the write landed).
    fn idem_complete(&self, tenant: &str, key: &str, accepted: usize, ttl: Duration) -> Result<()>;
    /// Record the result of this instance's claim along with an optional bounded [`IdemOutcome`] (`P2-03`).
    fn idem_complete_with_outcome(
        &self,
        tenant: &str,
        key: &str,
        accepted: usize,
        _outcome: Option<&IdemOutcome>,
        ttl: Duration,
    ) -> Result<()> {
        self.idem_complete(tenant, key, accepted, ttl)
    }
    /// Give up this instance's claim. Never removes a claim another instance took over.
    fn idem_release(&self, tenant: &str, key: &str) -> Result<()>;
    /// Refresh the heartbeat of this instance's claim while it is still writing.
    fn idem_heartbeat(&self, _tenant: &str, _key: &str) -> Result<()> {
        Ok(())
    }
    fn quota_charge(&self, tenant: &str, limits: QuotaLimits, charge: QuotaCharge) -> Result<bool>;
    fn quota_refund_bytes(&self, tenant: &str, limits: QuotaLimits, bytes: u64) -> Result<()>;
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

// --------------------------------------------------------------------------------------------
// In-process backend: one shared object for several servers in one process (embedding, tests).
// --------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct MemIdem {
    body_sha256: String,
    done: Option<usize>,
    outcome: Option<IdemOutcome>,
    claimed_at_ms: i64,
    heartbeat_at_ms: i64,
    expires_at_ms: i64,
    claim_id: String,
}

#[derive(Debug, Default)]
struct MemInner {
    idem: HashMap<(String, String), MemIdem>,
    quota: HashMap<(String, i64), (f64, f64)>,
    /// Per-tenant quota debt `(events, bytes, as_of_ms)` (R3-a2-1).
    debt: HashMap<String, (f64, f64, i64)>,
    /// The `(claim_id, body_sha256)` of each claim this instance granted and has not finished.
    owned: HashMap<(String, String), (String, String)>,
    /// Periodic prune counter & timestamp so expired `idem` entries never leak unboundedly (D30-16).
    idem_calls: u64,
    last_idem_prune_ms: i64,
}

/// [`SharedIngestState`] held in memory; share one `Arc` between servers in the same process.
#[derive(Debug, Default)]
pub struct InMemorySharedIngestState {
    inner: Mutex<MemInner>,
}

impl InMemorySharedIngestState {
    pub fn new() -> Self {
        Self::default()
    }
}

impl SharedIngestState for InMemorySharedIngestState {
    fn backend(&self) -> &'static str {
        "memory"
    }

    fn idem_claim(&self, tenant: &str, key: &str, body_sha256: &str, ttl: Duration) -> Result<IdemClaim> {
        self.idem_claim_detailed(tenant, key, body_sha256, ttl)
            .map(IdemClaimDetailed::into_basic)
    }

    fn idem_claim_detailed(
        &self,
        tenant: &str,
        key: &str,
        body_sha256: &str,
        ttl: Duration,
    ) -> Result<IdemClaimDetailed> {
        let now = now_ms();
        let mut g = self.inner.lock().map_err(|_| anyhow!("shared state poisoned"))?;
        // D30-16: periodically sweep expired in-memory idempotency keys & orphaned ownership
        // markers so long-running single-node / embedded deployments never leak `g.idem`.
        g.idem_calls = g.idem_calls.wrapping_add(1);
        if g.idem_calls % 256 == 0
            || (g.idem.len() > 1_024 && now.saturating_sub(g.last_idem_prune_ms) >= 5_000)
        {
            g.last_idem_prune_ms = now;
            let mut live_ids: HashMap<(String, String), String> = HashMap::new();
            g.idem.retain(|k, e| {
                if e.expires_at_ms > now {
                    live_ids.insert(k.clone(), e.claim_id.clone());
                    true
                } else {
                    false
                }
            });
            g.owned
                .retain(|k, (cid, _)| live_ids.get(k).is_some_and(|cur| cur == cid));
        }
        let k = (tenant.to_string(), key.to_string());
        if let Some(e) = g.idem.get(&k) {
            if e.expires_at_ms > now {
                if e.body_sha256 != body_sha256 {
                    return Ok(IdemClaimDetailed::Conflict);
                }
                if let Some(acc) = e.done {
                    let verified_outcome = e.outcome.clone().filter(|o| {
                        o.body_sha256.as_deref() == Some(e.body_sha256.as_str())
                            && o.claim_id.as_deref() == Some(e.claim_id.as_str())
                    });
                    return Ok(IdemClaimDetailed::Duplicate {
                        accepted: acc,
                        outcome: verified_outcome,
                    });
                }
                if now - e.heartbeat_at_ms.max(e.claimed_at_ms) < STALE_PENDING_MS {
                    return Ok(IdemClaimDetailed::InFlight);
                }
            }
        }
        let claim_id = new_claim_id();
        g.owned
            .insert(k.clone(), (claim_id.clone(), body_sha256.to_string()));
        g.idem.insert(
            k,
            MemIdem {
                body_sha256: body_sha256.to_string(),
                done: None,
                outcome: None,
                claimed_at_ms: now,
                heartbeat_at_ms: now,
                expires_at_ms: now + ttl.as_millis() as i64,
                claim_id,
            },
        );
        Ok(IdemClaimDetailed::Fresh)
    }

    fn idem_complete(&self, tenant: &str, key: &str, accepted: usize, ttl: Duration) -> Result<()> {
        self.idem_complete_with_outcome(tenant, key, accepted, None, ttl)
    }

    fn idem_complete_with_outcome(
        &self,
        tenant: &str,
        key: &str,
        accepted: usize,
        outcome: Option<&IdemOutcome>,
        ttl: Duration,
    ) -> Result<()> {
        let mut g = self.inner.lock().map_err(|_| anyhow!("shared state poisoned"))?;
        let k = (tenant.to_string(), key.to_string());
        let Some((owned_cid, owned_hash)) = g.owned.remove(&k) else {
            return Ok(());
        };
        // P2-03: Only the active pending owner with matching `(claim_id, body_sha256)` may settle
        // the row; a late writer whose claim was reclaimed can never overwrite the successor.
        if let Some(e) = g.idem.get_mut(&k) {
            if e.done.is_some() || e.claim_id != owned_cid || e.body_sha256 != owned_hash {
                return Ok(());
            }
            e.done = Some(accepted);
            e.outcome = outcome
                .map(|o| {
                    o.with_owner(Some(e.body_sha256.clone()), Some(e.claim_id.clone()))
                })
                .and_then(|o| o.encode_bounded())
                .and_then(|raw| {
                    IdemOutcome::decode_verified(&raw, &e.body_sha256, Some(&e.claim_id))
                });
            e.expires_at_ms = now_ms() + ttl.as_millis() as i64;
        }
        Ok(())
    }

    fn idem_release(&self, tenant: &str, key: &str) -> Result<()> {
        let mut g = self.inner.lock().map_err(|_| anyhow!("shared state poisoned"))?;
        let k = (tenant.to_string(), key.to_string());
        let Some((mine, _)) = g.owned.remove(&k) else { return Ok(()) };
        if g.idem.get(&k).is_some_and(|e| e.done.is_none() && e.claim_id == mine) {
            g.idem.remove(&k);
        }
        Ok(())
    }

    fn idem_heartbeat(&self, tenant: &str, key: &str) -> Result<()> {
        let mut g = self.inner.lock().map_err(|_| anyhow!("shared state poisoned"))?;
        let k = (tenant.to_string(), key.to_string());
        let Some((mine, _)) = g.owned.get(&k).cloned() else { return Ok(()) };
        if let Some(e) = g.idem.get_mut(&k) {
            if e.done.is_none() && e.claim_id == mine {
                e.heartbeat_at_ms = now_ms();
            }
        }
        Ok(())
    }

    fn quota_charge(&self, tenant: &str, limits: QuotaLimits, c: QuotaCharge) -> Result<bool> {
        let now = now_ms();
        let (start, prev_w) = window_of(&limits, now);
        let mut g = self.inner.lock().map_err(|_| anyhow!("shared state poisoned"))?;
        let prev = g.quota.get(&(tenant.to_string(), start - limits.window_ms())).copied().unwrap_or((0.0, 0.0));
        let cur = g.quota.get(&(tenant.to_string(), start)).copied().unwrap_or((0.0, 0.0));
        let debt = g
            .debt
            .get(tenant)
            .map(|d| effective_debt(&limits, *d, now))
            .unwrap_or((0.0, 0.0));
        let used_e = cur.0 + prev.0 * prev_w + debt.0;
        let used_b = cur.1 + prev.1 * prev_w + debt.1;
        if !quota_allows(&limits, used_e, used_b, &c) {
            return Ok(false);
        }
        let e = g.quota.entry((tenant.to_string(), start)).or_insert((0.0, 0.0));
        e.0 += c.events as f64;
        e.1 += c.bytes as f64;
        let (xe, xb) = charge_excess(&limits, &c);
        if xe > 0.0 || xb > 0.0 {
            g.debt.insert(tenant.to_string(), (debt.0 + xe, debt.1 + xb, now));
        }
        let oldest = start - 2 * limits.window_ms();
        g.quota.retain(|(_, w), _| *w >= oldest);
        Ok(true)
    }

    fn quota_refund_bytes(&self, tenant: &str, limits: QuotaLimits, bytes: u64) -> Result<()> {
        let (start, _) = window_of(&limits, now_ms());
        let mut g = self.inner.lock().map_err(|_| anyhow!("shared state poisoned"))?;
        if let Some(e) = g.quota.get_mut(&(tenant.to_string(), start)) {
            e.1 = (e.1 - bytes as f64).max(0.0);
        }
        Ok(())
    }
}

// --------------------------------------------------------------------------------------------
// Postgres backend.
// --------------------------------------------------------------------------------------------

const PG_SCHEMA: &[&str] = &[
    r#"CREATE TABLE IF NOT EXISTS nanostore_ingest_idempotency (
        tenant_id     TEXT   NOT NULL,
        idem_key      TEXT   NOT NULL,
        body_sha256   TEXT   NOT NULL,
        state         TEXT   NOT NULL CHECK (state IN ('pending', 'done')),
        accepted      BIGINT,
        claimed_at_ms BIGINT NOT NULL,
        expires_at_ms BIGINT NOT NULL,
        PRIMARY KEY (tenant_id, idem_key)
    )"#,
    r#"CREATE INDEX IF NOT EXISTS idx_nanostore_ingest_idempotency_expiry
        ON nanostore_ingest_idempotency (expires_at_ms)"#,
    // R3-a2-4 / a2-5: the owner token and heartbeat of a pending claim. Additive and nullable:
    // older binaries never write them (their claims have no token, so newer replicas never
    // release them, and staleness falls back to `claimed_at_ms`).
    r#"ALTER TABLE nanostore_ingest_idempotency ADD COLUMN IF NOT EXISTS claim_id TEXT"#,
    r#"ALTER TABLE nanostore_ingest_idempotency ADD COLUMN IF NOT EXISTS heartbeat_at_ms BIGINT"#,
    // Astra P2-03: bounded versioned outcome JSON for Direct OCSF partial-success retries.
    // Additive and nullable: legacy rows have NULL and decode cleanly as `outcome = None`.
    r#"ALTER TABLE nanostore_ingest_idempotency ADD COLUMN IF NOT EXISTS outcome_json TEXT"#,
    // Astra P2-03 (N-1 rolling-upgrade safety):
    // 1. Ignore delayed unverified settlements from legacy rc.16/rc.17 binaries against any row
    //    owned by a HEAD (`v2:...`) claim so a stale legacy writer can never overwrite a reclaimed
    //    pending or completed HEAD claim.
    // 2. Clear stale `outcome_json` if a legacy binary reclaims an expired row (changing
    //    `body_sha256`, `claim_id`, or transitioning `done`->`pending`) without touching `outcome_json`.
    r#"CREATE OR REPLACE FUNCTION nanostore_ingest_idempotency_clear_stale_outcome()
       RETURNS TRIGGER AS $$
       BEGIN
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
       $$ LANGUAGE plpgsql"#,
    r#"DO $$
       BEGIN
           IF NOT EXISTS (
               SELECT 1 FROM pg_trigger
               WHERE tgname = 'trg_nanostore_ingest_idempotency_clear_stale_outcome'
                 AND tgrelid = 'nanostore_ingest_idempotency'::regclass
           ) THEN
               CREATE TRIGGER trg_nanostore_ingest_idempotency_clear_stale_outcome
                   BEFORE UPDATE ON nanostore_ingest_idempotency
                   FOR EACH ROW
                   EXECUTE FUNCTION nanostore_ingest_idempotency_clear_stale_outcome();
           END IF;
       END $$"#,
    r#"CREATE TABLE IF NOT EXISTS nanostore_ingest_quota (
        tenant_id       TEXT   NOT NULL,
        window_start_ms BIGINT NOT NULL,
        events          DOUBLE PRECISION NOT NULL DEFAULT 0,
        bytes           DOUBLE PRECISION NOT NULL DEFAULT 0,
        PRIMARY KEY (tenant_id, window_start_ms)
    )"#,
    // D30-16: index `window_start_ms` so periodic `DELETE FROM nanostore_ingest_quota WHERE
    // window_start_ms < $1` pruning avoids full-table seq scans.
    r#"CREATE INDEX IF NOT EXISTS idx_nanostore_ingest_quota_window
        ON nanostore_ingest_quota (window_start_ms)"#,
    // R3-a2-1: oversized-batch debt, repaid at max_eps / max_bytes_per_sec. Additive (older
    // binaries never read it).
    r#"CREATE TABLE IF NOT EXISTS nanostore_ingest_quota_debt (
        tenant_id   TEXT   PRIMARY KEY,
        debt_events DOUBLE PRECISION NOT NULL DEFAULT 0,
        debt_bytes  DOUBLE PRECISION NOT NULL DEFAULT 0,
        as_of_ms    BIGINT NOT NULL
    )"#,
];

/// The quota check as SQL over `used_e` / `used_b` expressions. Parameters: $4 events,
/// $5 bytes, $6 need_event_headroom, $7 cap_events, $8 cap_bytes, $9 max_eps, $10 max_bps.
fn quota_allows_sql(used_e: &str, used_b: &str) -> String {
    format!(
        "(($9 = 0) OR (($4 = 0) AND (NOT $6 OR {used_e} + 1 <= $7)) \
           OR (($4 > 0) AND ({used_e} + $4 <= $7 OR ($4 > $7 AND {used_e} <= 0)))) \
         AND (($10 = 0) OR ($5 = 0) OR ({used_b} + $5 <= $8) OR ($5 > $8 AND {used_b} <= 0))"
    )
}

/// [`SharedIngestState`] in Postgres. Owns a small runtime for its I/O, so its blocking methods
/// work from async workers, blocking threads and current-thread runtimes alike.
pub struct PgSharedIngestState {
    /// `Option` so `Drop` can shut it down without blocking (dropping a runtime inside an async
    /// context panics).
    rt: Option<tokio::runtime::Runtime>,
    pool: sqlx::PgPool,
    calls: AtomicU64,
    charge_sql: String,
    /// `(claim_id, body_sha256)` of each claim this instance holds (R3-a2-4, P2-03).
    owned: Mutex<HashMap<(String, String), (String, String)>>,
    /// Wait for one call.
    timeout: Duration,
    /// Breaker (R3-a2-7): calls fail at once until this time (ms); one probe at a time after.
    open_until_ms: AtomicI64,
    probing: AtomicBool,
}

impl fmt::Debug for PgSharedIngestState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PgSharedIngestState").finish_non_exhaustive()
    }
}

/// Default max PostgreSQL connections for [`PgSharedIngestState`] (D30-16).
#[cfg(test)]
const DEFAULT_SHARED_STATE_MAX_CONNECTIONS: u32 = 4;

#[cfg(test)]
fn parse_shared_state_max_connections(raw: Option<&str>) -> u32 {
    parse_shared_state_max_connections_with_default(raw, DEFAULT_SHARED_STATE_MAX_CONNECTIONS)
}

fn parse_shared_state_max_connections_with_default(raw: Option<&str>, default: u32) -> u32 {
    raw.filter(|s| !nano_budget::is_auto_or_empty(s))
        .and_then(|s| s.trim().parse::<u32>().ok())
        .map(|v| v.clamp(1, 64))
        .unwrap_or_else(|| default.clamp(1, 64))
}

fn is_pg_insufficient_privilege_code(code: Option<&str>) -> bool {
    code == Some("42501")
}

fn is_pg_insufficient_privilege(err: &sqlx::Error) -> bool {
    is_pg_insufficient_privilege_code(err.as_database_error().and_then(|d| d.code()).as_deref())
}

impl PgSharedIngestState {
    /// Ensure the shared ingest tables/indexes/triggers exist (`R2-05`).
    ///
    /// Runs each DDL statement inside a savepoint under an advisory lock so when a distinct
    /// migrator/DBA role already owns the tables or trigger function (`42501`
    /// `insufficient_privilege` / `must be owner`), startup verifies the required tables
    /// (`nanostore_ingest_idempotency` and `nanostore_ingest_quota`) already exist via
    /// `to_regclass(...)` and continues cleanly instead of crashing boot.
    pub(crate) async fn ensure_schema(pool: &sqlx::PgPool) -> Result<()> {
        const PG_SCHEMA_LOCK_KEY: i64 = 0x6e61_6e6f_7368_6172; // "nanoshar"
        let mut tx = pool
            .begin()
            .await
            .context("begin shared ingest state schema transaction")?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(PG_SCHEMA_LOCK_KEY)
            .execute(&mut *tx)
            .await
            .context("acquire shared ingest state schema advisory lock")?;

        let mut saw_privilege_skip = false;
        for stmt in PG_SCHEMA {
            sqlx::query("SAVEPOINT pg_shared_state_ddl")
                .execute(&mut *tx)
                .await
                .context("create shared ingest state DDL savepoint")?;
            match sqlx::query(*stmt).execute(&mut *tx).await {
                Ok(_) => {
                    sqlx::query("RELEASE SAVEPOINT pg_shared_state_ddl")
                        .execute(&mut *tx)
                        .await
                        .context("release shared ingest state DDL savepoint")?;
                }
                Err(err) if is_pg_insufficient_privilege(&err) => {
                    sqlx::query("ROLLBACK TO SAVEPOINT pg_shared_state_ddl")
                        .execute(&mut *tx)
                        .await
                        .context("rollback shared ingest state DDL savepoint after 42501")?;
                    sqlx::query("RELEASE SAVEPOINT pg_shared_state_ddl")
                        .execute(&mut *tx)
                        .await
                        .context("release shared ingest state DDL savepoint after 42501")?;
                    saw_privilege_skip = true;
                    tracing::debug!(
                        error = %err,
                        "shared ingest state DDL skipped due to PG 42501 (object owned by distinct migrator role)"
                    );
                }
                Err(err) => {
                    return Err(err).context("create shared ingest state tables");
                }
            }
        }

        if saw_privilege_skip {
            let required_privs: Vec<&str> = vec!["SELECT", "INSERT", "UPDATE", "DELETE"];
            let mut missing_or_ungranted: Vec<String> = Vec::new();
            for tbl in ["nanostore_ingest_idempotency", "nanostore_ingest_quota"] {
                let (regclass, has_all): (Option<String>, bool) = sqlx::query_as(
                    "SELECT to_regclass($1)::text, \
                            CASE \
                                WHEN to_regclass($1) IS NULL THEN FALSE \
                                ELSE COALESCE(( \
                                    SELECT bool_and(has_table_privilege(current_user, to_regclass($1), p)) \
                                    FROM unnest($2::text[]) AS p \
                                ), FALSE) \
                            END",
                )
                .bind(tbl)
                .bind(&required_privs)
                .fetch_one(&mut *tx)
                .await
                .with_context(|| {
                    format!("verify shared ingest state table {tbl} after 42501 privilege skip")
                })?;
                if regclass.is_none() {
                    missing_or_ungranted.push(format!("{tbl} (missing)"));
                } else if !has_all {
                    missing_or_ungranted
                        .push(format!("{tbl} (missing SELECT/INSERT/UPDATE/DELETE grants)"));
                }
            }
            if !missing_or_ungranted.is_empty() {
                return Err(anyhow!(
                    "shared ingest state role lacks DDL privileges (42501) and required tables/grants are unavailable: {}",
                    missing_or_ungranted.join(", ")
                ));
            }
            let (debt_tbl,): (Option<String>,) = sqlx::query_as(
                "SELECT to_regclass('nanostore_ingest_quota_debt')::text",
            )
            .fetch_one(&mut *tx)
            .await
            .context("verify optional nanostore_ingest_quota_debt table after 42501 privilege skip")?;
            if debt_tbl.is_none() {
                tracing::warn!(
                    "shared ingest state role encountered 42501 and optional table nanostore_ingest_quota_debt is absent"
                );
            }
        }

        tx.commit()
            .await
            .context("commit shared ingest state schema transaction")?;
        Ok(())
    }

    /// Connect and create the tables. Safe to call from inside or outside a runtime.
    pub fn connect(url: &str) -> Result<Self> {
        let max_conns = parse_shared_state_max_connections_with_default(
            std::env::var("NANO_SHARED_STATE_MAX_CONNECTIONS")
                .ok()
                .as_deref(),
            nano_budget::RuntimeResourceBudget::detect().pg_pool_max_connections(),
        );
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("nano-ingest-shared")
            .enable_all()
            .build()
            .context("build shared ingest state runtime")?;
        let url = url.to_string();
        // Serialize concurrent multi-replica cold-boot DDL (`CREATE TABLE IF NOT EXISTS` in
        // Postgres can otherwise race on `pg_type_typname_nsp_index`) and ALWAYS shut down `rt`
        // via `shutdown_background()` on error so `connect()` never panics when called from inside
        // an outer Tokio runtime.
        let idle_timeout_secs = std::env::var("PG_IDLE_TIMEOUT")
            .ok()
            .and_then(|raw| raw.trim().parse::<u64>().ok())
            .filter(|&secs| secs > 0)
            .map(|secs| secs.clamp(5, 3600));
        let pool_res = Self::run_on(&rt, async move {
            let mut opts = sqlx::postgres::PgPoolOptions::new()
                .max_connections(max_conns)
                .acquire_timeout(Duration::from_secs(3));
            if let Some(secs) = idle_timeout_secs {
                opts = opts.min_connections(0).idle_timeout(Duration::from_secs(secs));
            }
            let pool = opts
                .connect(&url)
                .await
                .context("connect shared ingest state Postgres")?;
            Self::ensure_schema(&pool).await?;
            Ok::<_, anyhow::Error>(pool)
        });
        let pool = match pool_res.and_then(|inner| inner) {
            Ok(pool) => pool,
            Err(err) => {
                rt.shutdown_background();
                return Err(err);
            }
        };
        // $12 = now_ms. The debt row adds what is left of earlier oversized charges (R3-a2-1).
        let charge_sql = format!(
            "WITH d AS ( \
                 SELECT COALESCE(MAX(GREATEST(debt_events - $9 * ($12 - as_of_ms) / 1000.0, 0)), 0) AS e, \
                        COALESCE(MAX(GREATEST(debt_bytes - $10 * ($12 - as_of_ms) / 1000.0, 0)), 0) AS b \
                 FROM nanostore_ingest_quota_debt WHERE tenant_id = $1), \
             prev AS ( \
                 SELECT COALESCE(MAX(events), 0) * $3 + (SELECT e FROM d) AS e, \
                        COALESCE(MAX(bytes), 0) * $3 + (SELECT b FROM d) AS b \
                 FROM nanostore_ingest_quota WHERE tenant_id = $1 AND window_start_ms = $2 - $11) \
             INSERT INTO nanostore_ingest_quota AS q (tenant_id, window_start_ms, events, bytes) \
             SELECT $1, $2, $4, $5 FROM prev WHERE {ins} \
             ON CONFLICT (tenant_id, window_start_ms) DO UPDATE \
                 SET events = q.events + EXCLUDED.events, bytes = q.bytes + EXCLUDED.bytes \
                 WHERE {upd} \
             RETURNING 1",
            ins = quota_allows_sql("prev.e", "prev.b"),
            upd = quota_allows_sql(
                "((SELECT e FROM prev) + q.events)",
                "((SELECT b FROM prev) + q.bytes)"
            ),
        );
        let timeout_ms = std::env::var("NANO_INGEST_SHARED_STATE_TIMEOUT_MS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|v| *v > 0)
            .unwrap_or(DEFAULT_SHARED_STATE_TIMEOUT_MS);
        Ok(Self {
            rt: Some(rt),
            pool,
            calls: AtomicU64::new(0),
            charge_sql,
            owned: Mutex::new(HashMap::new()),
            timeout: Duration::from_millis(timeout_ms),
            open_until_ms: AtomicI64::new(0),
            probing: AtomicBool::new(false),
        })
    }

    fn owned_claim(&self, tenant: &str, key: &str) -> Option<(String, String)> {
        self.owned.lock().ok()?.get(&(tenant.to_string(), key.to_string())).cloned()
    }

    fn take_owned_claim(&self, tenant: &str, key: &str) -> Option<(String, String)> {
        self.owned.lock().ok()?.remove(&(tenant.to_string(), key.to_string()))
    }

    /// Breaker gate before a call: `Ok(probe)` to go ahead (`probe` = this call decides whether
    /// the breaker closes), `Err` to fail at once.
    fn breaker_enter(&self) -> Result<bool> {
        let open_until = self.open_until_ms.load(Ordering::Acquire);
        if open_until == 0 {
            return Ok(false);
        }
        if now_ms() < open_until {
            return Err(anyhow!("shared ingest state unavailable (breaker open)"));
        }
        if self.probing.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            Ok(true)
        } else {
            Err(anyhow!("shared ingest state unavailable (breaker probing)"))
        }
    }

    fn breaker_exit(&self, probe: bool, ok: bool) {
        if ok {
            if probe || self.open_until_ms.load(Ordering::Acquire) != 0 {
                self.open_until_ms.store(0, Ordering::Release);
            }
        } else {
            self.open_until_ms.store(now_ms() + BREAKER_OPEN_MS, Ordering::Release);
        }
        if probe {
            self.probing.store(false, Ordering::Release);
        }
    }

    /// Run `fut` on `rt` and wait, from any thread or runtime context.
    fn run_on<F, T>(rt: &tokio::runtime::Runtime, fut: F) -> Result<T>
    where
        F: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        Self::run_on_for(rt, Duration::from_secs(5), fut, |_| {})
    }

    /// Run `fut` on `rt` and wait up to `wait_for`. If the wait gives up, `abandoned` runs on
    /// the result once the future does finish (so a late claim can be undone).
    fn run_on_for<F, T>(
        rt: &tokio::runtime::Runtime,
        wait_for: Duration,
        fut: F,
        abandoned: impl FnOnce(T) + Send + 'static,
    ) -> Result<T>
    where
        F: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        // 0 waiting, 1 the waiter gave up, 2 the result was handed over.
        let state = Arc::new(AtomicU8::new(0));
        let task_state = Arc::clone(&state);
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        rt.spawn(async move {
            let out = fut.await;
            if task_state.compare_exchange(0, 2, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                let _ = tx.send(out);
            } else {
                abandoned(out);
            }
        });
        let wait = || match rx.recv_timeout(wait_for) {
            Ok(v) => Ok(v),
            Err(_) => {
                if state.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                    Err(anyhow!("shared ingest state timed out"))
                } else {
                    // Handed over just as the wait expired.
                    rx.recv().map_err(|_| anyhow!("shared ingest state timed out"))
                }
            }
        };
        match tokio::runtime::Handle::try_current() {
            Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(wait)
            }
            _ => wait(),
        }
    }

    fn runtime(&self) -> Result<&tokio::runtime::Runtime> {
        self.rt.as_ref().ok_or_else(|| anyhow!("shared ingest state is shut down"))
    }

    fn run<F, T>(&self, fut: F) -> Result<T>
    where
        F: Future<Output = Result<T>> + Send + 'static,
        T: Send + 'static,
    {
        self.run_or_undo(fut, |_| {})
    }

    /// [`Self::run`] through the breaker with the configured timeout; `undo` gets a late
    /// successful result the caller already gave up on.
    fn run_or_undo<F, T>(&self, fut: F, undo: impl FnOnce(T) + Send + 'static) -> Result<T>
    where
        F: Future<Output = Result<T>> + Send + 'static,
        T: Send + 'static,
    {
        let rt = self.runtime()?;
        let probe = self.breaker_enter()?;
        let res = Self::run_on_for(rt, self.timeout, fut, move |late: Result<T>| {
            if let Ok(v) = late {
                undo(v);
            }
        })
        .and_then(|r| r);
        self.breaker_exit(probe, res.is_ok());
        res
    }

    /// Every 1,000 calls, drop expired keys and old quota windows.
    fn maybe_prune(&self) {
        if self.calls.fetch_add(1, Ordering::Relaxed) % 1_000 != 999 {
            return;
        }
        let pool = self.pool.clone();
        let now = now_ms();
        let Ok(rt) = self.runtime() else { return };
        rt.spawn(async move {
            let _ = sqlx::query("DELETE FROM nanostore_ingest_idempotency WHERE expires_at_ms < $1")
                .bind(now)
                .execute(&pool)
                .await;
            let _ = sqlx::query("DELETE FROM nanostore_ingest_quota WHERE window_start_ms < $1")
                .bind(now - 3_600_000)
                .execute(&pool)
                .await;
        });
    }
}

impl SharedIngestState for PgSharedIngestState {
    fn backend(&self) -> &'static str {
        "postgres"
    }

    fn idem_claim(&self, tenant: &str, key: &str, body_sha256: &str, ttl: Duration) -> Result<IdemClaim> {
        self.idem_claim_detailed(tenant, key, body_sha256, ttl)
            .map(IdemClaimDetailed::into_basic)
    }

    fn idem_claim_detailed(
        &self,
        tenant: &str,
        key: &str,
        body_sha256: &str,
        ttl: Duration,
    ) -> Result<IdemClaimDetailed> {
        self.maybe_prune();
        let pool = self.pool.clone();
        let (tenant, key, hash) = (tenant.to_string(), key.to_string(), body_sha256.to_string());
        let owned_body_hash = hash.clone();
        let now = now_ms();
        let expires = now + ttl.as_millis() as i64;
        let claim_id = new_claim_id();
        let (t2, k2, c2) = (tenant.clone(), key.clone(), claim_id.clone());
        let undo_pool = self.pool.clone();
        let res = self.run_or_undo(
            async move {
                let is_undef_col = |err: &sqlx::Error| {
                    err.as_database_error()
                        .and_then(|d| d.code())
                        .as_deref()
                        == Some("42703")
                };
                for _ in 0..3 {
                    let claimed_res = sqlx::query(
                        "INSERT INTO nanostore_ingest_idempotency AS i \
                             (tenant_id, idem_key, body_sha256, state, accepted, outcome_json, \
                              claimed_at_ms, expires_at_ms, claim_id, heartbeat_at_ms) \
                         VALUES ($1, $2, $3, 'pending', NULL, NULL, $4, $5, $7, $4) \
                         ON CONFLICT (tenant_id, idem_key) DO UPDATE \
                             SET body_sha256 = EXCLUDED.body_sha256, state = 'pending', accepted = NULL, \
                                 outcome_json = NULL, claimed_at_ms = EXCLUDED.claimed_at_ms, \
                                 expires_at_ms = EXCLUDED.expires_at_ms, \
                                 claim_id = EXCLUDED.claim_id, heartbeat_at_ms = EXCLUDED.heartbeat_at_ms \
                             WHERE i.expires_at_ms <= $4 \
                                OR (i.state = 'pending' \
                                    AND COALESCE(i.heartbeat_at_ms, i.claimed_at_ms) <= $4 - $6 \
                                    AND i.body_sha256 = EXCLUDED.body_sha256) \
                         RETURNING 1",
                    )
                    .bind(&t2)
                    .bind(&k2)
                    .bind(&hash)
                    .bind(now)
                    .bind(expires)
                    .bind(STALE_PENDING_MS)
                    .bind(&c2)
                    .fetch_optional(&pool)
                    .await;
                    let claimed = match claimed_res {
                        Ok(r) => r,
                        Err(err) if is_undef_col(&err) => {
                            sqlx::query(
                                "INSERT INTO nanostore_ingest_idempotency AS i \
                                     (tenant_id, idem_key, body_sha256, state, accepted, claimed_at_ms, expires_at_ms, \
                                      claim_id, heartbeat_at_ms) \
                                 VALUES ($1, $2, $3, 'pending', NULL, $4, $5, $7, $4) \
                                 ON CONFLICT (tenant_id, idem_key) DO UPDATE \
                                     SET body_sha256 = EXCLUDED.body_sha256, state = 'pending', accepted = NULL, \
                                         claimed_at_ms = EXCLUDED.claimed_at_ms, expires_at_ms = EXCLUDED.expires_at_ms, \
                                         claim_id = EXCLUDED.claim_id, heartbeat_at_ms = EXCLUDED.heartbeat_at_ms \
                                     WHERE i.expires_at_ms <= $4 \
                                        OR (i.state = 'pending' \
                                            AND COALESCE(i.heartbeat_at_ms, i.claimed_at_ms) <= $4 - $6 \
                                            AND i.body_sha256 = EXCLUDED.body_sha256) \
                                 RETURNING 1",
                            )
                            .bind(&t2)
                            .bind(&k2)
                            .bind(&hash)
                            .bind(now)
                            .bind(expires)
                            .bind(STALE_PENDING_MS)
                            .bind(&c2)
                            .fetch_optional(&pool)
                            .await?
                        }
                        Err(err) => return Err(err.into()),
                    };
                    if claimed.is_some() {
                        return Ok(IdemClaimDetailed::Fresh);
                    }
                    let row_with_outcome: Result<
                        Option<(String, String, Option<i64>, Option<String>, Option<String>)>,
                        sqlx::Error,
                    > = sqlx::query_as(
                        "SELECT body_sha256, state, accepted, outcome_json, claim_id \
                         FROM nanostore_ingest_idempotency \
                         WHERE tenant_id = $1 AND idem_key = $2",
                    )
                    .bind(&t2)
                    .bind(&k2)
                    .fetch_optional(&pool)
                    .await;
                    let row = match row_with_outcome {
                        Ok(r) => r,
                        Err(err) if is_undef_col(&err) => {
                            let legacy: Option<(String, String, Option<i64>)> = sqlx::query_as(
                                "SELECT body_sha256, state, accepted FROM nanostore_ingest_idempotency \
                                 WHERE tenant_id = $1 AND idem_key = $2",
                            )
                            .bind(&t2)
                            .bind(&k2)
                            .fetch_optional(&pool)
                            .await?;
                            legacy.map(|(h, s, a)| (h, s, a, None, None))
                        }
                        Err(err) => return Err(err.into()),
                    };
                    let Some((h, state, accepted, outcome_json, row_claim_id)) = row else {
                        continue; // removed in between (release or prune): claim again
                    };
                    if h != hash {
                        return Ok(IdemClaimDetailed::Conflict);
                    }
                    return Ok(if state == "done" {
                        IdemClaimDetailed::Duplicate {
                            accepted: accepted.unwrap_or(0).max(0) as usize,
                            outcome: outcome_json.as_deref().and_then(|raw| {
                                IdemOutcome::decode_verified(raw, &h, row_claim_id.as_deref())
                            }),
                        }
                    } else {
                        IdemClaimDetailed::InFlight
                    });
                }
                Err(anyhow!("idempotency key kept changing while claiming"))
            },
            {
                // R3-a2-7: the caller gave up and wrote through its local fallback; a claim
                // that lands afterwards must not stay `pending` (other replicas would answer
                // 409 for two minutes, then write the batch again).
                let (tenant, key, claim_id) = (tenant.clone(), key.clone(), claim_id.clone());
                move |late: IdemClaimDetailed| {
                    if late == IdemClaimDetailed::Fresh {
                        tokio::spawn(async move {
                            let _ = sqlx::query(
                                "DELETE FROM nanostore_ingest_idempotency \
                                 WHERE tenant_id = $1 AND idem_key = $2 AND state = 'pending' AND claim_id = $3",
                            )
                            .bind(&tenant)
                            .bind(&key)
                            .bind(&claim_id)
                            .execute(&undo_pool)
                            .await;
                        });
                    }
                }
            },
        );
        if matches!(res, Ok(IdemClaimDetailed::Fresh)) {
            if let Ok(mut owned) = self.owned.lock() {
                owned.insert((tenant, key), (claim_id, owned_body_hash));
            }
        }
        res
    }

    fn idem_complete(&self, tenant: &str, key: &str, accepted: usize, ttl: Duration) -> Result<()> {
        self.idem_complete_with_outcome(tenant, key, accepted, None, ttl)
    }

    fn idem_complete_with_outcome(
        &self,
        tenant: &str,
        key: &str,
        accepted: usize,
        outcome: Option<&IdemOutcome>,
        ttl: Duration,
    ) -> Result<()> {
        let Some((owned_claim_id, owned_body_sha256)) = self.take_owned_claim(tenant, key) else {
            return Ok(());
        };
        let pool = self.pool.clone();
        let (tenant, key) = (tenant.to_string(), key.to_string());
        let expires = now_ms() + ttl.as_millis() as i64;
        let outcome_json = outcome
            .map(|o| o.with_owner(Some(owned_body_sha256.clone()), Some(owned_claim_id.clone())))
            .and_then(|o| o.encode_bounded());
        // P2-03: Fence settlement strictly to the active pending row matching BOTH `claim_id` AND
        // `body_sha256`, and set transaction-local `nanostore.idem_claim_verified = '1'` so the
        // `BEFORE UPDATE` trigger distinguishes verified HEAD settlements from delayed legacy
        // `rc.16`/`rc.17` settlements lacking a `claim_id` predicate.
        self.run(async move {
            let mut tx = pool.begin().await?;
            sqlx::query("SELECT set_config('nanostore.idem_claim_verified', '1', true)")
                .execute(&mut *tx)
                .await?;
            let res = sqlx::query(
                "UPDATE nanostore_ingest_idempotency \
                 SET state = 'done', \
                     accepted = $3, \
                     expires_at_ms = $4, \
                     outcome_json = $5 \
                 WHERE tenant_id = $1 \
                   AND idem_key = $2 \
                   AND state = 'pending' \
                   AND claim_id = $6 \
                   AND body_sha256 = $7",
            )
            .bind(&tenant)
            .bind(&key)
            .bind(accepted as i64)
            .bind(expires)
            .bind(outcome_json.as_deref())
            .bind(&owned_claim_id)
            .bind(&owned_body_sha256)
            .execute(&mut *tx)
            .await;
            match res {
                Ok(_) => {
                    tx.commit().await?;
                    Ok(())
                }
                Err(err)
                    if err
                        .as_database_error()
                        .and_then(|d| d.code())
                        .as_deref()
                        == Some("42703") =>
                {
                    let _ = tx.rollback().await;
                    let mut legacy_tx = pool.begin().await?;
                    sqlx::query("SELECT set_config('nanostore.idem_claim_verified', '1', true)")
                        .execute(&mut *legacy_tx)
                        .await?;
                    sqlx::query(
                        "UPDATE nanostore_ingest_idempotency \
                         SET state = 'done', accepted = $3, expires_at_ms = $4 \
                         WHERE tenant_id = $1 \
                           AND idem_key = $2 \
                           AND state = 'pending' \
                           AND claim_id = $5 \
                           AND body_sha256 = $6",
                    )
                    .bind(&tenant)
                    .bind(&key)
                    .bind(accepted as i64)
                    .bind(expires)
                    .bind(&owned_claim_id)
                    .bind(&owned_body_sha256)
                    .execute(&mut *legacy_tx)
                    .await?;
                    legacy_tx.commit().await?;
                    Ok(())
                }
                Err(err) => {
                    let _ = tx.rollback().await;
                    Err(err.into())
                }
            }
        })
    }

    fn idem_release(&self, tenant: &str, key: &str) -> Result<()> {
        // R3-a2-4: only this instance's own claim; one another replica took over stays.
        let Some((claim_id, _)) = self.take_owned_claim(tenant, key) else { return Ok(()) };
        let pool = self.pool.clone();
        let (tenant, key) = (tenant.to_string(), key.to_string());
        self.run(async move {
            sqlx::query(
                "DELETE FROM nanostore_ingest_idempotency \
                 WHERE tenant_id = $1 AND idem_key = $2 AND state = 'pending' AND claim_id = $3",
            )
            .bind(&tenant)
            .bind(&key)
            .bind(&claim_id)
            .execute(&pool)
            .await?;
            Ok(())
        })
    }

    fn idem_heartbeat(&self, tenant: &str, key: &str) -> Result<()> {
        let Some((claim_id, _)) = self.owned_claim(tenant, key) else { return Ok(()) };
        let pool = self.pool.clone();
        let (tenant, key) = (tenant.to_string(), key.to_string());
        let now = now_ms();
        self.run(async move {
            sqlx::query(
                "UPDATE nanostore_ingest_idempotency SET heartbeat_at_ms = $4 \
                 WHERE tenant_id = $1 AND idem_key = $2 AND state = 'pending' AND claim_id = $3",
            )
            .bind(&tenant)
            .bind(&key)
            .bind(&claim_id)
            .bind(now)
            .execute(&pool)
            .await?;
            Ok(())
        })
    }

    fn quota_charge(&self, tenant: &str, limits: QuotaLimits, c: QuotaCharge) -> Result<bool> {
        self.maybe_prune();
        let now = now_ms();
        let (start, prev_w) = window_of(&limits, now);
        let (xe, xb) = charge_excess(&limits, &c);
        let pool = self.pool.clone();
        let tenant = tenant.to_string();
        let sql = self.charge_sql.clone();
        self.run(async move {
            // Built once in `connect` from constant SQL fragments only; values are all bound.
            let row = sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(&tenant)
                .bind(start)
                .bind(prev_w)
                .bind(c.events as f64)
                .bind(c.bytes as f64)
                .bind(c.need_event_headroom)
                .bind(limits.cap_events())
                .bind(limits.cap_bytes())
                .bind(limits.max_eps as i64)
                .bind(limits.max_bytes_per_sec as i64)
                .bind(limits.window_ms())
                .bind(now)
                .fetch_optional(&pool)
                .await?;
            if row.is_some() && (xe > 0.0 || xb > 0.0) {
                sqlx::query(
                    "INSERT INTO nanostore_ingest_quota_debt AS t (tenant_id, debt_events, debt_bytes, as_of_ms) \
                     VALUES ($1, $2, $3, $4) \
                     ON CONFLICT (tenant_id) DO UPDATE SET \
                       debt_events = GREATEST(t.debt_events - $5 * ($4 - t.as_of_ms) / 1000.0, 0) + EXCLUDED.debt_events, \
                       debt_bytes = GREATEST(t.debt_bytes - $6 * ($4 - t.as_of_ms) / 1000.0, 0) + EXCLUDED.debt_bytes, \
                       as_of_ms = $4",
                )
                .bind(&tenant)
                .bind(xe)
                .bind(xb)
                .bind(now)
                .bind(limits.max_eps as f64)
                .bind(limits.max_bytes_per_sec as f64)
                .execute(&pool)
                .await?;
            }
            Ok(row.is_some())
        })
    }

    fn quota_refund_bytes(&self, tenant: &str, limits: QuotaLimits, bytes: u64) -> Result<()> {
        let (start, _) = window_of(&limits, now_ms());
        let pool = self.pool.clone();
        let tenant = tenant.to_string();
        self.run(async move {
            sqlx::query(
                "UPDATE nanostore_ingest_quota SET bytes = GREATEST(bytes - $3, 0) \
                 WHERE tenant_id = $1 AND window_start_ms = $2",
            )
            .bind(&tenant)
            .bind(start)
            .bind(bytes as f64)
            .execute(&pool)
            .await?;
            Ok(())
        })
    }
}

impl Drop for PgSharedIngestState {
    fn drop(&mut self) {
        if let Some(rt) = self.rt.take() {
            // The pool's connections live on `rt`: close them there, then stop it without
            // blocking (this may run inside an async context).
            let pool = self.pool.clone();
            let _ = Self::run_on(&rt, async move { pool.close().await });
            rt.shutdown_background();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> QuotaLimits {
        QuotaLimits { max_eps: 20, max_bytes_per_sec: 0, burst_secs: 1 }
    }

    #[test]
    fn quota_rule_matches_the_local_bucket() {
        let l = limits();
        let ev = |n| QuotaCharge { events: n, bytes: 0, need_event_headroom: false };
        assert!(quota_allows(&l, 0.0, 0.0, &ev(20)));
        assert!(!quota_allows(&l, 1.0, 0.0, &ev(20)));
        assert!(quota_allows(&l, 0.0, 0.0, &ev(500)), "oversized batch on an empty window");
        assert!(!quota_allows(&l, 0.5, 0.0, &ev(500)));
        let head = QuotaCharge { events: 0, bytes: 10, need_event_headroom: true };
        assert!(quota_allows(&l, 19.0, 0.0, &head));
        assert!(!quota_allows(&l, 19.5, 0.0, &head));
    }

    #[test]
    fn memory_backend_shares_keys_and_quota() {
        let s = InMemorySharedIngestState::new();
        let ttl = Duration::from_secs(60);
        assert_eq!(s.idem_claim("t", "k", "h1", ttl).unwrap(), IdemClaim::Fresh);
        assert_eq!(s.idem_claim("t", "k", "h1", ttl).unwrap(), IdemClaim::InFlight);
        assert_eq!(s.idem_claim("t", "k", "h2", ttl).unwrap(), IdemClaim::Conflict);
        s.idem_complete("t", "k", 5, ttl).unwrap();
        assert_eq!(s.idem_claim("t", "k", "h1", ttl).unwrap(), IdemClaim::Duplicate(5));
        assert_eq!(s.idem_claim("t2", "k", "h2", ttl).unwrap(), IdemClaim::Fresh, "keys are per tenant");
        s.idem_release("t2", "k").unwrap();
        assert_eq!(s.idem_claim("t2", "k", "h3", ttl).unwrap(), IdemClaim::Fresh, "a released claim is free");
        let l = limits();
        let ev = |n| QuotaCharge { events: n, bytes: 0, need_event_headroom: false };
        assert!(s.quota_charge("t", l, ev(20)).unwrap());
        assert!(!s.quota_charge("t", l, ev(1)).unwrap());
        assert!(s.quota_charge("other", l, ev(20)).unwrap(), "tenants are separate");
    }

    /// R3-a2-4 / a2-5: a heartbeating claim is never taken over, and a release only removes
    /// this instance's own claim.
    #[test]
    fn memory_backend_heartbeat_and_fenced_release() {
        let s = InMemorySharedIngestState::new();
        let ttl = Duration::from_secs(600);
        assert_eq!(s.idem_claim("t", "k", "h", ttl).unwrap(), IdemClaim::Fresh);
        {
            let mut g = s.inner.lock().unwrap();
            let e = g.idem.get_mut(&("t".to_string(), "k".to_string())).unwrap();
            e.claimed_at_ms -= STALE_PENDING_MS + 1_000; // claimed long ago ...
        }
        s.idem_heartbeat("t", "k").unwrap(); // ... but still alive
        assert_eq!(s.idem_claim("t", "k", "h", ttl).unwrap(), IdemClaim::InFlight);
        {
            let mut g = s.inner.lock().unwrap();
            let e = g.idem.get_mut(&("t".to_string(), "k".to_string())).unwrap();
            e.heartbeat_at_ms -= STALE_PENDING_MS + 1_000; // silent now
            g.owned.clear(); // the claim belongs to a replica that went away
        }
        assert_eq!(s.idem_claim("t", "k", "h", ttl).unwrap(), IdemClaim::Fresh, "takeover");
        let taken_over = s.inner.lock().unwrap().idem[&("t".to_string(), "k".to_string())].claim_id.clone();
        // A stale release with a different token never removes the new owner's claim.
        s.inner
            .lock()
            .unwrap()
            .owned
            .insert(("t".to_string(), "k".to_string()), ("old-owner".into(), "h".into()));
        s.idem_release("t", "k").unwrap();
        let g = s.inner.lock().unwrap();
        assert_eq!(g.idem[&("t".to_string(), "k".to_string())].claim_id, taken_over);
    }

    #[test]
    fn sliding_window_carries_the_previous_window() {
        let l = limits();
        let (start, w) = window_of(&l, 10_250);
        assert_eq!(start, 10_000);
        assert!((w - 0.75).abs() < 1e-9);
    }

    /// Runs in its own throwaway database when a test Postgres is configured.
    #[test]
    fn postgres_backend_shares_keys_and_quota() {
        let Ok(test_db) = nanosiem_test_db::PgDatabase::create_blocking("shared_state") else {
            eprintln!("skipped: set NANOSIEM_TEST_DATABASE_URL");
            return;
        };
        let s = PgSharedIngestState::connect(&test_db.url).unwrap();
        let tag = format!("t{}", now_ms());
        let ttl = Duration::from_secs(60);
        assert_eq!(s.idem_claim(&tag, "k", "h1", ttl).unwrap(), IdemClaim::Fresh);
        assert_eq!(s.idem_claim(&tag, "k", "h1", ttl).unwrap(), IdemClaim::InFlight);
        assert_eq!(s.idem_claim(&tag, "k", "h2", ttl).unwrap(), IdemClaim::Conflict);
        s.idem_complete(&tag, "k", 5, ttl).unwrap();
        assert_eq!(s.idem_claim(&tag, "k", "h1", ttl).unwrap(), IdemClaim::Duplicate(5));
        s.idem_claim(&tag, "r", "h1", ttl).unwrap();
        s.idem_release(&tag, "r").unwrap();
        assert_eq!(s.idem_claim(&tag, "r", "h9", ttl).unwrap(), IdemClaim::Fresh);
        let l = limits();
        let ev = |n| QuotaCharge { events: n, bytes: 0, need_event_headroom: false };
        assert!(s.quota_charge(&tag, l, ev(20)).unwrap());
        assert!(!s.quota_charge(&tag, l, ev(1)).unwrap());
        // Two "replicas" (threads) racing for the last tokens of a fresh tenant: exactly 20 pass.
        let s = std::sync::Arc::new(s);
        let race = format!("{tag}-race");
        // Start just after a window boundary so the whole race (~150 ms) sits in one 1 s
        // window: across a boundary the sliding window rightly frees part of the previous
        // window's charge, and the test then saw 21-22 admissions (flaky, timing only).
        let into_window = now_ms().rem_euclid(1_000);
        if into_window > 50 {
            std::thread::sleep(Duration::from_millis((1_000 - into_window + 5) as u64));
        }
        let ok: usize = (0..8)
            .map(|_| {
                let s = std::sync::Arc::clone(&s);
                let race = race.clone();
                std::thread::spawn(move || (0..5).filter(|_| s.quota_charge(&race, l, ev(1)).unwrap()).count())
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| h.join().unwrap())
            .sum();
        assert!(ok <= 20, "{ok} single-event charges passed a 20-event window");
    }

    #[test]
    fn d30_16_shared_state_quota_index_pool_cap_and_mem_idem_prune() {
        // 1. PG_SCHEMA includes `idx_nanostore_ingest_quota_window`.
        assert!(
            PG_SCHEMA
                .iter()
                .any(|s| s.contains("idx_nanostore_ingest_quota_window")
                    && s.contains("nanostore_ingest_quota (window_start_ms)")),
            "PG_SCHEMA must create idx_nanostore_ingest_quota_window"
        );

        // 2. Pool cap defaults to 4 (or caller-supplied nano-budget default) and clamps 1..=64.
        assert_eq!(parse_shared_state_max_connections(None), 4);
        assert_eq!(parse_shared_state_max_connections(Some("bad")), 4);
        assert_eq!(parse_shared_state_max_connections(Some("0")), 1);
        assert_eq!(parse_shared_state_max_connections(Some("12")), 12);
        assert_eq!(parse_shared_state_max_connections(Some("500")), 64);
        assert_eq!(parse_shared_state_max_connections_with_default(None, 16), 16);
        assert_eq!(
            parse_shared_state_max_connections_with_default(Some(""), 16),
            16
        );
        assert_eq!(
            parse_shared_state_max_connections_with_default(Some("auto"), 16),
            16
        );
        assert_eq!(
            parse_shared_state_max_connections_with_default(Some(" AUTO "), 32),
            32
        );
        assert_eq!(
            parse_shared_state_max_connections_with_default(Some("12"), 32),
            12
        );
        assert_eq!(
            parse_shared_state_max_connections_with_default(Some("0"), 32),
            1
        );
        assert_eq!(
            parse_shared_state_max_connections_with_default(Some("500"), 32),
            64
        );

        // 3. InMemorySharedIngestState prunes expired `idem` and orphaned `owned` entries.
        let s = InMemorySharedIngestState::new();
        {
            let mut g = s.inner.lock().unwrap();
            let expired_ts = now_ms() - 10_000;
            for i in 0..300 {
                let k = ("t".to_string(), format!("expired-{i}"));
                g.owned.insert(k.clone(), (format!("cid-{i}"), "h".into()));
                g.idem.insert(
                    k,
                    MemIdem {
                        body_sha256: "h".into(),
                        done: Some(1),
                        outcome: None,
                        claimed_at_ms: expired_ts - 1_000,
                        heartbeat_at_ms: expired_ts - 1_000,
                        expires_at_ms: expired_ts,
                        claim_id: format!("cid-{i}"),
                    },
                );
            }
            // Add one live key that must survive pruning!
            let live_k = ("t".to_string(), "live-key".to_string());
            g.owned
                .insert(live_k.clone(), ("cid-live".into(), "h-live".into()));
            g.idem.insert(
                live_k,
                MemIdem {
                    body_sha256: "h-live".into(),
                    done: None,
                    outcome: None,
                    claimed_at_ms: now_ms(),
                    heartbeat_at_ms: now_ms(),
                    expires_at_ms: now_ms() + 60_000,
                    claim_id: "cid-live".into(),
                },
            );
            // Set counter so the very next `idem_claim` triggers the periodic 256-call sweep.
            g.idem_calls = 255;
        }
        assert_eq!(
            s.idem_claim("t", "trigger", "h-trig", Duration::from_secs(60))
                .unwrap(),
            IdemClaim::Fresh
        );
        let g = s.inner.lock().unwrap();
        assert_eq!(
            g.idem.len(),
            2,
            "all 300 expired idem entries must be pruned, leaving only live-key + trigger"
        );
        assert_eq!(
            g.owned.len(),
            2,
            "all 300 expired owned entries must be pruned alongside idem"
        );
        assert!(g.idem.contains_key(&("t".to_string(), "live-key".to_string())));
        assert!(g.idem.contains_key(&("t".to_string(), "trigger".to_string())));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pg_connect_error_inside_async_runtime_does_not_panic_on_rt_drop() {
        // Regression for live 3-VM cold-boot panic: previously `PgSharedIngestState::connect`
        // dropped its local `Runtime` directly via `??` on connect/DDL failure while running
        // inside an outer Tokio async runtime, panicking with
        // "Cannot drop a runtime in a context where blocking is not allowed".
        let res = PgSharedIngestState::connect("postgres://127.0.0.1:1/nonexistent");
        assert!(res.is_err(), "unreachable Postgres URL must return Err cleanly without panicking");
    }

    #[test]
    fn astra_r2_p2_03_idem_outcome_verifies_body_sha256_and_claim_id_and_schema_has_reclaim_trigger() {
        // 1. PG_SCHEMA includes the idempotent BEFORE UPDATE reclaim trigger clearing stale outcome_json.
        assert!(
            PG_SCHEMA.iter().any(|s| s.contains("nanostore_ingest_idempotency_clear_stale_outcome")
                && s.contains("NEW.outcome_json := NULL")),
            "P2-03: PG_SCHEMA must install BEFORE UPDATE trigger clearing stale outcome_json on reclaim"
        );

        // 2. `decode_verified` accepts matching (body_sha256, claim_id) and rejects every mismatch!
        let valid = IdemOutcome {
            version: IDEM_OUTCOME_VERSION,
            kind: "direct_ocsf".to_string(),
            accepted: 3,
            rejected: 1,
            malformed_events: 0,
            oversize_rejected_events: 0,
            pipeline_dropped_events: 0,
            unknown_quarantined: 0,
            errors: vec![IdemEventError {
                index: 2,
                error: "invalid_time".to_string(),
            }],
            body_sha256: None,
            claim_id: None,
        }
        .with_owner(Some("sha-new".to_string()), Some("claim-new".to_string()));
        let valid_json = valid.encode_bounded().unwrap();

        assert_eq!(
            IdemOutcome::decode_verified(&valid_json, "sha-new", Some("claim-new")),
            Some(valid.clone())
        );
        assert_eq!(
            IdemOutcome::decode_verified(&valid_json, "sha-other", Some("claim-new")),
            None,
            "mismatched body_sha256 must reject stale outcome_json"
        );
        assert_eq!(
            IdemOutcome::decode_verified(&valid_json, "sha-new", Some("claim-other")),
            None,
            "mismatched claim_id must reject stale outcome_json"
        );

        // Legacy outcome_json lacking embedded `body_sha256`/`claim_id` must fail closed (`None`)
        // so callers fall back to `unknown_legacy_partial` instead of trusting a potentially stale row!
        let legacy_json = r#"{"version":1,"kind":"direct_ocsf","accepted":2,"rejected":1,"errors":[{"index":0,"error":"invalid_json"}]}"#;
        assert_eq!(
            IdemOutcome::decode_verified(legacy_json, "sha-new", Some("claim-new")),
            None,
            "legacy outcome_json without owner metadata must not be trusted after reclaim"
        );
    }

    #[test]
    fn astra_r3_r2_05_and_p2_03_42501_tolerance_v2_claim_prefix_and_fenced_settle() {
        // R2-05: Only SQLSTATE 42501 (insufficient_privilege / must be owner) triggers table-existence
        // tolerance in `ensure_schema`; schema-drift / missing-table errors are NEVER swallowed.
        assert!(is_pg_insufficient_privilege_code(Some("42501")));
        assert!(!is_pg_insufficient_privilege_code(Some("42P01")));
        assert!(!is_pg_insufficient_privilege_code(Some("42703")));
        assert!(!is_pg_insufficient_privilege_code(None));

        // P2-03: HEAD claim IDs carry `v2:` prefix and PG_SCHEMA trigger fences unverified legacy
        // settlements targeting any `v2:%` claim row.
        let cid = new_claim_id();
        assert!(
            cid.starts_with(HEAD_CLAIM_ID_PREFIX),
            "HEAD claim_id `{cid}` must carry `{HEAD_CLAIM_ID_PREFIX}` prefix"
        );
        assert!(
            PG_SCHEMA.iter().any(|s| s.contains("OLD.claim_id LIKE 'v2:%'")
                && s.contains("nanostore.idem_claim_verified")
                && s.contains("RETURN NULL")),
            "P2-03: PG_SCHEMA trigger must ignore unverified legacy settlements on HEAD v2: claims"
        );

        // P2-03: Delayed Writer A (whose stale claim was taken over by Writer B) MUST NOT settle
        // Writer B's active pending claim or overwrite its accepted count!
        let s = InMemorySharedIngestState::new();
        let ttl = Duration::from_secs(600);
        assert_eq!(s.idem_claim("t", "k-fence", "body-h", ttl).unwrap(), IdemClaim::Fresh);
        let claim_a = s
            .inner
            .lock()
            .unwrap()
            .idem
            .get(&("t".to_string(), "k-fence".to_string()))
            .unwrap()
            .claim_id
            .clone();
        assert!(claim_a.starts_with(HEAD_CLAIM_ID_PREFIX));

        // Age Writer A's claim past STALE_PENDING_MS and let Writer B take over.
        {
            let mut g = s.inner.lock().unwrap();
            let e = g.idem.get_mut(&("t".to_string(), "k-fence".to_string())).unwrap();
            e.claimed_at_ms -= STALE_PENDING_MS + 1_000;
            e.heartbeat_at_ms -= STALE_PENDING_MS + 1_000;
            g.owned.clear();
        }
        assert_eq!(
            s.idem_claim("t", "k-fence", "body-h", ttl).unwrap(),
            IdemClaim::Fresh,
            "Writer B takes over stale pending claim"
        );
        let claim_b = s
            .inner
            .lock()
            .unwrap()
            .idem
            .get(&("t".to_string(), "k-fence".to_string()))
            .unwrap()
            .claim_id
            .clone();
        assert_ne!(claim_a, claim_b);

        // Simulate delayed Writer A holding its old token attempting to settle with accepted=77.
        {
            let mut g = s.inner.lock().unwrap();
            g.owned
                .insert(("t".to_string(), "k-fence".to_string()), (claim_a, "body-h".into()));
        }
        s.idem_complete("t", "k-fence", 77, ttl).unwrap();
        assert_eq!(
            s.idem_claim("t", "k-fence", "body-h", ttl).unwrap(),
            IdemClaim::InFlight,
            "P2-03: delayed Writer A must NEVER settle Writer B's pending claim"
        );

        // Now restore Writer B's ownership token and settle legitimately with accepted=2.
        {
            let mut g = s.inner.lock().unwrap();
            g.owned
                .insert(("t".to_string(), "k-fence".to_string()), (claim_b, "body-h".into()));
        }
        s.idem_complete("t", "k-fence", 2, ttl).unwrap();
        assert_eq!(
            s.idem_claim("t", "k-fence", "body-h", ttl).unwrap(),
            IdemClaim::Duplicate(2)
        );
    }
}
