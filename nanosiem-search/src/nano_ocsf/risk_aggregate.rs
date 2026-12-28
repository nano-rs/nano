// SPDX-License-Identifier: AGPL-3.0-or-later

//! Incremental hourly entity-risk aggregate (Design 2B).
//!
//! Entity risk (`/api/risk/*` rollups and `dataset=risk`) used to re-scan every OCSF `2004`
//! finding of the last 7 days on each request, behind a top-K scan cap (`RISK_SCAN_CAP`,
//! `SIGNALS_RISK_SCAN_CAP`) that silently dropped the oldest findings once a noisy rule pushed
//! the 7-day volume past it. This module keeps a per-segment fold of those findings into hourly
//! buckets keyed by `(tenant_id, entity, entity_type, hour_bucket_ms)`:
//!
//! - **Incremental.** Committed `nano/spool` segments are immutable, so a segment is folded at
//!   most once per `(tenant, segment_id, row_count)`. Newly flushed alerting `2004` findings
//!   land in new segments and are folded on the next read; compaction replaces segment ids, and
//!   folds for ids no longer in the snapshot are evicted. There is no separate writer that can
//!   drift from the stored findings, and a restart lazily rebuilds from the `2004` segments.
//! - **Exact.** Decay and `risk_clears` change at instants, not hour edges. Every hour that
//!   contains such an instant (the 24h / 3d / 5d / 7d cut-offs, a clear, `now` for the
//!   continuous `dataset=risk` decay) is a *residual hour*: its findings are read raw and
//!   accumulated with the original per-row logic, while every other hour sits wholly inside one
//!   decay band and contributes its pre-summed bucket. The result matches the raw scan.
//! - **RBAC fail-closed.** Buckets carry no origin provenance, so callers use the aggregate only
//!   when `!scope.is_restricted()`; restricted scopes keep the origin-filtered raw scan.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};

pub const HOUR_MS: i64 = 3_600_000;
pub const DAY_MS: i64 = 86_400_000;
/// More residual hours than this (e.g. hundreds of recent clears) falls back to the raw scan.
pub const MAX_RESIDUAL_HOURS: usize = 64;
/// Env switch; `0` / `false` / `off` disables the aggregate (raw scans everywhere).
pub const RISK_AGGREGATE_ENV: &str = "NANO_RISK_ENTITY_AGGREGATE";

pub fn aggregate_enabled() -> bool {
    aggregate_enabled_from(std::env::var(RISK_AGGREGATE_ENV).ok().as_deref())
}

pub fn aggregate_enabled_from(raw: Option<&str>) -> bool {
    !matches!(
        raw.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("0" | "false" | "off" | "no")
    )
}

#[inline]
pub fn hour_floor(ts_ms: i64) -> i64 {
    ts_ms.div_euclid(HOUR_MS) * HOUR_MS
}

/// One finding's contribution to entity risk, extracted with the SAME per-row logic the raw
/// rollup uses (so folded buckets and raw rows agree by construction).
#[derive(Debug, Clone)]
pub struct RiskContribution {
    pub entity: String,
    pub entity_type: String,
    /// Lower = more specific (only used by the `/api/risk` rollup flavor).
    pub type_rank: usize,
    pub ts_ms: i64,
    pub score: f64,
    pub rule_id: String,
    pub rule_name: String,
    pub severity: String,
    pub tactics: Vec<String>,
}

/// Pre-summed findings of one `(entity, entity_type)` within one UTC hour.
#[derive(Debug, Clone)]
pub struct HourBucket {
    pub count: u64,
    pub sum_score: f64,
    /// `Σ score · 2^((ts − hour_start) / 24h)`: lets continuous 24h-half-life decay be applied
    /// exactly at query time as `sum_exp · 2^((hour_start − anchor) / 24h)`.
    pub sum_exp: f64,
    pub rules: BTreeSet<String>,
    pub tactics: BTreeSet<String>,
    pub min_ts_ms: i64,
    pub max_ts_ms: i64,
    pub last_ts_ms: i64,
    pub last_rule_name: String,
    pub last_severity: String,
    pub type_rank: usize,
}

impl HourBucket {
    fn new(c: &RiskContribution) -> Self {
        Self {
            count: 0,
            sum_score: 0.0,
            sum_exp: 0.0,
            rules: BTreeSet::new(),
            tactics: BTreeSet::new(),
            min_ts_ms: i64::MAX,
            max_ts_ms: i64::MIN,
            last_ts_ms: i64::MIN,
            last_rule_name: String::new(),
            last_severity: String::new(),
            type_rank: c.type_rank,
        }
    }

    fn add(&mut self, hour: i64, c: RiskContribution) {
        self.count += 1;
        self.sum_score += c.score;
        self.sum_exp += c.score * 2f64.powf((c.ts_ms - hour) as f64 / DAY_MS as f64);
        if !c.rule_id.is_empty() {
            self.rules.insert(c.rule_id);
        }
        self.tactics.extend(c.tactics);
        self.min_ts_ms = self.min_ts_ms.min(c.ts_ms);
        self.max_ts_ms = self.max_ts_ms.max(c.ts_ms);
        if c.ts_ms >= self.last_ts_ms {
            self.last_ts_ms = c.ts_ms;
            self.last_rule_name = c.rule_name;
            self.last_severity = c.severity;
        }
    }

    fn merge(&mut self, o: &HourBucket) {
        self.count += o.count;
        self.sum_score += o.sum_score;
        self.sum_exp += o.sum_exp;
        self.rules.extend(o.rules.iter().cloned());
        self.tactics.extend(o.tactics.iter().cloned());
        self.min_ts_ms = self.min_ts_ms.min(o.min_ts_ms);
        self.max_ts_ms = self.max_ts_ms.max(o.max_ts_ms);
        if o.last_ts_ms >= self.last_ts_ms {
            self.last_ts_ms = o.last_ts_ms;
            self.last_rule_name = o.last_rule_name.clone();
            self.last_severity = o.last_severity.clone();
        }
    }
}

/// `(entity, entity_type, hour_bucket_ms)`; the tenant is part of the fold cache key.
pub type BucketKey = (String, String, i64);
pub type Buckets = HashMap<BucketKey, HourBucket>;

pub fn fold_contributions(contribs: impl IntoIterator<Item = RiskContribution>) -> Buckets {
    let mut out: Buckets = HashMap::new();
    for c in contribs {
        if !c.score.is_finite() || c.score <= 0.0 {
            continue;
        }
        let hour = hour_floor(c.ts_ms);
        let key = (c.entity.clone(), c.entity_type.clone(), hour);
        out.entry(key)
            .or_insert_with(|| HourBucket::new(&c))
            .add(hour, c);
    }
    out
}

/// One segment's fold.
#[derive(Debug, Clone)]
pub struct SegmentFold {
    /// Earliest hour folded (rows before it were skipped).
    pub from_hour_ms: i64,
    pub buckets: Buckets,
    /// The per-segment read was itself truncated (partial).
    pub truncated: bool,
    /// Rows that carried no timestamp and therefore could not be bucketed. Callers whose raw
    /// path anchors such rows at query time (`dataset=risk`) fall back to the raw scan.
    pub untimed_rows: u64,
}

impl SegmentFold {
    /// Rough heap + inline footprint of this fold, used for the cache byte budget.
    pub fn estimated_bytes(&self) -> usize {
        const ENTRY_OVERHEAD: usize = 48; // hash-table slot, control bytes, padding
        const SET_ITEM_OVERHEAD: usize = 32; // B-tree node share per element
        let mut total = std::mem::size_of::<Self>();
        for ((entity, etype, _), b) in &self.buckets {
            total += ENTRY_OVERHEAD
                + std::mem::size_of::<BucketKey>()
                + std::mem::size_of::<HourBucket>()
                + entity.capacity()
                + etype.capacity()
                + b.last_rule_name.capacity()
                + b.last_severity.capacity();
            total += b
                .rules
                .iter()
                .chain(b.tactics.iter())
                .map(|s| s.capacity() + std::mem::size_of::<String>() + SET_ITEM_OVERHEAD)
                .sum::<usize>();
        }
        total
    }
}

/// Identity of a foldable `2004` segment (hot or cold).
///
/// `content` pins the segment's bytes, not just its name: a GDPR `RedactFields` rewrite keeps
/// the `segment_id` and `row_count` of a cold segment but changes its object key, length and
/// SHA-256, so a fold keyed on `(segment_id, row_count)` alone would keep serving the erased
/// values (audit P0-2).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FoldSegmentId {
    pub segment_id: String,
    pub row_count: u64,
    /// Content identity: cold = `sha256|object_key|bytes`; hot = file / wire bytes, event-time
    /// span and path.
    pub content: String,
    /// Newest event in the segment (drives stale-fold eviction).
    pub max_event_time_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FoldKey {
    flavor: &'static str,
    tenant: Option<String>,
    seg: FoldSegmentId,
}

/// Merged aggregate for one query.
#[derive(Debug, Default)]
pub struct MergedAggregate {
    pub buckets: Buckets,
    pub truncated: bool,
    /// Segments folded by THIS call (0 on a warm cache).
    pub folded_now: usize,
    /// Sum of [`SegmentFold::untimed_rows`] over the merged folds.
    pub untimed_rows: u64,
}

/// Env override for the fold cache byte budget.
pub const RISK_AGGREGATE_MAX_BYTES_ENV: &str = "NANO_RISK_AGGREGATE_MAX_BYTES";
/// Default fold cache byte budget (64 MiB on large hosts; scaled to 24 MiB on <= 5 GiB containers),
/// shared by every flavor and tenant.
pub const DEFAULT_RISK_AGGREGATE_MAX_BYTES: usize = 64 * 1024 * 1024;
/// Folds of segments whose newest event is older than this are evicted (the aggregate only ever
/// reads the last 7 days; one extra day of slack).
pub const STALE_FOLD_AGE_MS: i64 = 8 * DAY_MS;
/// How long a caller waits for another caller already folding the same segment.
const INFLIGHT_WAIT: std::time::Duration = std::time::Duration::from_secs(120);

/// Dynamically scaled default fold cache byte budget (`clamp(4% RAM, 64 MiB, 2 GiB)` via
/// [`nano_budget::RuntimeResourceBudget::risk_aggregate_max_bytes`]).
pub fn default_risk_aggregate_max_bytes() -> usize {
    nano_budget::RuntimeResourceBudget::detect().risk_aggregate_max_bytes()
}

pub fn max_bytes_from(raw: Option<&str>) -> usize {
    raw.filter(|s| !nano_budget::is_auto_or_empty(s))
        .and_then(nano_budget::parse_human_memory_bytes)
        .filter(|&n| n > 0)
        .unwrap_or_else(default_risk_aggregate_max_bytes)
}

struct CacheEntry {
    fold: Arc<SegmentFold>,
    bytes: usize,
    tick: u64,
}

/// Byte-bounded, globally LRU-ordered fold cache across every `(flavor, tenant, segment)`.
#[derive(Default)]
struct FoldCache {
    map: HashMap<FoldKey, CacheEntry>,
    /// `tick -> key`, oldest first.
    lru: BTreeMap<u64, FoldKey>,
    total_bytes: usize,
    next_tick: u64,
}

impl FoldCache {
    fn touch(&mut self, key: &FoldKey) -> Option<Arc<SegmentFold>> {
        let tick = self.next_tick;
        let e = self.map.get_mut(key)?;
        self.lru.remove(&e.tick);
        e.tick = tick;
        self.next_tick += 1;
        self.lru.insert(tick, key.clone());
        Some(Arc::clone(&e.fold))
    }

    fn remove(&mut self, key: &FoldKey) {
        if let Some(e) = self.map.remove(key) {
            self.lru.remove(&e.tick);
            self.total_bytes -= e.bytes;
        }
    }

    fn insert(&mut self, key: FoldKey, fold: Arc<SegmentFold>, bytes: usize, max_bytes: usize) {
        self.remove(&key);
        let tick = self.next_tick;
        self.next_tick += 1;
        self.lru.insert(tick, key.clone());
        self.map.insert(key, CacheEntry { fold, bytes, tick });
        self.total_bytes += bytes;
        while self.total_bytes > max_bytes {
            let Some((_, oldest)) = self.lru.pop_first() else {
                break;
            };
            if let Some(e) = self.map.remove(&oldest) {
                self.total_bytes -= e.bytes;
            }
        }
    }

    fn retain(&mut self, mut keep: impl FnMut(&FoldKey) -> bool) {
        let drop: Vec<FoldKey> = self.map.keys().filter(|k| !keep(k)).cloned().collect();
        for k in &drop {
            self.remove(k);
        }
    }
}

type InflightSlot = Arc<(Mutex<bool>, Condvar)>;

/// Releases an in-flight fold slot (and wakes its waiters) even when the fold errors or panics.
struct InflightGuard<'a> {
    agg: &'a EntityRiskAggregate,
    key: FoldKey,
    slot: InflightSlot,
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        let mut inflight = self.agg.inflight.lock().unwrap_or_else(|e| e.into_inner());
        if inflight.get(&self.key).is_some_and(|s| Arc::ptr_eq(s, &self.slot)) {
            inflight.remove(&self.key);
        }
        drop(inflight);
        let (done, cv) = &*self.slot;
        *done.lock().unwrap_or_else(|e| e.into_inner()) = true;
        cv.notify_all();
    }
}

/// Process-wide cache of per-segment folds.
pub struct EntityRiskAggregate {
    folds: Mutex<FoldCache>,
    /// Folds currently being computed, so concurrent cold reads of the same segment fold it
    /// once (single-flight) instead of each downloading and scanning it.
    inflight: Mutex<HashMap<FoldKey, InflightSlot>>,
    folds_total: AtomicU64,
    max_bytes: usize,
}

impl Default for EntityRiskAggregate {
    fn default() -> Self {
        Self::with_max_bytes(max_bytes_from(
            std::env::var(RISK_AGGREGATE_MAX_BYTES_ENV).ok().as_deref(),
        ))
    }
}

impl EntityRiskAggregate {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_max_bytes(max_bytes: usize) -> Self {
        Self {
            folds: Mutex::new(FoldCache::default()),
            inflight: Mutex::new(HashMap::new()),
            folds_total: AtomicU64::new(0),
            max_bytes: max_bytes.max(1),
        }
    }

    /// Total segment folds performed (for tests / metrics).
    pub fn folds_total(&self) -> u64 {
        self.folds_total.load(Ordering::Relaxed)
    }

    /// Estimated bytes held by cached folds.
    pub fn cached_bytes(&self) -> usize {
        self.folds.lock().unwrap_or_else(|e| e.into_inner()).total_bytes
    }

    /// Number of cached folds.
    pub fn cached_folds(&self) -> usize {
        self.folds.lock().unwrap_or_else(|e| e.into_inner()).map.len()
    }

    /// Drop every cached fold (any flavor, any tenant) of a segment whose newest event is older
    /// than `cutoff_ms`, so tenants that stop querying do not pin folds forever.
    pub fn evict_stale(&self, cutoff_ms: i64) {
        let mut cache = self.folds.lock().unwrap_or_else(|e| e.into_inner());
        cache.retain(|k| k.seg.max_event_time_ms >= cutoff_ms);
    }

    fn cache_fold(&self, key: FoldKey, fold: &Arc<SegmentFold>) {
        if fold.truncated {
            return;
        }
        let bytes = fold.estimated_bytes();
        // One huge segment must not flush the whole cache: still served for this query, never
        // cached.
        if bytes > self.max_bytes / 4 {
            return;
        }
        let mut cache = self.folds.lock().unwrap_or_else(|e| e.into_inner());
        cache.insert(key, Arc::clone(fold), bytes, self.max_bytes);
    }

    /// Merge the folds of `segments`, folding (via `fold`) any segment not yet cached or cached
    /// from a later hour than `need_from_hour_ms`. Folds of segments of the same
    /// `(flavor, tenant)` that are not in `segments` and end at or before
    /// `evict_missing_until` are evicted (compacted / GC'd away: had they been alive they would
    /// be in `segments`); `None` evicts none. Folds of stale segments (any flavor / tenant) are
    /// always evicted.
    pub fn merged<E>(
        &self,
        flavor: &'static str,
        tenant: Option<&str>,
        segments: &[FoldSegmentId],
        need_from_hour_ms: i64,
        evict_missing_until: Option<i64>,
        fold: impl FnMut(usize, i64) -> Result<SegmentFold, E>,
    ) -> Result<MergedAggregate, E> {
        self.merged_with_cancel(
            flavor,
            tenant,
            segments,
            need_from_hour_ms,
            evict_missing_until,
            fold,
            || Ok(()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn merged_with_cancel<E>(
        &self,
        flavor: &'static str,
        tenant: Option<&str>,
        segments: &[FoldSegmentId],
        need_from_hour_ms: i64,
        evict_missing_until: Option<i64>,
        fold: impl FnMut(usize, i64) -> Result<SegmentFold, E>,
        check_cancel: impl FnMut() -> Result<(), E>,
    ) -> Result<MergedAggregate, E> {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        self.merged_at_with_cancel(
            now_ms,
            flavor,
            tenant,
            segments,
            need_from_hour_ms,
            evict_missing_until,
            fold,
            check_cancel,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn merged_at<E>(
        &self,
        now_ms: i64,
        flavor: &'static str,
        tenant: Option<&str>,
        segments: &[FoldSegmentId],
        need_from_hour_ms: i64,
        evict_missing_until: Option<i64>,
        fold: impl FnMut(usize, i64) -> Result<SegmentFold, E>,
    ) -> Result<MergedAggregate, E> {
        self.merged_at_with_cancel(
            now_ms,
            flavor,
            tenant,
            segments,
            need_from_hour_ms,
            evict_missing_until,
            fold,
            || Ok(()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn merged_at_with_cancel<E>(
        &self,
        now_ms: i64,
        flavor: &'static str,
        tenant: Option<&str>,
        segments: &[FoldSegmentId],
        need_from_hour_ms: i64,
        evict_missing_until: Option<i64>,
        mut fold: impl FnMut(usize, i64) -> Result<SegmentFold, E>,
        mut check_cancel: impl FnMut() -> Result<(), E>,
    ) -> Result<MergedAggregate, E> {
        let tenant = tenant.map(str::to_string);
        let key_of = |seg: &FoldSegmentId| FoldKey {
            flavor,
            tenant: tenant.clone(),
            seg: seg.clone(),
        };
        let mut chosen: Vec<Arc<SegmentFold>> = Vec::with_capacity(segments.len());
        let mut to_fold: Vec<usize> = Vec::new();
        {
            let mut cache = self.folds.lock().unwrap_or_else(|e| e.into_inner());
            let stale_cutoff = now_ms.saturating_sub(STALE_FOLD_AGE_MS);
            let live: HashSet<&FoldSegmentId> = if evict_missing_until.is_some() {
                segments.iter().collect()
            } else {
                HashSet::new()
            };
            cache.retain(|k| {
                k.seg.max_event_time_ms >= stale_cutoff
                    && (evict_missing_until.is_none_or(|u| k.seg.max_event_time_ms > u)
                        || k.flavor != flavor
                        || k.tenant != tenant
                        || live.contains(&k.seg))
            });
            for (i, seg) in segments.iter().enumerate() {
                match cache.touch(&key_of(seg)) {
                    Some(f) if f.from_hour_ms <= need_from_hour_ms => chosen.push(f),
                    _ => to_fold.push(i),
                }
            }
        }

        // Single-flight: lead the folds nobody else is computing; wait for the rest only AFTER
        // our own are done (a caller never waits while holding a slot, so no deadlock).
        let mut lead: Vec<(usize, InflightGuard<'_>)> = Vec::new();
        let mut wait: Vec<(usize, InflightSlot)> = Vec::new();
        {
            let mut inflight = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
            for &i in &to_fold {
                let key = key_of(&segments[i]);
                match inflight.get(&key) {
                    Some(slot) => wait.push((i, Arc::clone(slot))),
                    None => {
                        let slot: InflightSlot = Arc::new((Mutex::new(false), Condvar::new()));
                        inflight.insert(key.clone(), Arc::clone(&slot));
                        lead.push((i, InflightGuard { agg: self, key, slot }));
                    }
                }
            }
        }
        let mut folded_now = 0usize;
        for (i, guard) in lead {
            check_cancel()?;
            let f = Arc::new(fold(i, need_from_hour_ms)?);
            folded_now += 1;
            self.folds_total.fetch_add(1, Ordering::Relaxed);
            self.cache_fold(guard.key.clone(), &f);
            drop(guard);
            chosen.push(f);
        }
        for (i, slot) in wait {
            {
                let (done, cv) = &*slot;
                let deadline = std::time::Instant::now() + INFLIGHT_WAIT;
                let mut g = done.lock().unwrap_or_else(|e| e.into_inner());
                while !*g {
                    check_cancel()?;
                    let Some(rem) = deadline.checked_duration_since(std::time::Instant::now())
                    else {
                        break;
                    };
                    let step = rem.min(std::time::Duration::from_millis(50));
                    let (ng, _) = cv
                        .wait_timeout(g, step)
                        .unwrap_or_else(|e| e.into_inner());
                    g = ng;
                }
            }
            check_cancel()?;
            let cached = {
                let mut cache = self.folds.lock().unwrap_or_else(|e| e.into_inner());
                cache.touch(&key_of(&segments[i]))
            };
            match cached {
                Some(f) if f.from_hour_ms <= need_from_hour_ms => chosen.push(f),
                // The leader failed, needed a later hour, or its fold was not cacheable.
                _ => {
                    check_cancel()?;
                    let f = Arc::new(fold(i, need_from_hour_ms)?);
                    folded_now += 1;
                    self.folds_total.fetch_add(1, Ordering::Relaxed);
                    self.cache_fold(key_of(&segments[i]), &f);
                    chosen.push(f);
                }
            }
        }

        let mut out = MergedAggregate {
            folded_now,
            ..MergedAggregate::default()
        };
        for f in chosen {
            out.truncated |= f.truncated;
            out.untimed_rows = out.untimed_rows.saturating_add(f.untimed_rows);
            for (k, b) in &f.buckets {
                if k.2 < need_from_hour_ms {
                    continue;
                }
                match out.buckets.get_mut(k) {
                    Some(dst) => dst.merge(b),
                    None => {
                        out.buckets.insert(k.clone(), b.clone());
                    }
                }
            }
        }
        Ok(out)
    }
}

/// Hours containing any of `instants` at or after `from_hour_ms` (and before `until_hour_ms`
/// when given). `None` when there are more than [`MAX_RESIDUAL_HOURS`].
pub fn residual_hours(
    instants: impl IntoIterator<Item = i64>,
    from_hour_ms: i64,
    until_hour_ms: Option<i64>,
) -> Option<BTreeSet<i64>> {
    let mut out = BTreeSet::new();
    for t in instants {
        let h = hour_floor(t);
        if h < from_hour_ms || until_hour_ms.is_some_and(|u| h > u) {
            continue;
        }
        out.insert(h);
        if out.len() > MAX_RESIDUAL_HOURS {
            return None;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(entity: &str, ts: i64, score: f64, rule: &str) -> RiskContribution {
        RiskContribution {
            entity: entity.into(),
            entity_type: "user".into(),
            type_rank: 0,
            ts_ms: ts,
            score,
            rule_id: rule.into(),
            rule_name: format!("n-{rule}"),
            severity: "high".into(),
            tactics: vec!["TA0001".into()],
        }
    }

    fn sid(id: &str, rows: u64) -> FoldSegmentId {
        FoldSegmentId {
            segment_id: id.into(),
            row_count: rows,
            content: format!("{id}-v1"),
            max_event_time_ms: i64::MAX,
        }
    }

    fn sf(buckets: Buckets, from: i64) -> SegmentFold {
        SegmentFold { from_hour_ms: from, buckets, truncated: false, untimed_rows: 0 }
    }

    #[test]
    fn folds_are_cached_per_segment_and_evicted_when_segment_disappears() {
        let agg = EntityRiskAggregate::new();
        let base = 1_760_000_000_000i64 - 1_760_000_000_000i64 % HOUR_MS;
        let segs = vec![sid("a", 2), sid("b", 1)];
        let fold = |i: usize, from: i64| -> Result<SegmentFold, ()> {
            let rows = if i == 0 {
                vec![c("alice", base + 10, 10.0, "r1"), c("alice", base + 20, 5.0, "r2")]
            } else {
                vec![c("alice", base + HOUR_MS + 1, 7.0, "r1")]
            };
            Ok(sf(fold_contributions(rows), from))
        };
        let m = agg.merged("t", None, &segs, base, Some(i64::MAX), fold).unwrap();
        assert_eq!(m.folded_now, 2);
        let b0 = &m.buckets[&("alice".into(), "user".into(), base)];
        assert_eq!((b0.count, b0.sum_score, b0.rules.len()), (2, 15.0, 2));
        // Warm: nothing re-folded.
        let m2 = agg.merged("t", None, &segs, base, Some(i64::MAX), fold).unwrap();
        assert_eq!(m2.folded_now, 0);
        assert_eq!(agg.folds_total(), 2);
        // Segment `a` compacted away into `c`: only `c` folds, `a` evicted.
        let segs2 = vec![segs[1].clone(), sid("c", 2)];
        let m3 = agg.merged("t", None, &segs2, base, Some(i64::MAX), |_, from| fold(0, from)).unwrap();
        assert_eq!(m3.folded_now, 1);
        // A different tenant never sees the other tenant's folds.
        let m4 = agg.merged("t", Some("acme"), &segs2, base, Some(i64::MAX), fold).unwrap();
        assert_eq!(m4.folded_now, 2);
    }

    /// Audit P0-2: a GDPR `RedactFields` rewrite of a cold `2004` segment keeps its
    /// `segment_id` and `row_count` but changes the object (sha256 / key / bytes). The cached
    /// fold of the pre-erasure content must not be served afterwards.
    #[test]
    fn redact_rewrite_with_same_id_and_row_count_invalidates_the_fold() {
        let agg = EntityRiskAggregate::new();
        let base = 1_760_000_000_000i64 - 1_760_000_000_000i64 % HOUR_MS;
        let before = FoldSegmentId {
            segment_id: "cold:seg_1".into(),
            row_count: 1,
            content: "sha_before|cold/seg_1.parquet|4096".into(),
            max_event_time_ms: i64::MAX,
        };
        let after = FoldSegmentId {
            content: "sha_after|cold/seg_1_gdpr1_000001.parquet|4011".into(),
            ..before.clone()
        };
        let pii = |_: usize, from: i64| -> Result<SegmentFold, ()> {
            Ok(sf(fold_contributions(vec![c("jane.doe@corp.example", base + 5, 10.0, "r")]), from))
        };
        let redacted = |_: usize, from: i64| -> Result<SegmentFold, ()> {
            Ok(sf(fold_contributions(vec![c("[REDACTED]", base + 5, 10.0, "r")]), from))
        };
        let m = agg.merged("risk_api", None, std::slice::from_ref(&before), base, Some(i64::MAX), pii).unwrap();
        assert!(m.buckets.keys().any(|k| k.0 == "jane.doe@corp.example"));
        let m = agg
            .merged("risk_api", None, std::slice::from_ref(&after), base, Some(i64::MAX), redacted)
            .unwrap();
        assert_eq!(m.folded_now, 1, "new content must be re-folded");
        assert!(
            m.buckets.keys().all(|k| k.0 != "jane.doe@corp.example"),
            "erased PII must not be served from the old fold"
        );
        assert!(m.buckets.keys().any(|k| k.0 == "[REDACTED]"));
        assert_eq!(agg.cached_folds(), 1, "the pre-erasure fold was evicted");
    }

    fn fat_fold(base: i64, from: i64, n: usize) -> SegmentFold {
        sf(
            fold_contributions(
                (0..n).map(|j| c(&format!("entity-{j:04}"), base + j as i64, 1.0, "r")),
            ),
            from,
        )
    }

    /// Audit P0-3: the cache is byte-bounded with ONE LRU across flavors and tenants.
    #[test]
    fn byte_budget_evicts_lru_across_tenants_and_flavors() {
        let base = 1_760_000_000_000i64 - 1_760_000_000_000i64 % HOUR_MS;
        let one = fat_fold(base, base, 20).estimated_bytes();
        // Room for four folds; each fold stays under the 25%-of-budget cacheability limit.
        let agg = EntityRiskAggregate::with_max_bytes(one * 4 + one / 2);
        let budget = agg.max_bytes;
        assert!(one <= budget / 4);
        let cap = budget / one; // folds that fit
        let f = |_: usize, from: i64| -> Result<SegmentFold, ()> { Ok(fat_fold(base, from, 20)) };
        let flavors = ["risk_api", "risk_dataset"];
        let mut total = 0usize;
        for t in 0..10 {
            let tenant = format!("tenant-{t}");
            for flavor in flavors {
                let segs = vec![sid(&format!("{flavor}-{t}"), 20)];
                agg.merged(flavor, Some(&tenant), &segs, base, None, f).unwrap();
                total += 1;
                assert!(agg.cached_bytes() <= budget, "cache stays inside the byte budget");
            }
        }
        assert_eq!(total, 20);
        assert_eq!(agg.cached_folds(), cap, "only the most recent folds survive");
        // The most recently used (tenant-9, risk_dataset) is still warm; tenant-0 was evicted.
        let warm = agg
            .merged("risk_dataset", Some("tenant-9"), &[sid("risk_dataset-9", 20)], base, None, f)
            .unwrap();
        assert_eq!(warm.folded_now, 0);
        let cold = agg
            .merged("risk_api", Some("tenant-0"), &[sid("risk_api-0", 20)], base, None, f)
            .unwrap();
        assert_eq!(cold.folded_now, 1, "LRU entry from another tenant/flavor was evicted");
        // A touch refreshes recency: re-reading tenant-9 then inserting more keeps tenant-9.
        agg.merged("risk_dataset", Some("tenant-9"), &[sid("risk_dataset-9", 20)], base, None, f)
            .unwrap();
        for t in 100..(100 + cap - 1) {
            agg.merged("risk_api", Some(&format!("t{t}")), &[sid(&format!("x{t}"), 20)], base, None, f)
                .unwrap();
        }
        let still = agg
            .merged("risk_dataset", Some("tenant-9"), &[sid("risk_dataset-9", 20)], base, None, f)
            .unwrap();
        assert_eq!(still.folded_now, 0, "recently touched fold survives LRU eviction");
        assert!(agg.cached_bytes() <= budget);
    }

    /// A single fold larger than 25% of the budget is served but never cached.
    #[test]
    fn oversized_fold_is_served_but_not_cached() {
        let base = 1_760_000_000_000i64 - 1_760_000_000_000i64 % HOUR_MS;
        let small = fat_fold(base, base, 2).estimated_bytes();
        let agg = EntityRiskAggregate::with_max_bytes(small * 8);
        let big = |_: usize, from: i64| -> Result<SegmentFold, ()> { Ok(fat_fold(base, from, 400)) };
        let m = agg.merged("risk_api", None, &[sid("big", 400)], base, Some(i64::MAX), big).unwrap();
        assert_eq!(m.buckets.len(), 400, "contribution still returned for this query");
        assert_eq!(agg.cached_folds(), 0);
        assert_eq!(agg.cached_bytes(), 0);
        let again = agg.merged("risk_api", None, &[sid("big", 400)], base, Some(i64::MAX), big).unwrap();
        assert_eq!(again.folded_now, 1);
    }

    /// Folds of segments older than 8 days are evicted globally (orphans of tenants that stopped
    /// querying), on the next merge of ANY tenant / flavor.
    #[test]
    fn stale_folds_are_evicted_across_tenants() {
        let now = 1_760_000_000_000i64;
        let base = now - now % HOUR_MS;
        let agg = EntityRiskAggregate::new();
        let f = |_: usize, from: i64| -> Result<SegmentFold, ()> { Ok(fat_fold(base, from, 1)) };
        let old = FoldSegmentId { max_event_time_ms: now - 9 * DAY_MS, ..sid("old", 1) };
        let fresh = FoldSegmentId { max_event_time_ms: now - DAY_MS, ..sid("fresh", 1) };
        agg.merged_at(now, "risk_api", Some("gone"), &[old], base, None, f).unwrap();
        agg.merged_at(now - 2 * DAY_MS, "risk_api", Some("gone"), &[sid("x", 1)], base, None, f)
            .unwrap();
        assert_eq!(agg.cached_folds(), 2);
        agg.merged_at(now, "risk_dataset", Some("other"), &[fresh], base, None, f).unwrap();
        assert_eq!(agg.cached_folds(), 2, "old fold of tenant `gone` evicted, x + fresh kept");
        agg.evict_stale(i64::MAX);
        assert_eq!(agg.cached_folds(), 1, "only the i64::MAX-dated fold survives");
    }

    /// Concurrent readers of the same uncached segment fold it once (single-flight).
    #[test]
    fn concurrent_misses_fold_once() {
        let base = 1_760_000_000_000i64 - 1_760_000_000_000i64 % HOUR_MS;
        let agg = Arc::new(EntityRiskAggregate::new());
        let calls = Arc::new(AtomicU64::new(0));
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let (agg, calls, barrier) = (Arc::clone(&agg), Arc::clone(&calls), Arc::clone(&barrier));
                std::thread::spawn(move || {
                    barrier.wait();
                    agg.merged("risk_api", None, &[sid("cold:shared", 5)], base, Some(i64::MAX), |_, from| {
                        calls.fetch_add(1, Ordering::SeqCst);
                        std::thread::sleep(std::time::Duration::from_millis(100));
                        Ok::<_, ()>(fat_fold(base, from, 5))
                    })
                    .unwrap()
                    .buckets
                    .len()
                })
            })
            .collect();
        for h in handles {
            assert_eq!(h.join().unwrap(), 5);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1, "one fold for eight concurrent misses");
    }

    /// A failed leader releases its slot; the waiter folds for itself.
    #[test]
    fn failed_leader_releases_inflight_slot() {
        let base = 1_760_000_000_000i64 - 1_760_000_000_000i64 % HOUR_MS;
        let agg = EntityRiskAggregate::new();
        let r = agg.merged("risk_api", None, &[sid("s", 1)], base, Some(i64::MAX), |_, _| Err::<SegmentFold, _>("boom"));
        assert!(r.is_err());
        assert!(agg.inflight.lock().unwrap().is_empty());
        let ok = agg
            .merged("risk_api", None, &[sid("s", 1)], base, Some(i64::MAX), |_, from| Ok::<_, ()>(fat_fold(base, from, 1)))
            .unwrap();
        assert_eq!(ok.folded_now, 1);
    }

    #[test]
    fn sum_exp_reproduces_continuous_decay_exactly() {
        let hour = 1_760_000_400_000i64 - 1_760_000_400_000i64 % HOUR_MS;
        let rows = vec![c("e", hour + 1_000, 40.0, "r"), c("e", hour + 1_800_000, 60.0, "r")];
        let anchor = hour + 30 * HOUR_MS + 17;
        let raw: f64 = rows
            .iter()
            .map(|r| r.score * 0.5f64.powf((anchor - r.ts_ms) as f64 / DAY_MS as f64))
            .sum();
        let b = &fold_contributions(rows)[&("e".into(), "user".into(), hour)];
        let agg = b.sum_exp * 2f64.powf((hour - anchor) as f64 / DAY_MS as f64);
        assert!((raw - agg).abs() < 1e-9, "raw={raw} agg={agg}");
    }

    #[test]
    fn residual_hours_bound_and_env_switch() {
        let h = residual_hours([0, 10, HOUR_MS * 3 + 5, -5], 0, None).unwrap();
        assert_eq!(h.into_iter().collect::<Vec<_>>(), vec![0, HOUR_MS * 3]);
        assert!(residual_hours((0..100).map(|i| i * HOUR_MS), 0, None).is_none());
        assert!(aggregate_enabled_from(None));
        assert!(!aggregate_enabled_from(Some("off")));
    }

    #[test]
    fn fold_contributions_drops_zero_negative_and_non_finite_scores() {
        let hour = 1_760_000_400_000i64 - 1_760_000_400_000i64 % HOUR_MS;
        let rows = vec![
            c("alice", hour + 1_000, 40.0, "real-rule"),
            c("alice", hour + 2_000, 0.0, "ghost-zero"),
            c("alice", hour + 3_000, -15.0, "ghost-neg"),
            c("alice", hour + 4_000, f64::NAN, "ghost-nan"),
            c("ghost_only", hour + 5_000, 0.0, "ghost-only"),
        ];
        let folded = fold_contributions(rows);
        assert_eq!(folded.len(), 1);
        let b = &folded[&("alice".into(), "user".into(), hour)];
        assert_eq!(b.count, 1);
        assert_eq!(b.sum_score, 40.0);
        assert_eq!(b.last_rule_name, "n-real-rule");
        assert!(!folded.keys().any(|k| k.0 == "ghost_only"));
    }
}
