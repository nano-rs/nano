// SPDX-License-Identifier: AGPL-3.0-or-later

//! Bounded Temporal & Behavioral Baseline Dimension Stores for `nano-spool` (`NAN-6148`, `v2.7.4`).
//!
//! Compact, pure-Rust, zero-`Utc::now()` state stores embedded in `BehaviorLedgerReducer`:
//! 1. [`SpoolGlobalSubjectTenureStore`] — global subject tenure across ALL built-in & custom packs.
//! 2. [`SpoolCircadianStore`] — 168-slot UTC hour-of-week decayed histogram per subject.
//! 3. [`SpoolDormantAccountStore`] — compact `last_seen_utc_sec` per subject (`>= 30d` reactivation).
//! 4. [`SpoolRollingVolumeStore`] — 32-slot daily ring buffers with disjoint 7d & 30d lagged baselines.
//! 5. [`SpoolBeaconStore`] — 32-timestamp inter-arrival ring buffers per `(subject, target)` (CV + IQR).
//! 6. [`SpoolRatioBaselineStore`] — paired `(numerator, denominator)` rolling windows with Laplace smoothing.
//! 7. [`SpoolAbsenceMonitor`] — learned reporting cadence per `(tenant, source_key)` for absence alerts.
//!
//! Every store enforces:
//! - Explicit warm-up rules (fresh installs / new subjects do not flood analysts).
//! - O(1)-amortized CLOCK eviction with per-tenant fairness quotas (`FairClockEvictor`) so saturated
//!   cardinality churn never performs linear scans and noisy tenants cannot evict other tenants.
//! - True UTC event timestamps (never wall-clock `Utc::now()`).
//! - Strict invariant validation on checkpoint restore (zero panics on corrupt inputs).
//! - GDPR Art. 17 zero-residue subject erasure & bounded checkpoint deserialization.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use chrono::{Datelike, TimeZone, Timelike, Utc};
use serde::{Deserialize, Serialize};

pub const SECS_PER_DAY: i64 = 86_400;
pub const SECS_PER_HOUR: i64 = 3_600;
pub const HOURS_PER_WEEK: usize = 168;
/// Nominal 30-day rolling evaluation horizon.
pub const ROLLING_WINDOW_SLOTS: usize = 30;
/// Internal daily ring buffer length (`32` slots) so finalized days `<= current_day - 30`
/// always flush into the disjoint 30-day lagged baseline before slot reuse.
pub const ROLLING_RING_SLOTS: usize = 32;
pub const BEACON_RING_LEN: usize = 32;

pub const MAX_SPOOL_GLOBAL_TENURE_SUBJECTS: usize = 65_536;
pub const MAX_SPOOL_CIRCADIAN_PROFILES: usize = 16_384;
pub const MAX_SPOOL_DORMANT_SUBJECTS: usize = 65_536;
pub const MAX_SPOOL_ROLLING_VOLUME_KEYS: usize = 32_768;
pub const MAX_SPOOL_BEACON_PAIRS: usize = 32_768;
pub const MAX_SPOOL_RATIO_KEYS: usize = 32_768;
pub const MAX_SPOOL_ABSENCE_SOURCES: usize = 16_384;

pub const CIRCADIAN_HALF_LIFE_DAYS: f64 = 28.0;
pub const CIRCADIAN_MIN_ACTIVE_DAYS: u32 = 14;
pub const CIRCADIAN_MIN_OBSERVATIONS: u32 = 20;
pub const CIRCADIAN_ALWAYS_ON_EXEMPT_SLOTS: u32 = 105;

pub const MIN_DORMANT_IDLE_DAYS: u32 = 30;
pub const DEFAULT_DORMANT_MIN_PRIOR_ACTIVE_DAYS: u32 = 7;

pub const ROLLING_7D_MIN_WARMUP_DAYS: u32 = 14;
pub const ROLLING_30D_MIN_WARMUP_DAYS: u32 = 30;

pub const BEACON_MIN_INTERVALS: usize = 12;
pub const BEACON_MIN_SPAN_SECS: i64 = 300;
pub const BEACON_MIN_MEAN_INTERVAL_SECS: f64 = 5.0;
pub const BEACON_MAX_MEAN_INTERVAL_SECS: f64 = 4.0 * 3600.0;
pub const BEACON_MAX_CV: f64 = 0.15;
pub const BEACON_MAX_IQR_JITTER: f64 = 0.20;
pub const BEACON_BENIGN_CHRONIC_DAYS: u32 = 7;

pub const RATIO_MIN_WARMUP_WINDOWS: u32 = 3;
pub const RATIO_MIN_WARMUP_DAYS: u32 = 3;

pub const ABSENCE_MIN_WARMUP_DAYS: u32 = 7;
pub const ABSENCE_MIN_GAP_SAMPLES: u32 = 20;
pub const ABSENCE_MIN_GRACE_SECS: i64 = 15 * 60;

/// Minimum plausible UTC epoch second (`1970-01-01T00:00:00Z`) for restored checkpoint state.
const MIN_SANE_UTC_SEC: i64 = 0;
/// Maximum plausible UTC epoch second (`2200-01-01T00:00:00Z`) for restored checkpoint state.
const MAX_SANE_UTC_SEC: i64 = 7_258_118_400;
const MAX_SANE_ACTIVE_DAYS: u32 = 365_000;
pub const MAX_RESTORED_KEY_STRING_BYTES: usize = 512;

#[inline]
fn is_sane_utc_sec(ts: i64) -> bool {
    (MIN_SANE_UTC_SEC..=MAX_SANE_UTC_SEC).contains(&ts)
}

#[inline]
fn is_sane_utc_sec_or_unset(ts: i64) -> bool {
    ts == i64::MIN || is_sane_utc_sec(ts)
}

#[inline]
fn is_finite_non_neg(v: f64) -> bool {
    v.is_finite() && v >= 0.0
}

#[inline]
pub fn utc_day_from_secs(utc_sec: i64) -> i32 {
    utc_sec
        .div_euclid(SECS_PER_DAY)
        .clamp(i32::MIN as i64, i32::MAX as i64) as i32
}

#[inline]
pub fn utc_how_from_secs(utc_sec: i64) -> usize {
    if let Some(dt) = Utc.timestamp_opt(utc_sec, 0).single() {
        (dt.weekday().num_days_from_monday() as usize * 24 + dt.hour() as usize) % HOURS_PER_WEEK
    } else {
        let hour = utc_sec.div_euclid(SECS_PER_HOUR);
        (hour + 72).rem_euclid(HOURS_PER_WEEK as i64) as usize
    }
}

#[inline]
fn clamp_bits(bits: f64) -> f64 {
    if bits.is_finite() {
        bits.clamp(0.0, 40.0)
    } else {
        0.0
    }
}

// =============================================================================
// Bounded Serde Helpers (Pre-Allocation Defense Against Crafted Checkpoints)
// =============================================================================

pub mod bounded_serde {
    use serde::de::{IgnoredAny, SeqAccess, Visitor};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::fmt;
    use std::marker::PhantomData;

    /// Length-bounded string wrapper rejecting strings exceeding `MAX` bytes **during** serde
    /// deserialization (BEFORE heap-allocating owned `String`s from `&str` JSON inputs).
    #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct BoundedString<const MAX: usize>(pub String);

    impl<const MAX: usize> BoundedString<MAX> {
        pub fn into_inner(self) -> String {
            self.0
        }

        pub fn as_str(&self) -> &str {
            &self.0
        }
    }

    impl<const MAX: usize> From<String> for BoundedString<MAX> {
        fn from(s: String) -> Self {
            Self(s)
        }
    }

    impl<const MAX: usize> From<&str> for BoundedString<MAX> {
        fn from(s: &str) -> Self {
            Self(s.to_string())
        }
    }

    impl<const MAX: usize> Serialize for BoundedString<MAX> {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            serializer.serialize_str(&self.0)
        }
    }

    impl<'de, const MAX: usize> Deserialize<'de> for BoundedString<MAX> {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: Deserializer<'de>,
        {
            struct BoundedStrVisitor<const MAX: usize>;

            impl<'de, const MAX: usize> Visitor<'de> for BoundedStrVisitor<MAX> {
                type Value = BoundedString<MAX>;

                fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                    write!(formatter, "a UTF-8 string of at most {MAX} bytes")
                }

                fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
                where
                    E: serde::de::Error,
                {
                    if v.len() > MAX {
                        return Err(E::custom(format!(
                            "string exceeds maximum allowed length of {MAX} bytes"
                        )));
                    }
                    Ok(BoundedString(v.to_owned()))
                }

                fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
                where
                    E: serde::de::Error,
                {
                    if v.len() > MAX {
                        return Err(E::custom(format!(
                            "string exceeds maximum allowed length of {MAX} bytes"
                        )));
                    }
                    Ok(BoundedString(v))
                }
            }

            deserializer.deserialize_str(BoundedStrVisitor::<MAX>)
        }
    }

    /// Deserialize a `Vec<T>` enforcing an upper bound `MAX` **during** deserialization
    /// BEFORE deserializing element `MAX + 1` (checking via [`IgnoredAny`] once `MAX` items are
    /// read so crafted checkpoints cannot allocate an extra nested element).
    pub fn deserialize_bounded_vec<'de, D, T, const MAX: usize>(
        deserializer: D,
    ) -> Result<Vec<T>, D::Error>
    where
        D: Deserializer<'de>,
        T: Deserialize<'de>,
    {
        struct BoundedVecVisitor<T, const MAX: usize>(PhantomData<T>);

        impl<'de, T, const MAX: usize> Visitor<'de> for BoundedVecVisitor<T, MAX>
        where
            T: Deserialize<'de>,
        {
            type Value = Vec<T>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "a sequence of at most {MAX} elements")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let initial_cap = seq.size_hint().unwrap_or(0).min(MAX).min(4_096);
                let mut out = Vec::with_capacity(initial_cap);
                while out.len() < MAX {
                    match seq.next_element::<T>()? {
                        Some(item) => out.push(item),
                        None => return Ok(out),
                    }
                }
                if seq.next_element::<IgnoredAny>()?.is_some() {
                    return Err(serde::de::Error::custom(format!(
                        "sequence exceeds maximum allowed length of {MAX} elements"
                    )));
                }
                Ok(out)
            }
        }

        deserializer.deserialize_seq(BoundedVecVisitor::<T, MAX>(PhantomData))
    }
}

// =============================================================================
// O(1)-Amortized Multi-Tenant Fair CLOCK Evictor
// =============================================================================

/// Maximum second-chance CLOCK probes per eviction (guarantees strict `O(1)` victim selection
/// even at 65,536-entry saturation, replacing full-map `min_by_key` scans).
const CLOCK_MAX_PROBES: usize = 8;
/// Exact max-tenant fairness threshold: up to 64 active tenants select the exact largest tenant
/// (breaking ties in favor of the incoming tenant so a noisy tenant NEVER evicts another tenant
/// below fair share); above 64 tenants, O(1) ring rotation + fair-share check runs in constant time.
const EXACT_MAX_TENANT_LIMIT: usize = 64;

/// Multi-tenant fair, O(1)-amortized second-chance CLOCK evictor shared across all 8 bounded
/// temporal & MinHash stores in `nano-spool`.
///
/// Invariants (`P1-5`):
/// - `ring_members` guarantees at most ONE `tenant_ring` entry per live tenant (no duplicate
///   accumulation when tenants empty and return).
/// - Victim selection NEVER falls back to removing a globally first map key from another tenant:
///   if every probed entry in the chosen tenant's queue is protected, Pass 2 evicts the oldest
///   live key from THAT SAME chosen tenant's queue, preserving 100% map<->queue correspondence.
#[derive(Debug, Clone)]
pub struct FairClockEvictor<K> {
    queues: BTreeMap<u64, VecDeque<(K, bool)>>,
    tenant_ring: VecDeque<u64>,
    ring_members: HashSet<u64>,
}

impl<K> Default for FairClockEvictor<K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K> FairClockEvictor<K> {
    pub fn new() -> Self {
        Self {
            queues: BTreeMap::new(),
            tenant_ring: VecDeque::new(),
            ring_members: HashSet::new(),
        }
    }

    pub fn clear(&mut self) {
        self.queues.clear();
        self.tenant_ring.clear();
        self.ring_members.clear();
    }

    pub fn on_insert(&mut self, tenant: u64, key: K) {
        let q = self.queues.entry(tenant).or_default();
        if self.ring_members.insert(tenant) {
            self.tenant_ring.push_back(tenant);
        }
        q.push_back((key, false));
    }

    fn compact_ring_if_needed(&mut self) {
        if self.tenant_ring.len() > self.queues.len().saturating_mul(2).saturating_add(8) {
            let queues = &self.queues;
            self.tenant_ring.retain(|t| queues.contains_key(t));
            self.ring_members.retain(|t| queues.contains_key(t));
        }
    }

    /// Prune removed keys after GDPR erasure so `queues` stays 1:1 with the backing map
    /// (zero tombstone accumulation) and `tenant_ring` has strictly one slot per live tenant.
    pub fn retain<F>(&mut self, mut keep: F)
    where
        F: FnMut(&K) -> bool,
    {
        self.queues.retain(|_, q| {
            q.retain(|(k, _)| keep(k));
            !q.is_empty()
        });
        let queues = &self.queues;
        self.ring_members.retain(|t| queues.contains_key(t));
        self.tenant_ring.retain(|t| self.ring_members.contains(t));
    }

    fn choose_victim_tenant(&mut self, incoming_tenant: u64, max_entries: usize) -> Option<u64> {
        if self.queues.is_empty() {
            return None;
        }
        if self.queues.len() == 1 {
            return self.queues.keys().next().copied();
        }
        if self.queues.len() <= EXACT_MAX_TENANT_LIMIT {
            let incoming_len = self
                .queues
                .get(&incoming_tenant)
                .map(VecDeque::len)
                .unwrap_or(0);
            let mut max_tenant = None;
            let mut max_len = 0usize;
            for (&t, q) in &self.queues {
                if q.len() > max_len {
                    max_len = q.len();
                    max_tenant = Some(t);
                }
            }
            // Tie-break in favor of `incoming_tenant`: once Tenant B reaches fair share
            // (e.g. 50/50 against Tenant A), Tenant B exclusively evicts its OWN keys!
            if incoming_len > 0 && incoming_len >= max_len {
                return Some(incoming_tenant);
            }
            return max_tenant;
        }
        // High-tenant-count O(1) path (> 64 active tenants).
        let fair_share = (max_entries / self.queues.len()).max(1);
        if self
            .queues
            .get(&incoming_tenant)
            .is_some_and(|q| q.len() >= fair_share)
        {
            return Some(incoming_tenant);
        }
        let probes = self.tenant_ring.len().min(16);
        for _ in 0..probes {
            let Some(t) = self.tenant_ring.pop_front() else {
                break;
            };
            if self.queues.get(&t).is_some_and(|q| !q.is_empty()) {
                self.tenant_ring.push_back(t);
                return Some(t);
            }
            self.ring_members.remove(&t);
            self.queues.remove(&t);
        }
        self.queues.keys().next().copied()
    }

    /// Evict exactly one victim from `map` in O(1)-amortized time, respecting multi-tenant
    /// fairness and granting protected (warm/mature) entries a bounded second-chance CLOCK sweep.
    pub fn evict_one<V, F>(
        &mut self,
        map: &mut BTreeMap<K, V>,
        incoming_tenant: u64,
        max_entries: usize,
        mut is_protected: F,
    ) -> Option<(K, V)>
    where
        K: Ord + Clone,
        F: FnMut(&V) -> bool,
    {
        if map.is_empty() {
            return None;
        }
        loop {
            let victim_tenant = self.choose_victim_tenant(incoming_tenant, max_entries)?;
            let mut picked: Option<(K, V)> = None;
            let mut queue_emptied = false;

            if let Some(q) = self.queues.get_mut(&victim_tenant) {
                let live_probe_budget = q.len().min(CLOCK_MAX_PROBES);
                let mut live_probes = 0usize;
                let max_steps = q.len().saturating_add(live_probe_budget);
                for _ in 0..max_steps {
                    let Some((cand, second_chance)) = q.pop_front() else {
                        break;
                    };
                    let Some(val) = map.get(&cand) else {
                        continue;
                    };
                    if !second_chance && is_protected(val) && live_probes < live_probe_budget {
                        q.push_back((cand, true));
                        live_probes += 1;
                        continue;
                    }
                    if let Some(removed) = map.remove(&cand) {
                        picked = Some((cand, removed));
                        break;
                    }
                }
                // Pass 2: if every probed entry in `victim_tenant`'s queue was newly marked with
                // a second chance (e.g., all 2..=8 entries protected), evict the oldest live entry
                // strictly from THIS SAME `victim_tenant`'s queue (never stealing another tenant's key!).
                if picked.is_none() {
                    while let Some((cand, _)) = q.pop_front() {
                        if let Some(removed) = map.remove(&cand) {
                            picked = Some((cand, removed));
                            break;
                        }
                    }
                }
                queue_emptied = q.is_empty();
            }
            if queue_emptied {
                self.queues.remove(&victim_tenant);
                self.compact_ring_if_needed();
            }
            if picked.is_some() {
                return picked;
            }
            if self.queues.is_empty() {
                return None;
            }
        }
    }

    #[cfg(test)]
    pub fn assert_invariants<V>(&self, map: &BTreeMap<K, V>)
    where
        K: Ord,
    {
        assert_eq!(
            self.ring_members.len(),
            self.tenant_ring.len(),
            "ring_members must stay 1:1 with unique tenant_ring slots"
        );
        let mut seen_ring = HashSet::new();
        for &t in &self.tenant_ring {
            assert!(
                seen_ring.insert(t),
                "duplicate tenant {t} found in tenant_ring"
            );
            assert!(
                self.ring_members.contains(&t),
                "tenant {t} in tenant_ring missing from ring_members"
            );
        }
        assert!(
            self.tenant_ring.len() <= self.queues.len() * 2 + 8,
            "tenant_ring grew out of proportion to live tenants: {} vs {}",
            self.tenant_ring.len(),
            self.queues.len()
        );
        let mut queued_total = 0usize;
        for (t, q) in &self.queues {
            assert!(!q.is_empty(), "empty queue left for tenant {t}");
            assert!(self.ring_members.contains(t), "live tenant {t} missing from ring_members");
            for (k, _) in q {
                assert!(map.contains_key(k), "stale key left in queue for tenant {t}");
                queued_total += 1;
            }
        }
        assert_eq!(
            queued_total,
            map.len(),
            "total queued keys ({queued_total}) must exactly equal map len ({})",
            map.len()
        );
    }
}

// =============================================================================
// 1. Global Subject Tenure (`tenure_scope: global_subject`)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpoolGlobalTenureEntry {
    pub first_seen_utc_sec: i64,
    pub last_seen_utc_sec: i64,
    pub last_seen_day: i32,
    pub recent_64d_bitmap: u64,
    pub total_active_days: u32,
}

impl SpoolGlobalTenureEntry {
    fn new(utc_sec: i64) -> Self {
        Self {
            first_seen_utc_sec: utc_sec,
            last_seen_utc_sec: utc_sec,
            last_seen_day: utc_day_from_secs(utc_sec),
            recent_64d_bitmap: 1u64,
            total_active_days: 1,
        }
    }

    pub fn is_valid(&self) -> bool {
        is_sane_utc_sec(self.first_seen_utc_sec)
            && is_sane_utc_sec(self.last_seen_utc_sec)
            && self.first_seen_utc_sec <= self.last_seen_utc_sec
            && self.total_active_days <= MAX_SANE_ACTIVE_DAYS
    }

    fn record(&mut self, utc_sec: i64) {
        if utc_sec < self.first_seen_utc_sec {
            self.first_seen_utc_sec = utc_sec;
        }
        if utc_sec > self.last_seen_utc_sec {
            self.last_seen_utc_sec = utc_sec;
        }
        let day = utc_day_from_secs(utc_sec);
        if day > self.last_seen_day {
            let delta = (day as i64 - self.last_seen_day as i64) as u64;
            if delta >= 64 {
                self.recent_64d_bitmap = 1u64;
            } else {
                self.recent_64d_bitmap = (self.recent_64d_bitmap << delta) | 1u64;
            }
            self.last_seen_day = day;
            self.total_active_days = self.total_active_days.saturating_add(1);
        } else {
            let back = (self.last_seen_day as i64 - day as i64) as u64;
            if back < 64 {
                let mask = 1u64 << back;
                if (self.recent_64d_bitmap & mask) == 0 {
                    self.recent_64d_bitmap |= mask;
                    self.total_active_days = self.total_active_days.saturating_add(1);
                }
            }
        }
    }

    #[inline]
    pub fn active_days(&self) -> u32 {
        self.total_active_days
            .max(self.recent_64d_bitmap.count_ones())
    }
}

#[derive(Debug, Clone)]
pub struct SpoolGlobalSubjectTenureStore {
    max_subjects: usize,
    entries: BTreeMap<(u64, u128), SpoolGlobalTenureEntry>,
    evictor: FairClockEvictor<(u64, u128)>,
}

impl Default for SpoolGlobalSubjectTenureStore {
    fn default() -> Self {
        Self::new(MAX_SPOOL_GLOBAL_TENURE_SUBJECTS)
    }
}

impl SpoolGlobalSubjectTenureStore {
    pub fn new(max_subjects: usize) -> Self {
        Self {
            max_subjects: max_subjects.max(1),
            entries: BTreeMap::new(),
            evictor: FairClockEvictor::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn estimated_ram_bytes(&self) -> usize {
        self.entries.len() * 88
    }

    pub fn observe(&mut self, t_hash: u64, s_hash: u128, utc_sec: i64) {
        let key = (t_hash, s_hash);
        if let Some(e) = self.entries.get_mut(&key) {
            e.record(utc_sec);
            return;
        }
        while self.entries.len() >= self.max_subjects {
            if self
                .evictor
                .evict_one(&mut self.entries, t_hash, self.max_subjects, |e| {
                    e.total_active_days >= 3
                })
                .is_none()
            {
                break;
            }
        }
        self.entries.insert(key, SpoolGlobalTenureEntry::new(utc_sec));
        self.evictor.on_insert(t_hash, key);
    }

    #[inline]
    pub fn active_days(&self, t_hash: u64, s_hash: u128) -> u32 {
        self.entries
            .get(&(t_hash, s_hash))
            .map(SpoolGlobalTenureEntry::active_days)
            .unwrap_or(0)
    }

    pub fn erase_subjects(&mut self, erased: &HashSet<(u64, u128)>) -> usize {
        let before = self.entries.len();
        self.entries.retain(|k, _| !erased.contains(k));
        let removed = before - self.entries.len();
        if removed > 0 {
            self.evictor.retain(|k| !erased.contains(k));
        }
        removed
    }

    pub fn to_checkpoint_vec(&self) -> Vec<((u64, u128), SpoolGlobalTenureEntry)> {
        self.entries
            .iter()
            .filter(|(_, v)| v.total_active_days >= 2)
            .map(|(k, v)| (*k, *v))
            .collect()
    }

    pub fn has_checkpoint_entries(&self) -> bool {
        self.entries.values().any(|v| v.total_active_days >= 2)
    }

    /// Zero-clone borrowed serializer for checkpoint streaming (`P1-6`).
    pub fn serialize_checkpoint_seq<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(None)?;
        for (k, v) in self.entries.iter().filter(|(_, v)| v.total_active_days >= 2) {
            seq.serialize_element(&(k, v))?;
        }
        seq.end()
    }

    pub fn restore_from_checkpoint(&mut self, items: Vec<((u64, u128), SpoolGlobalTenureEntry)>) {
        self.entries.clear();
        self.evictor.clear();
        for (k, v) in items {
            if self.entries.len() >= self.max_subjects {
                break;
            }
            if !v.is_valid() {
                continue;
            }
            if self.entries.insert(k, v).is_none() {
                self.evictor.on_insert(k.0, k);
            }
        }
    }
}

// =============================================================================
// 2. Circadian Decayed 168-Slot Histogram
// =============================================================================

/// Sparse checkpoint representation for a 168-slot circadian histogram (persists only non-zero
/// `(slot, mass)` pairs, reducing checkpoint JSON size by > 95% with zero accuracy loss).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpoolCircadianCheckpointEntry {
    #[serde(deserialize_with = "bounded_serde::deserialize_bounded_vec::<_, _, HOURS_PER_WEEK>")]
    pub sparse_slots: Vec<(u8, f32)>,
    pub total_mass: f32,
    pub last_decay_day: i32,
    pub last_seen_utc_sec: i64,
    pub recent_64d_bitmap: u64,
    pub active_days: u32,
    pub total_observations: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpoolCircadianEntry {
    pub slots: Vec<f32>,
    pub total_mass: f32,
    pub last_decay_day: i32,
    pub last_seen_utc_sec: i64,
    pub recent_64d_bitmap: u64,
    pub active_days: u32,
    pub total_observations: u32,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpoolCircadianScore {
    pub hour_of_week: usize,
    pub is_warm: bool,
    pub always_on_exempt: bool,
    pub anomalous: bool,
    pub slot_probability: f64,
    pub surprise_bits: f64,
    pub active_days: u32,
}

impl Default for SpoolCircadianEntry {
    fn default() -> Self {
        Self::new()
    }
}

impl SpoolCircadianEntry {
    pub fn new() -> Self {
        Self {
            slots: vec![0.0f32; HOURS_PER_WEEK],
            total_mass: 0.0,
            last_decay_day: i32::MIN,
            last_seen_utc_sec: i64::MIN,
            recent_64d_bitmap: 0,
            active_days: 0,
            total_observations: 0,
        }
    }

    fn apply_lazy_decay(&mut self, current_day: i32) {
        if self.last_decay_day == i32::MIN || current_day <= self.last_decay_day {
            if self.last_decay_day == i32::MIN {
                self.last_decay_day = current_day;
            }
            return;
        }
        let elapsed = (current_day as i64 - self.last_decay_day as i64) as f64;
        let factor = 0.5f64.powf(elapsed / CIRCADIAN_HALF_LIFE_DAYS) as f32;
        if factor < 1e-6 {
            self.slots.fill(0.0);
            self.total_mass = 0.0;
        } else {
            let mut sum = 0.0f32;
            for v in &mut self.slots {
                *v *= factor;
                if *v < 1e-6 {
                    *v = 0.0;
                }
                sum += *v;
            }
            self.total_mass = sum;
        }
        self.last_decay_day = current_day;
    }

    fn populated_slots(&self) -> u32 {
        if self.total_mass <= 0.0 || self.slots.len() != HOURS_PER_WEEK {
            return 0;
        }
        let floor = (self.total_mass / HOURS_PER_WEEK as f32) * 0.25;
        self.slots.iter().filter(|&&v| v >= floor).count() as u32
    }

    pub fn score(&self, utc_sec: i64, min_surprise_bits: f64) -> SpoolCircadianScore {
        let how = utc_how_from_secs(utc_sec);
        let is_warm = self.active_days >= CIRCADIAN_MIN_ACTIVE_DAYS
            && self.total_observations >= CIRCADIAN_MIN_OBSERVATIONS
            && self.total_mass.is_finite()
            && self.total_mass > 1.0
            && self.slots.len() == HOURS_PER_WEEK;
        if !is_warm {
            return SpoolCircadianScore {
                hour_of_week: how,
                is_warm: false,
                always_on_exempt: false,
                anomalous: false,
                slot_probability: 0.0,
                surprise_bits: 0.0,
                active_days: self.active_days,
            };
        }
        let populated = self.populated_slots();
        if populated >= CIRCADIAN_ALWAYS_ON_EXEMPT_SLOTS {
            return SpoolCircadianScore {
                hour_of_week: how,
                is_warm: true,
                always_on_exempt: true,
                anomalous: false,
                slot_probability: 1.0 / HOURS_PER_WEEK as f64,
                surprise_bits: 0.0,
                active_days: self.active_days,
            };
        }
        let prev = (how + HOURS_PER_WEEK - 1) % HOURS_PER_WEEK;
        let next = (how + 1) % HOURS_PER_WEEK;
        let smoothed_mass = 0.5 * f64::from(self.slots[how])
            + 0.25 * f64::from(self.slots[prev])
            + 0.25 * f64::from(self.slots[next]);
        let peak_mass = self.slots.iter().copied().fold(0.0f32, f32::max) as f64;
        let alpha = 0.02;
        let denom = f64::from(self.total_mass) + alpha * HOURS_PER_WEEK as f64;
        let slot_prob = ((smoothed_mass + alpha) / denom).clamp(1e-9, 1.0);
        let active_avg_prob =
            ((f64::from(self.total_mass) / populated.max(1) as f64 + alpha) / denom)
                .clamp(1e-9, 1.0);
        let ratio = (slot_prob / active_avg_prob).clamp(1e-9, 1.0);
        let surprise = clamp_bits(-ratio.log2());
        let thresh = if min_surprise_bits.is_finite() && min_surprise_bits > 0.0 {
            min_surprise_bits
        } else {
            5.0
        };
        let anomalous = surprise >= thresh && smoothed_mass < 0.15 * peak_mass.max(1.0);
        SpoolCircadianScore {
            hour_of_week: how,
            is_warm: true,
            always_on_exempt: false,
            anomalous,
            slot_probability: slot_prob,
            surprise_bits: surprise,
            active_days: self.active_days,
        }
    }

    pub fn record(&mut self, utc_sec: i64) {
        let day = utc_day_from_secs(utc_sec);
        self.apply_lazy_decay(day);
        if self.slots.len() != HOURS_PER_WEEK {
            self.slots.resize(HOURS_PER_WEEK, 0.0);
        }
        let how = utc_how_from_secs(utc_sec);
        self.slots[how] += 1.0;
        self.total_mass += 1.0;
        self.total_observations = self.total_observations.saturating_add(1);
        let prev_day = if self.last_seen_utc_sec == i64::MIN {
            None
        } else {
            Some(utc_day_from_secs(self.last_seen_utc_sec))
        };
        if utc_sec > self.last_seen_utc_sec {
            self.last_seen_utc_sec = utc_sec;
        }
        match prev_day {
            None => {
                self.recent_64d_bitmap = 1u64;
                self.active_days = 1;
            }
            Some(pd) if day > pd => {
                let d = (day as i64 - pd as i64) as u64;
                if d >= 64 {
                    self.recent_64d_bitmap = 1u64;
                } else {
                    self.recent_64d_bitmap = (self.recent_64d_bitmap << d) | 1u64;
                }
                self.active_days = self.active_days.saturating_add(1);
            }
            Some(pd) => {
                let back = (pd as i64 - day as i64) as u64;
                if back < 64 {
                    let mask = 1u64 << back;
                    if (self.recent_64d_bitmap & mask) == 0 {
                        self.recent_64d_bitmap |= mask;
                        self.active_days = self.active_days.saturating_add(1);
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct SpoolCircadianStore {
    max_profiles: usize,
    profiles: BTreeMap<(u64, u128, u64), SpoolCircadianEntry>,
    evictor: FairClockEvictor<(u64, u128, u64)>,
}

impl Default for SpoolCircadianStore {
    fn default() -> Self {
        Self::new(MAX_SPOOL_CIRCADIAN_PROFILES)
    }
}

impl SpoolCircadianStore {
    pub fn new(max_profiles: usize) -> Self {
        Self {
            max_profiles: max_profiles.max(1),
            profiles: BTreeMap::new(),
            evictor: FairClockEvictor::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.profiles.len()
    }

    pub fn is_empty(&self) -> bool {
        self.profiles.is_empty()
    }

    pub fn estimated_ram_bytes(&self) -> usize {
        self.profiles.len() * 752
    }

    pub fn score(
        &self,
        t_hash: u64,
        s_hash: u128,
        sh: u64,
        utc_sec: i64,
        min_surprise_bits: f64,
    ) -> SpoolCircadianScore {
        self.profiles
            .get(&(t_hash, s_hash, sh))
            .map(|p| p.score(utc_sec, min_surprise_bits))
            .unwrap_or_else(|| SpoolCircadianEntry::new().score(utc_sec, min_surprise_bits))
    }

    pub fn record(&mut self, t_hash: u64, s_hash: u128, sh: u64, utc_sec: i64) {
        let key = (t_hash, s_hash, sh);
        if let Some(existing) = self.profiles.get_mut(&key) {
            existing.record(utc_sec);
            return;
        }
        while self.profiles.len() >= self.max_profiles {
            if self
                .evictor
                .evict_one(&mut self.profiles, t_hash, self.max_profiles, |p| {
                    p.active_days >= CIRCADIAN_MIN_ACTIVE_DAYS
                })
                .is_none()
            {
                break;
            }
        }
        let mut entry = SpoolCircadianEntry::new();
        entry.record(utc_sec);
        self.profiles.insert(key, entry);
        self.evictor.on_insert(t_hash, key);
    }

    pub fn erase_subjects(&mut self, erased: &HashSet<(u64, u128)>) -> usize {
        let before = self.profiles.len();
        self.profiles
            .retain(|&(th, sh_e, _), _| !erased.contains(&(th, sh_e)));
        let removed = before - self.profiles.len();
        if removed > 0 {
            self.evictor
                .retain(|&(th, sh_e, _)| !erased.contains(&(th, sh_e)));
        }
        removed
    }

    /// GDPR Art. 17 tenant-scoped source erasure (`P0-3`): remove all circadian profiles for any
    /// erased `(tenant_hash, source_name_hash)` pair even under ordinary non-matching subjects.
    pub fn erase_sources(&mut self, erased_sources: &HashSet<(u64, u64)>) -> usize {
        if erased_sources.is_empty() || self.profiles.is_empty() {
            return 0;
        }
        let before = self.profiles.len();
        self.profiles
            .retain(|&(th, _, snh), _| !erased_sources.contains(&(th, snh)));
        let removed = before - self.profiles.len();
        if removed > 0 {
            self.evictor
                .retain(|&(th, _, snh)| !erased_sources.contains(&(th, snh)));
        }
        removed
    }

    pub fn collect_source_hashes(&self, out: &mut HashSet<u64>) {
        for &(_, _, snh) in self.profiles.keys() {
            out.insert(snh);
        }
    }

    /// Reconcile legacy ASCII-lowercased source hashes onto canonical Unicode-lowercased
    /// source hashes (`P1-3`) while preserving the fresher profile if both keys exist.
    pub fn remap_source_hashes(&mut self, remap: &HashMap<u64, u64>) {
        if remap.is_empty() || self.profiles.is_empty() {
            return;
        }
        let legacy_keys: Vec<(u64, u128, u64)> = self
            .profiles
            .keys()
            .copied()
            .filter(|(_, _, snh)| remap.contains_key(snh))
            .collect();
        if legacy_keys.is_empty() {
            return;
        }
        for old_k in legacy_keys {
            if let Some(entry) = self.profiles.remove(&old_k) {
                let new_snh = remap[&old_k.2];
                let new_k = (old_k.0, old_k.1, new_snh);
                let replace = self
                    .profiles
                    .get(&new_k)
                    .is_none_or(|cur| entry.active_days > cur.active_days);
                if replace {
                    if self.profiles.insert(new_k, entry).is_none() {
                        self.evictor.on_insert(new_k.0, new_k);
                    }
                }
            }
        }
        let live = &self.profiles;
        self.evictor.retain(|k| live.contains_key(k));
    }

    pub fn has_checkpoint_entries(&self) -> bool {
        self.profiles.values().any(|v| v.active_days >= 2)
    }

    /// Zero-clone borrowed serializer for checkpoint streaming (`P1-6`).
    pub fn serialize_checkpoint_seq<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        struct SparseSlotsRef<'a>(&'a [f32]);
        impl serde::Serialize for SparseSlotsRef<'_> {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let mut seq = serializer.serialize_seq(None)?;
                for (i, &m) in self.0.iter().enumerate() {
                    if m.is_finite() && m > 0.0 {
                        seq.serialize_element(&(i as u8, m))?;
                    }
                }
                seq.end()
            }
        }
        #[derive(Serialize)]
        struct EntryRef<'a> {
            sparse_slots: SparseSlotsRef<'a>,
            total_mass: f32,
            last_decay_day: i32,
            last_seen_utc_sec: i64,
            recent_64d_bitmap: u64,
            active_days: u32,
            total_observations: u32,
        }
        let mut seq = serializer.serialize_seq(None)?;
        for (k, v) in self.profiles.iter().filter(|(_, v)| v.active_days >= 2) {
            let entry = EntryRef {
                sparse_slots: SparseSlotsRef(&v.slots),
                total_mass: v.total_mass,
                last_decay_day: v.last_decay_day,
                last_seen_utc_sec: v.last_seen_utc_sec,
                recent_64d_bitmap: v.recent_64d_bitmap,
                active_days: v.active_days,
                total_observations: v.total_observations,
            };
            seq.serialize_element(&(k, entry))?;
        }
        seq.end()
    }

    pub fn to_checkpoint_vec(&self) -> Vec<((u64, u128, u64), SpoolCircadianCheckpointEntry)> {
        self.profiles
            .iter()
            .filter(|(_, v)| v.active_days >= 2)
            .map(|(k, v)| {
                let sparse_slots = v
                    .slots
                    .iter()
                    .enumerate()
                    .filter(|&(_, &m)| m.is_finite() && m > 0.0)
                    .map(|(i, &m)| (i as u8, m))
                    .collect();
                (
                    *k,
                    SpoolCircadianCheckpointEntry {
                        sparse_slots,
                        total_mass: v.total_mass,
                        last_decay_day: v.last_decay_day,
                        last_seen_utc_sec: v.last_seen_utc_sec,
                        recent_64d_bitmap: v.recent_64d_bitmap,
                        active_days: v.active_days,
                        total_observations: v.total_observations,
                    },
                )
            })
            .collect()
    }

    pub fn restore_from_checkpoint(
        &mut self,
        items: Vec<((u64, u128, u64), SpoolCircadianCheckpointEntry)>,
    ) {
        self.profiles.clear();
        self.evictor.clear();
        for (k, ck) in items {
            if self.profiles.len() >= self.max_profiles {
                break;
            }
            if !is_sane_utc_sec_or_unset(ck.last_seen_utc_sec)
                || ck.active_days > MAX_SANE_ACTIVE_DAYS
                || !ck.total_mass.is_finite()
                || ck.total_mass < 0.0
                || ck.sparse_slots.len() > HOURS_PER_WEEK
            {
                continue;
            }
            let mut slots = vec![0.0f32; HOURS_PER_WEEK];
            let mut seen_slots = [false; HOURS_PER_WEEK];
            let mut sum_mass = 0.0f32;
            let mut corrupt = false;
            for (idx, mass) in ck.sparse_slots {
                if (idx as usize) >= HOURS_PER_WEEK
                    || seen_slots[idx as usize]
                    || !mass.is_finite()
                    || mass < 0.0
                {
                    corrupt = true;
                    break;
                }
                seen_slots[idx as usize] = true;
                if mass > 0.0 {
                    slots[idx as usize] = mass;
                    sum_mass += mass;
                }
            }
            if corrupt || !sum_mass.is_finite() {
                continue;
            }
            let entry = SpoolCircadianEntry {
                slots,
                total_mass: sum_mass,
                last_decay_day: ck.last_decay_day,
                last_seen_utc_sec: ck.last_seen_utc_sec,
                recent_64d_bitmap: ck.recent_64d_bitmap,
                active_days: ck.active_days,
                total_observations: ck.total_observations,
            };
            if self.profiles.insert(k, entry).is_none() {
                self.evictor.on_insert(k.0, k);
            }
        }
    }
}

// =============================================================================
// 3. Dormant Account Reactivation (`last_seen_utc_sec`, >= 30 idle days)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpoolDormantState {
    pub last_seen_utc_sec: i64,
    pub last_seen_day: i32,
    pub prior_active_days: u32,
}

impl SpoolDormantState {
    pub fn is_valid(&self) -> bool {
        is_sane_utc_sec(self.last_seen_utc_sec) && self.prior_active_days <= MAX_SANE_ACTIVE_DAYS
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpoolDormantOutcome {
    pub is_warm: bool,
    pub triggered: bool,
    pub idle_days: f64,
    pub prior_active_days: u32,
    pub surprise_bits: f64,
}

#[derive(Debug, Clone)]
pub struct SpoolDormantAccountStore {
    max_subjects: usize,
    threshold_days: u32,
    min_prior_active_days: u32,
    entries: BTreeMap<(u64, u128), SpoolDormantState>,
    evictor: FairClockEvictor<(u64, u128)>,
}

impl Default for SpoolDormantAccountStore {
    fn default() -> Self {
        Self::new(
            MAX_SPOOL_DORMANT_SUBJECTS,
            MIN_DORMANT_IDLE_DAYS,
            DEFAULT_DORMANT_MIN_PRIOR_ACTIVE_DAYS,
        )
    }
}

impl SpoolDormantAccountStore {
    pub fn new(max_subjects: usize, threshold_days: u32, min_prior_active_days: u32) -> Self {
        Self {
            max_subjects: max_subjects.max(1),
            threshold_days: threshold_days.max(MIN_DORMANT_IDLE_DAYS),
            min_prior_active_days: min_prior_active_days.max(1),
            entries: BTreeMap::new(),
            evictor: FairClockEvictor::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn estimated_ram_bytes(&self) -> usize {
        self.entries.len() * 72
    }

    pub fn observe(
        &mut self,
        t_hash: u64,
        s_hash: u128,
        utc_sec: i64,
        allow_learn: bool,
    ) -> SpoolDormantOutcome {
        let key = (t_hash, s_hash);
        let day = utc_day_from_secs(utc_sec);
        if let Some(st) = self.entries.get_mut(&key) {
            let prev_ts = st.last_seen_utc_sec;
            let prior_days = st.prior_active_days;
            let is_warm = prior_days >= self.min_prior_active_days;
            let idle_secs = utc_sec.saturating_sub(prev_ts);
            let idle_days = (idle_secs.max(0) as f64) / (SECS_PER_DAY as f64);
            let thresh_secs = i64::from(self.threshold_days) * SECS_PER_DAY;
            let triggered = is_warm && idle_secs >= thresh_secs;
            let surprise = if triggered {
                clamp_bits(7.5 + (idle_days / 15.0).max(1.0).log2() * 1.4)
            } else {
                0.0
            };
            if allow_learn {
                if utc_sec > st.last_seen_utc_sec {
                    st.last_seen_utc_sec = utc_sec;
                }
                if day > st.last_seen_day {
                    st.last_seen_day = day;
                    st.prior_active_days = st.prior_active_days.saturating_add(1);
                }
            }
            return SpoolDormantOutcome {
                is_warm,
                triggered,
                idle_days,
                prior_active_days: prior_days,
                surprise_bits: surprise,
            };
        }
        if allow_learn {
            let min_prior = self.min_prior_active_days;
            while self.entries.len() >= self.max_subjects {
                if self
                    .evictor
                    .evict_one(&mut self.entries, t_hash, self.max_subjects, |v| {
                        v.prior_active_days >= min_prior
                    })
                    .is_none()
                {
                    break;
                }
            }
            self.entries.insert(
                key,
                SpoolDormantState {
                    last_seen_utc_sec: utc_sec,
                    last_seen_day: day,
                    prior_active_days: 1,
                },
            );
            self.evictor.on_insert(t_hash, key);
        }
        SpoolDormantOutcome {
            is_warm: false,
            triggered: false,
            idle_days: 0.0,
            prior_active_days: 0,
            surprise_bits: 0.0,
        }
    }

    pub fn erase_subjects(&mut self, erased: &HashSet<(u64, u128)>) -> usize {
        let before = self.entries.len();
        self.entries.retain(|k, _| !erased.contains(k));
        let removed = before - self.entries.len();
        if removed > 0 {
            self.evictor.retain(|k| !erased.contains(k));
        }
        removed
    }

    pub fn to_checkpoint_vec(&self) -> Vec<((u64, u128), SpoolDormantState)> {
        self.entries
            .iter()
            .filter(|(_, v)| v.prior_active_days >= 2)
            .map(|(k, v)| (*k, *v))
            .collect()
    }

    pub fn has_checkpoint_entries(&self) -> bool {
        self.entries.values().any(|v| v.prior_active_days >= 2)
    }

    /// Zero-clone borrowed serializer for checkpoint streaming (`P1-6`).
    pub fn serialize_checkpoint_seq<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(None)?;
        for (k, v) in self.entries.iter().filter(|(_, v)| v.prior_active_days >= 2) {
            seq.serialize_element(&(k, v))?;
        }
        seq.end()
    }

    pub fn restore_from_checkpoint(&mut self, items: Vec<((u64, u128), SpoolDormantState)>) {
        self.entries.clear();
        self.evictor.clear();
        for (k, v) in items {
            if self.entries.len() >= self.max_subjects {
                break;
            }
            if !v.is_valid() {
                continue;
            }
            if self.entries.insert(k, v).is_none() {
                self.evictor.on_insert(k.0, k);
            }
        }
    }
}

// =============================================================================
// 4. Rolling 7-Day and 30-Day Cumulative Volume Ring Buffers (Disjoint Lagged Baselines)
// =============================================================================

fn default_i32_min() -> i32 {
    i32::MIN
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpoolRollingWindow30d {
    pub days: [i32; ROLLING_RING_SLOTS],
    pub values: [f64; ROLLING_RING_SLOTS],
    pub last_seen_day: i32,
    pub total_active_days: u32,
    /// Disjoint 7-day lagged daily baseline fed strictly from finalized days `<= current_day - 7`.
    pub baseline_daily_mean: f64,
    pub baseline_daily_var: f64,
    pub baseline_days_ingested: u32,
    pub last_anchored_day: i32,
    /// Disjoint 30-day lagged daily baseline fed strictly from finalized days `<= current_day - 30`.
    #[serde(default)]
    pub baseline_30d_mean: f64,
    #[serde(default)]
    pub baseline_30d_var: f64,
    #[serde(default)]
    pub baseline_30d_days_ingested: u32,
    #[serde(default = "default_i32_min")]
    pub last_anchored_day_30d: i32,
    #[serde(default = "default_i32_min")]
    pub last_emitted_day_7d: i32,
    #[serde(default = "default_i32_min")]
    pub last_emitted_day_30d: i32,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpoolRollingScore {
    pub window_days: u32,
    pub is_warm: bool,
    pub anomalous: bool,
    pub observed_sum: f64,
    pub expected_sum: f64,
    pub ratio: f64,
    pub surprise_bits: f64,
    pub active_days: u32,
}

impl Default for SpoolRollingWindow30d {
    fn default() -> Self {
        Self::new()
    }
}

impl SpoolRollingWindow30d {
    pub fn new() -> Self {
        Self {
            days: [i32::MIN; ROLLING_RING_SLOTS],
            values: [0.0; ROLLING_RING_SLOTS],
            last_seen_day: i32::MIN,
            total_active_days: 0,
            baseline_daily_mean: 0.0,
            baseline_daily_var: 0.0,
            baseline_days_ingested: 0,
            last_anchored_day: i32::MIN,
            baseline_30d_mean: 0.0,
            baseline_30d_var: 0.0,
            baseline_30d_days_ingested: 0,
            last_anchored_day_30d: i32::MIN,
            last_emitted_day_7d: i32::MIN,
            last_emitted_day_30d: i32::MIN,
        }
    }

    pub fn is_valid(&self) -> bool {
        if self.total_active_days > MAX_SANE_ACTIVE_DAYS {
            return false;
        }
        if !is_finite_non_neg(self.baseline_daily_mean)
            || !is_finite_non_neg(self.baseline_daily_var)
            || !is_finite_non_neg(self.baseline_30d_mean)
            || !is_finite_non_neg(self.baseline_30d_var)
        {
            return false;
        }
        if !self.values.iter().all(|&v| is_finite_non_neg(v)) {
            return false;
        }
        let max_sane_day = utc_day_from_secs(MAX_SANE_UTC_SEC);
        if self.last_seen_day == i32::MIN {
            return self.days.iter().all(|&d| d == i32::MIN)
                && self.last_anchored_day == i32::MIN
                && self.last_anchored_day_30d == i32::MIN
                && self.last_emitted_day_7d == i32::MIN
                && self.last_emitted_day_30d == i32::MIN;
        }
        if !(0..=max_sane_day).contains(&self.last_seen_day) {
            return false;
        }
        // P2-7: Enforce exact horizon lags and non-negative non-sentinel anchors/emissions, plus
        // populated-day consistency (the slot for `last_seen_day` must actually hold `last_seen_day`).
        if self.total_active_days == 0 {
            return false;
        }
        let last_slot_idx = self.last_seen_day.rem_euclid(ROLLING_RING_SLOTS as i32) as usize;
        if self.days[last_slot_idx] != self.last_seen_day {
            return false;
        }
        if self.last_anchored_day != i32::MIN
            && (self.last_anchored_day < 0 || self.last_anchored_day > self.last_seen_day - 7)
        {
            return false;
        }
        if self.last_anchored_day_30d != i32::MIN
            && (self.last_anchored_day_30d < 0
                || self.last_anchored_day_30d > self.last_seen_day - 30)
        {
            return false;
        }
        if (self.last_emitted_day_7d != i32::MIN
            && (self.last_emitted_day_7d < 0 || self.last_emitted_day_7d > self.last_seen_day))
            || (self.last_emitted_day_30d != i32::MIN
                && (self.last_emitted_day_30d < 0 || self.last_emitted_day_30d > self.last_seen_day))
        {
            return false;
        }
        for (idx, &d) in self.days.iter().enumerate() {
            if d == i32::MIN {
                continue;
            }
            if d < 0
                || d > self.last_seen_day
                || (d.rem_euclid(ROLLING_RING_SLOTS as i32) as usize) != idx
            {
                return false;
            }
        }
        true
    }

    pub fn record(&mut self, utc_sec: i64, amount: f64) {
        if !amount.is_finite() || amount <= 0.0 {
            return;
        }
        let day = utc_day_from_secs(utc_sec);
        if self.last_seen_day != i32::MIN && day > self.last_seen_day {
            self.flush_lagged_baselines(day);
        }
        let idx = day.rem_euclid(ROLLING_RING_SLOTS as i32) as usize;
        if self.days[idx] == day {
            self.values[idx] += amount;
        } else {
            let old_day = self.days[idx];
            if old_day != i32::MIN {
                if old_day > self.last_anchored_day && old_day <= day - 7 {
                    Self::fold_into_baseline(
                        &mut self.baseline_daily_mean,
                        &mut self.baseline_daily_var,
                        &mut self.baseline_days_ingested,
                        &mut self.last_anchored_day,
                        old_day,
                        self.values[idx],
                    );
                }
                if old_day > self.last_anchored_day_30d && old_day <= day - 30 {
                    Self::fold_into_baseline(
                        &mut self.baseline_30d_mean,
                        &mut self.baseline_30d_var,
                        &mut self.baseline_30d_days_ingested,
                        &mut self.last_anchored_day_30d,
                        old_day,
                        self.values[idx],
                    );
                }
            }
            if old_day == i32::MIN || day > old_day {
                self.days[idx] = day;
                self.values[idx] = amount;
                self.total_active_days = self.total_active_days.saturating_add(1);
            }
        }
        if day > self.last_seen_day {
            self.last_seen_day = day;
        }
    }

    fn flush_lagged_baselines(&mut self, current_day: i32) {
        let cutoff_7d = current_day - 7;
        let cutoff_30d = current_day - 30;
        let mut eligible = [(i32::MIN, 0.0); ROLLING_RING_SLOTS];
        let mut count = 0usize;
        for i in 0..ROLLING_RING_SLOTS {
            let d = self.days[i];
            if d != i32::MIN && d <= cutoff_7d {
                eligible[count] = (d, self.values[i]);
                count += 1;
            }
        }
        eligible[..count].sort_unstable_by_key(|&(d, _)| d);
        for &(d, v) in &eligible[..count] {
            if d > self.last_anchored_day && d <= cutoff_7d {
                Self::fold_into_baseline(
                    &mut self.baseline_daily_mean,
                    &mut self.baseline_daily_var,
                    &mut self.baseline_days_ingested,
                    &mut self.last_anchored_day,
                    d,
                    v,
                );
            }
            if d > self.last_anchored_day_30d && d <= cutoff_30d {
                Self::fold_into_baseline(
                    &mut self.baseline_30d_mean,
                    &mut self.baseline_30d_var,
                    &mut self.baseline_30d_days_ingested,
                    &mut self.last_anchored_day_30d,
                    d,
                    v,
                );
            }
        }
    }

    fn fold_into_baseline(
        mean: &mut f64,
        var: &mut f64,
        days_ingested: &mut u32,
        last_anchored: &mut i32,
        day: i32,
        value: f64,
    ) {
        if day <= *last_anchored {
            return;
        }
        if *days_ingested >= 7 && *mean > 0.0 && value > *mean * 2.0 {
            *last_anchored = day;
            return;
        }
        *days_ingested = days_ingested.saturating_add(1);
        let n = *days_ingested as f64;
        if *days_ingested == 1 {
            *mean = value;
            *var = 0.0;
        } else {
            let alpha = (1.0 / n).max(0.05);
            let diff = value - *mean;
            *mean += alpha * diff;
            *var = (1.0 - alpha) * (*var + alpha * diff * diff);
        }
        *last_anchored = day;
    }

    pub fn rolling_sum(&self, reference_utc_sec: i64, window_days: u32) -> f64 {
        let ref_day = utc_day_from_secs(reference_utc_sec);
        let w = window_days.clamp(1, ROLLING_WINDOW_SLOTS as u32) as i32;
        let min_day = ref_day - (w - 1);
        let mut sum = 0.0;
        for i in 0..ROLLING_RING_SLOTS {
            let d = self.days[i];
            if d >= min_day && d <= ref_day {
                sum += self.values[i];
            }
        }
        sum
    }

    pub fn score_and_dedup(
        &mut self,
        reference_utc_sec: i64,
        window_days: u32,
        min_absolute_volume: f64,
        min_multiplier: f64,
    ) -> SpoolRollingScore {
        let w = if window_days >= 30 { 30 } else { 7 };
        let (req_days, b_mean, b_var, b_days, emitted_day) = if w >= 30 {
            (
                ROLLING_30D_MIN_WARMUP_DAYS,
                self.baseline_30d_mean,
                self.baseline_30d_var,
                self.baseline_30d_days_ingested,
                self.last_emitted_day_30d,
            )
        } else {
            (
                ROLLING_7D_MIN_WARMUP_DAYS,
                self.baseline_daily_mean,
                self.baseline_daily_var,
                self.baseline_days_ingested,
                self.last_emitted_day_7d,
            )
        };
        let observed = self.rolling_sum(reference_utc_sec, w);
        let is_warm = self.total_active_days >= req_days && b_days >= 7;
        let ref_day = utc_day_from_secs(reference_utc_sec);
        if !is_warm || emitted_day == ref_day {
            return SpoolRollingScore {
                window_days: w,
                is_warm,
                anomalous: false,
                observed_sum: observed,
                expected_sum: if is_warm { b_mean * f64::from(w) } else { 0.0 },
                ratio: 0.0,
                surprise_bits: 0.0,
                active_days: self.total_active_days,
            };
        }
        let wf = f64::from(w);
        let expected = (b_mean * wf).max(1e-6);
        let daily_sigma = b_var.max(0.0).sqrt().max(b_mean * 0.15).max(1.0);
        let window_sigma = daily_sigma * wf.sqrt();
        let z = ((observed - expected) / window_sigma).max(0.0);
        let ratio = observed / expected;
        let mult = if min_multiplier.is_finite() && min_multiplier > 1.0 {
            min_multiplier
        } else {
            2.2
        };
        let floor = if min_absolute_volume.is_finite() && min_absolute_volume > 0.0 {
            min_absolute_volume
        } else {
            0.0
        };
        let anomalous = observed >= floor && ratio >= mult && z >= 3.0;
        let surprise = if anomalous {
            if w >= 30 {
                self.last_emitted_day_30d = ref_day;
            } else {
                self.last_emitted_day_7d = ref_day;
            }
            clamp_bits((z * z) / (2.0 * std::f64::consts::LN_2))
        } else {
            0.0
        };
        SpoolRollingScore {
            window_days: w,
            is_warm: true,
            anomalous,
            observed_sum: observed,
            expected_sum: expected,
            ratio,
            surprise_bits: surprise,
            active_days: self.total_active_days,
        }
    }
}

/// Bounded rolling 7d/30d volume store keyed by `(tenant_hash, subject_hash, metric_hash, source_hash)`
/// so EVERY built-in AND custom rolling volume window carries a separately addressable `subject_hash`
/// for zero-residue GDPR Art. 17 erasure!
#[derive(Debug, Clone)]
pub struct SpoolRollingVolumeStore {
    max_keys: usize,
    windows: BTreeMap<(u64, u128, u128, u64), SpoolRollingWindow30d>,
    evictor: FairClockEvictor<(u64, u128, u128, u64)>,
}

impl Default for SpoolRollingVolumeStore {
    fn default() -> Self {
        Self::new(MAX_SPOOL_ROLLING_VOLUME_KEYS)
    }
}

impl SpoolRollingVolumeStore {
    pub fn new(max_keys: usize) -> Self {
        Self {
            max_keys: max_keys.max(1),
            windows: BTreeMap::new(),
            evictor: FairClockEvictor::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.windows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.windows.is_empty()
    }

    pub fn estimated_ram_bytes(&self) -> usize {
        self.windows.len() * 544
    }

    /// Training-only (`learn_only`) recording path for rolling 7d/30d windows (`P1-11`):
    /// updates the daily ring buffer and lagged rolling baselines WITHOUT evaluating or mutating
    /// `last_emitted_day_7d` / `last_emitted_day_30d` latches, so a learn-only surge on day D
    /// NEVER silences a qualifying live anomaly later on day D!
    pub fn record_learn_only(
        &mut self,
        t_hash: u64,
        subject_hash: u128,
        metric_hash: u128,
        sh: u64,
        utc_sec: i64,
        amount: f64,
    ) {
        let key = (t_hash, subject_hash, metric_hash, sh);
        if !self.windows.contains_key(&key) {
            while self.windows.len() >= self.max_keys {
                if self
                    .evictor
                    .evict_one(&mut self.windows, t_hash, self.max_keys, |w| {
                        w.total_active_days >= ROLLING_7D_MIN_WARMUP_DAYS
                    })
                    .is_none()
                {
                    break;
                }
            }
            self.windows.insert(key, SpoolRollingWindow30d::new());
            self.evictor.on_insert(t_hash, key);
        }
        if let Some(win) = self.windows.get_mut(&key) {
            win.record(utc_sec, amount);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_and_score(
        &mut self,
        t_hash: u64,
        subject_hash: u128,
        metric_hash: u128,
        sh: u64,
        utc_sec: i64,
        amount: f64,
        window_days: u32,
        min_absolute_volume: f64,
        min_multiplier: f64,
        allow_learn: bool,
    ) -> SpoolRollingScore {
        let key = (t_hash, subject_hash, metric_hash, sh);
        if allow_learn {
            if !self.windows.contains_key(&key) {
                while self.windows.len() >= self.max_keys {
                    if self
                        .evictor
                        .evict_one(&mut self.windows, t_hash, self.max_keys, |w| {
                            w.total_active_days >= ROLLING_7D_MIN_WARMUP_DAYS
                        })
                        .is_none()
                    {
                        break;
                    }
                }
                self.windows.insert(key, SpoolRollingWindow30d::new());
                self.evictor.on_insert(t_hash, key);
            }
            let win = self.windows.get_mut(&key).unwrap();
            win.record(utc_sec, amount);
            win.score_and_dedup(utc_sec, window_days, min_absolute_volume, min_multiplier)
        } else if let Some(win) = self.windows.get_mut(&key) {
            win.score_and_dedup(utc_sec, window_days, min_absolute_volume, min_multiplier)
        } else {
            SpoolRollingScore {
                window_days: if window_days >= 30 { 30 } else { 7 },
                is_warm: false,
                anomalous: false,
                observed_sum: amount,
                expected_sum: 0.0,
                ratio: 0.0,
                surprise_bits: 0.0,
                active_days: 0,
            }
        }
    }

    /// Record `amount` ONCE into `(t_hash, subject_hash, metric_hash, sh)` and evaluate ALL
    /// requested rolling horizons (e.g. BOTH 7-day AND 30-day windows for built-in
    /// `NetHostBytesOut`), returning EVERY qualifying anomalous [`SpoolRollingScore`] so a
    /// qualifying horizon's dedup latch is NEVER consumed without returning its hit (`P1-11`).
    #[allow(clippy::too_many_arguments)]
    pub fn record_and_score_windows(
        &mut self,
        t_hash: u64,
        subject_hash: u128,
        metric_hash: u128,
        sh: u64,
        utc_sec: i64,
        amount: f64,
        windows: &[(u32, f64, f64)],
        allow_learn: bool,
    ) -> Vec<SpoolRollingScore> {
        let key = (t_hash, subject_hash, metric_hash, sh);
        if allow_learn {
            if !self.windows.contains_key(&key) {
                while self.windows.len() >= self.max_keys {
                    if self
                        .evictor
                        .evict_one(&mut self.windows, t_hash, self.max_keys, |w| {
                            w.total_active_days >= ROLLING_7D_MIN_WARMUP_DAYS
                        })
                        .is_none()
                    {
                        break;
                    }
                }
                self.windows.insert(key, SpoolRollingWindow30d::new());
                self.evictor.on_insert(t_hash, key);
            }
            let win = self.windows.get_mut(&key).unwrap();
            win.record(utc_sec, amount);
            let mut hits = Vec::new();
            for &(w_days, floor, mult) in windows {
                let s = win.score_and_dedup(utc_sec, w_days, floor, mult);
                if s.anomalous {
                    hits.push(s);
                }
            }
            hits
        } else if let Some(win) = self.windows.get_mut(&key) {
            let mut hits = Vec::new();
            for &(w_days, floor, mult) in windows {
                let s = win.score_and_dedup(utc_sec, w_days, floor, mult);
                if s.anomalous {
                    hits.push(s);
                }
            }
            hits
        } else {
            Vec::new()
        }
    }

    pub fn erase_subjects(&mut self, erased: &HashSet<(u64, u128)>) -> usize {
        let before = self.windows.len();
        self.windows.retain(|&(th, subj_h, metric_h, _), _| {
            !erased.contains(&(th, subj_h)) && !erased.contains(&(th, metric_h))
        });
        let removed = before - self.windows.len();
        if removed > 0 {
            self.evictor.retain(|&(th, subj_h, metric_h, _)| {
                !erased.contains(&(th, subj_h)) && !erased.contains(&(th, metric_h))
            });
        }
        removed
    }

    /// GDPR Art. 17 tenant-scoped source erasure (`P0-3`): remove all rolling-volume windows for
    /// any erased `(tenant_hash, source_name_hash)` pair even under ordinary subjects.
    pub fn erase_sources(&mut self, erased_sources: &HashSet<(u64, u64)>) -> usize {
        if erased_sources.is_empty() || self.windows.is_empty() {
            return 0;
        }
        let before = self.windows.len();
        self.windows
            .retain(|&(th, _, _, snh), _| !erased_sources.contains(&(th, snh)));
        let removed = before - self.windows.len();
        if removed > 0 {
            self.evictor
                .retain(|&(th, _, _, snh)| !erased_sources.contains(&(th, snh)));
        }
        removed
    }

    pub fn collect_source_hashes(&self, out: &mut HashSet<u64>) {
        for &(_, _, _, snh) in self.windows.keys() {
            out.insert(snh);
        }
    }

    /// Reconcile legacy ASCII-lowercased source hashes onto canonical Unicode-lowercased
    /// source hashes (`P1-3`) while preserving the fresher window if both keys exist.
    pub fn remap_source_hashes(&mut self, remap: &HashMap<u64, u64>) {
        if remap.is_empty() || self.windows.is_empty() {
            return;
        }
        let legacy_keys: Vec<(u64, u128, u128, u64)> = self
            .windows
            .keys()
            .copied()
            .filter(|(_, _, _, snh)| remap.contains_key(snh))
            .collect();
        if legacy_keys.is_empty() {
            return;
        }
        for old_k in legacy_keys {
            if let Some(entry) = self.windows.remove(&old_k) {
                let new_snh = remap[&old_k.3];
                let new_k = (old_k.0, old_k.1, old_k.2, new_snh);
                let replace = self
                    .windows
                    .get(&new_k)
                    .is_none_or(|cur| entry.last_seen_day > cur.last_seen_day);
                if replace {
                    if self.windows.insert(new_k, entry).is_none() {
                        self.evictor.on_insert(new_k.0, new_k);
                    }
                }
            }
        }
        let live = &self.windows;
        self.evictor.retain(|k| live.contains_key(k));
    }

    pub fn has_checkpoint_entries(&self) -> bool {
        !self.windows.is_empty()
    }

    /// Zero-clone borrowed serializer for checkpoint streaming (`P1-6`).
    pub fn serialize_checkpoint_seq<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(self.windows.len()))?;
        for (k, v) in &self.windows {
            seq.serialize_element(&(k, v))?;
        }
        seq.end()
    }

    pub fn to_checkpoint_vec(&self) -> Vec<((u64, u128, u128, u64), SpoolRollingWindow30d)> {
        self.windows
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect()
    }

    pub fn restore_from_checkpoint(
        &mut self,
        items: Vec<((u64, u128, u128, u64), SpoolRollingWindow30d)>,
    ) {
        self.windows.clear();
        self.evictor.clear();
        for (k, v) in items {
            if self.windows.len() >= self.max_keys {
                break;
            }
            if !v.is_valid() {
                continue;
            }
            if self.windows.insert(k, v).is_none() {
                self.evictor.on_insert(k.0, k);
            }
        }
    }
}

// =============================================================================
// 5. Beaconing (Bounded 32-Timestamp Ring Buffer + CV / IQR Jitter)
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpoolBeaconEntry {
    pub timestamps: [i64; BEACON_RING_LEN],
    pub head: u8,
    pub len: u8,
    pub last_seen_utc_sec: i64,
    pub first_seen_day: i32,
    pub last_seen_day: i32,
    pub distinct_days: u32,
    pub last_emitted_hour: i64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpoolBeaconScore {
    pub is_warm: bool,
    pub chronic_benign_exempt: bool,
    pub anomalous: bool,
    pub interval_count: usize,
    pub mean_interval_secs: f64,
    pub cv: f64,
    pub iqr_jitter: f64,
    pub surprise_bits: f64,
}

impl Default for SpoolBeaconEntry {
    fn default() -> Self {
        Self::new()
    }
}

impl SpoolBeaconEntry {
    pub const fn new() -> Self {
        Self {
            timestamps: [0; BEACON_RING_LEN],
            head: 0,
            len: 0,
            last_seen_utc_sec: i64::MIN,
            first_seen_day: i32::MAX,
            last_seen_day: i32::MIN,
            distinct_days: 0,
            last_emitted_hour: i64::MIN,
        }
    }

    pub fn is_valid(&self) -> bool {
        if (self.len as usize) > BEACON_RING_LEN || (self.head as usize) >= BEACON_RING_LEN {
            return false;
        }
        if self.distinct_days > MAX_SANE_ACTIVE_DAYS {
            return false;
        }
        if self.len > 0 {
            if !is_sane_utc_sec(self.last_seen_utc_sec)
                || self.first_seen_day > self.last_seen_day
                || self.last_seen_day != utc_day_from_secs(self.last_seen_utc_sec)
            {
                return false;
            }
            if self.last_emitted_hour != i64::MIN
                && self.last_emitted_hour > self.last_seen_utc_sec.div_euclid(SECS_PER_HOUR)
            {
                return false;
            }
            let count = self.len as usize;
            let head = self.head as usize;
            let mut max_ts = i64::MIN;
            for i in 0..count {
                let idx = (head + BEACON_RING_LEN - count + i) % BEACON_RING_LEN;
                let ts = self.timestamps[idx];
                if !is_sane_utc_sec(ts) {
                    return false;
                }
                let d = utc_day_from_secs(ts);
                if d < self.first_seen_day || d > self.last_seen_day {
                    return false;
                }
                if ts > max_ts {
                    max_ts = ts;
                }
            }
            if max_ts > self.last_seen_utc_sec {
                return false;
            }
        } else if !is_sane_utc_sec_or_unset(self.last_seen_utc_sec) {
            return false;
        }
        true
    }

    pub fn record(&mut self, utc_sec: i64) {
        if self.len > 0 && utc_sec == self.last_seen_utc_sec {
            return;
        }
        let day = utc_day_from_secs(utc_sec);
        if day < self.first_seen_day {
            self.first_seen_day = day;
        }
        if day > self.last_seen_day {
            self.last_seen_day = day;
            self.distinct_days = self.distinct_days.saturating_add(1);
        }
        if utc_sec > self.last_seen_utc_sec {
            self.last_seen_utc_sec = utc_sec;
        }
        let idx = self.head as usize % BEACON_RING_LEN;
        self.timestamps[idx] = utc_sec;
        self.head = ((idx + 1) % BEACON_RING_LEN) as u8;
        if (self.len as usize) < BEACON_RING_LEN {
            self.len += 1;
        }
    }

    pub fn score_and_dedup(&mut self, utc_sec: i64, subject_active_days: u32) -> SpoolBeaconScore {
        // Defensive clamp ensures zero out-of-bounds indexing even if a caller constructs directly.
        let count = (self.len as usize).min(BEACON_RING_LEN);
        let head = (self.head as usize) % BEACON_RING_LEN;
        if count < BEACON_MIN_INTERVALS + 1 || subject_active_days < 3 {
            return SpoolBeaconScore {
                is_warm: false,
                chronic_benign_exempt: false,
                anomalous: false,
                interval_count: count.saturating_sub(1),
                mean_interval_secs: 0.0,
                cv: 1.0,
                iqr_jitter: 1.0,
                surprise_bits: 0.0,
            };
        }
        if self.distinct_days >= BEACON_BENIGN_CHRONIC_DAYS {
            return SpoolBeaconScore {
                is_warm: true,
                chronic_benign_exempt: true,
                anomalous: false,
                interval_count: count - 1,
                mean_interval_secs: 0.0,
                cv: 0.0,
                iqr_jitter: 0.0,
                surprise_bits: 0.0,
            };
        }
        let hour_bucket = utc_sec.div_euclid(SECS_PER_HOUR);
        if self.last_emitted_hour == hour_bucket {
            return SpoolBeaconScore {
                is_warm: true,
                chronic_benign_exempt: false,
                anomalous: false,
                interval_count: count - 1,
                mean_interval_secs: 0.0,
                cv: 0.0,
                iqr_jitter: 0.0,
                surprise_bits: 0.0,
            };
        }

        let mut sorted = [0i64; BEACON_RING_LEN];
        for i in 0..count {
            let idx = (head + BEACON_RING_LEN - count + i) % BEACON_RING_LEN;
            sorted[i] = self.timestamps[idx];
        }
        sorted[..count].sort_unstable();
        let mut deltas = [0.0f64; BEACON_RING_LEN];
        let mut n = 0usize;
        for i in 1..count {
            let dt = sorted[i].saturating_sub(sorted[i - 1]);
            if dt > 0 {
                deltas[n] = dt as f64;
                n += 1;
            }
        }
        let span = sorted[count - 1].saturating_sub(sorted[0]);
        if n < BEACON_MIN_INTERVALS || span < BEACON_MIN_SPAN_SECS {
            return SpoolBeaconScore {
                is_warm: false,
                chronic_benign_exempt: false,
                anomalous: false,
                interval_count: n,
                mean_interval_secs: 0.0,
                cv: 1.0,
                iqr_jitter: 1.0,
                surprise_bits: 0.0,
            };
        }
        let mean: f64 = deltas[..n].iter().sum::<f64>() / (n as f64);
        let var: f64 = deltas[..n]
            .iter()
            .map(|&x| {
                let d = x - mean;
                d * d
            })
            .sum::<f64>()
            / (n as f64);
        let std = var.max(0.0).sqrt();
        let cv = if mean > 0.0 { std / mean } else { 1.0 };
        deltas[..n].sort_by(|a, b| a.total_cmp(b));
        let median = deltas[n / 2].max(1e-6);
        let q25 = deltas[n / 4];
        let q75 = deltas[(3 * n) / 4];
        let iqr_jitter = ((q75 - q25) / median).max(0.0);

        let in_band =
            mean >= BEACON_MIN_MEAN_INTERVAL_SECS && mean <= BEACON_MAX_MEAN_INTERVAL_SECS;
        let anomalous = in_band && cv <= BEACON_MAX_CV && iqr_jitter <= BEACON_MAX_IQR_JITTER;
        let surprise = if anomalous {
            self.last_emitted_hour = hour_bucket;
            let reg = (1.0 - (cv / BEACON_MAX_CV).clamp(0.0, 1.0)) * 5.0;
            let bonus = ((n as f64) / (BEACON_MIN_INTERVALS as f64))
                .log2()
                .max(0.0)
                * 2.5;
            clamp_bits(7.0 + reg + bonus)
        } else {
            0.0
        };
        SpoolBeaconScore {
            is_warm: true,
            chronic_benign_exempt: false,
            anomalous,
            interval_count: n,
            mean_interval_secs: mean,
            cv,
            iqr_jitter,
            surprise_bits: surprise,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SpoolBeaconStore {
    max_pairs: usize,
    pairs: BTreeMap<(u64, u128, u128), SpoolBeaconEntry>,
    evictor: FairClockEvictor<(u64, u128, u128)>,
}

impl Default for SpoolBeaconStore {
    fn default() -> Self {
        Self::new(MAX_SPOOL_BEACON_PAIRS)
    }
}

impl SpoolBeaconStore {
    pub fn new(max_pairs: usize) -> Self {
        Self {
            max_pairs: max_pairs.max(1),
            pairs: BTreeMap::new(),
            evictor: FairClockEvictor::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.pairs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pairs.is_empty()
    }

    pub fn estimated_ram_bytes(&self) -> usize {
        self.pairs.len() * 352
    }

    pub fn observe(
        &mut self,
        t_hash: u64,
        s_hash: u128,
        o_hash: u128,
        utc_sec: i64,
        subject_active_days: u32,
        allow_learn: bool,
    ) -> SpoolBeaconScore {
        let key = (t_hash, s_hash, o_hash);
        if allow_learn {
            if !self.pairs.contains_key(&key) {
                while self.pairs.len() >= self.max_pairs {
                    if self
                        .evictor
                        .evict_one(&mut self.pairs, t_hash, self.max_pairs, |b| {
                            b.distinct_days >= BEACON_BENIGN_CHRONIC_DAYS
                                || (b.len as usize) >= BEACON_MIN_INTERVALS
                        })
                        .is_none()
                    {
                        break;
                    }
                }
                self.pairs.insert(key, SpoolBeaconEntry::new());
                self.evictor.on_insert(t_hash, key);
            }
            let entry = self.pairs.get_mut(&key).unwrap();
            entry.record(utc_sec);
            entry.score_and_dedup(utc_sec, subject_active_days)
        } else if let Some(entry) = self.pairs.get_mut(&key) {
            entry.score_and_dedup(utc_sec, subject_active_days)
        } else {
            SpoolBeaconScore {
                is_warm: false,
                chronic_benign_exempt: false,
                anomalous: false,
                interval_count: 0,
                mean_interval_secs: 0.0,
                cv: 1.0,
                iqr_jitter: 1.0,
                surprise_bits: 0.0,
            }
        }
    }

    pub fn erase_subjects(&mut self, erased: &HashSet<(u64, u128)>) -> usize {
        let before = self.pairs.len();
        self.pairs.retain(|&(th, sh_e, oh_e), _| {
            !erased.contains(&(th, sh_e)) && !erased.contains(&(th, oh_e))
        });
        let removed = before - self.pairs.len();
        if removed > 0 {
            self.evictor.retain(|&(th, sh_e, oh_e)| {
                !erased.contains(&(th, sh_e)) && !erased.contains(&(th, oh_e))
            });
        }
        removed
    }

    pub fn to_checkpoint_vec(&self) -> Vec<((u64, u128, u128), SpoolBeaconEntry)> {
        self.pairs.iter().map(|(k, v)| (*k, v.clone())).collect()
    }

    pub fn has_checkpoint_entries(&self) -> bool {
        !self.pairs.is_empty()
    }

    /// Zero-clone borrowed serializer for checkpoint streaming (`P1-6`).
    pub fn serialize_checkpoint_seq<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(self.pairs.len()))?;
        for (k, v) in &self.pairs {
            seq.serialize_element(&(k, v))?;
        }
        seq.end()
    }

    pub fn restore_from_checkpoint(&mut self, items: Vec<((u64, u128, u128), SpoolBeaconEntry)>) {
        self.pairs.clear();
        self.evictor.clear();
        for (k, v) in items {
            if self.pairs.len() >= self.max_pairs {
                break;
            }
            if !v.is_valid() {
                continue;
            }
            if self.pairs.insert(k, v).is_none() {
                self.evictor.on_insert(k.0, k);
            }
        }
    }
}

// =============================================================================
// 6. Ratio Mode (Paired Numerator / Denominator Baselines)
// =============================================================================

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpoolRatioState {
    pub window_secs: i64,
    pub cur_window_bucket: i64,
    pub cur_numerator: f64,
    pub cur_denominator: f64,
    pub hist_numerator: f64,
    pub hist_denominator: f64,
    pub ratio_ewma: f64,
    pub ratio_var: f64,
    pub observed_windows: u32,
    pub last_seen_day: i32,
    pub active_days: u32,
    pub last_seen_utc_sec: i64,
    pub last_emitted_bucket: i64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpoolRatioScore {
    pub is_warm: bool,
    pub anomalous: bool,
    pub numerator: f64,
    pub denominator: f64,
    pub observed_ratio: f64,
    pub baseline_ratio: f64,
    pub ratio_multiplier: f64,
    pub surprise_bits: f64,
    pub active_days: u32,
}

impl SpoolRatioState {
    pub fn new(window_secs: i64) -> Self {
        Self {
            window_secs: window_secs.clamp(60, 7 * SECS_PER_DAY),
            cur_window_bucket: i64::MIN,
            cur_numerator: 0.0,
            cur_denominator: 0.0,
            hist_numerator: 0.0,
            hist_denominator: 0.0,
            ratio_ewma: 0.0,
            ratio_var: 0.0,
            observed_windows: 0,
            last_seen_day: i32::MIN,
            active_days: 0,
            last_seen_utc_sec: i64::MIN,
            last_emitted_bucket: i64::MIN,
        }
    }

    pub fn is_valid(&self) -> bool {
        if !(60..=7 * SECS_PER_DAY).contains(&self.window_secs)
            || !is_finite_non_neg(self.cur_numerator)
            || !is_finite_non_neg(self.cur_denominator)
            || !is_finite_non_neg(self.hist_numerator)
            || !is_finite_non_neg(self.hist_denominator)
            || !is_finite_non_neg(self.ratio_ewma)
            || !is_finite_non_neg(self.ratio_var)
            || self.active_days > MAX_SANE_ACTIVE_DAYS
            || !is_sane_utc_sec_or_unset(self.last_seen_utc_sec)
        {
            return false;
        }
        if self.last_seen_utc_sec == i64::MIN {
            return self.cur_window_bucket == i64::MIN
                && self.last_seen_day == i32::MIN
                && self.last_emitted_bucket == i64::MIN;
        }
        let expected_bucket = self.last_seen_utc_sec.div_euclid(self.window_secs);
        let expected_day = utc_day_from_secs(self.last_seen_utc_sec);
        self.cur_window_bucket == expected_bucket
            && self.last_seen_day == expected_day
            && (self.last_emitted_bucket == i64::MIN
                || self.last_emitted_bucket <= self.cur_window_bucket)
    }

    fn flush_current_window(&mut self, alpha: f64, min_den: f64) {
        if self.cur_window_bucket == i64::MIN {
            return;
        }
        // ALWAYS clear counters on window rollover even when cur_denominator == 0 so numerator-only
        // windows never contaminate subsequent windows! Gate only historical baseline updates.
        if self.cur_denominator > 0.0 {
            let smoothed_cur =
                (self.cur_numerator + alpha) / (self.cur_denominator + 2.0 * alpha);
            let is_extreme = self.observed_windows >= RATIO_MIN_WARMUP_WINDOWS
                && self.ratio_ewma > 0.0
                && smoothed_cur > self.ratio_ewma * 4.0;
            if self.cur_denominator >= min_den && !is_extreme {
                let decay = 0.92;
                self.hist_numerator = self.hist_numerator * decay + self.cur_numerator;
                self.hist_denominator = self.hist_denominator * decay + self.cur_denominator;
                self.observed_windows = self.observed_windows.saturating_add(1);
                if self.observed_windows == 1 {
                    self.ratio_ewma = smoothed_cur;
                    self.ratio_var = 0.0;
                } else {
                    let w = (1.0 / f64::from(self.observed_windows)).max(0.10);
                    let diff = smoothed_cur - self.ratio_ewma;
                    self.ratio_ewma += w * diff;
                    self.ratio_var = (1.0 - w) * (self.ratio_var + w * diff * diff);
                }
            }
        }
        self.cur_numerator = 0.0;
        self.cur_denominator = 0.0;
    }

    #[allow(clippy::too_many_arguments)]
    fn score_values(
        &self,
        bucket: i64,
        eff_num: f64,
        eff_den: f64,
        alpha: f64,
        min_den: f64,
        mult: f64,
        effective_active_days_override: u32,
        min_active_days: u32,
    ) -> SpoolRatioScore {
        let eff_days = self.active_days.max(effective_active_days_override);
        let observed_ratio = (eff_num + alpha) / (eff_den + 2.0 * alpha);
        let req_days = min_active_days.max(RATIO_MIN_WARMUP_DAYS);
        let is_warm = eff_days >= req_days
            && self.observed_windows >= RATIO_MIN_WARMUP_WINDOWS
            && self.hist_denominator >= min_den
            && eff_den >= min_den;

        if !is_warm || self.last_emitted_bucket == bucket {
            return SpoolRatioScore {
                is_warm,
                anomalous: false,
                numerator: eff_num,
                denominator: eff_den,
                observed_ratio,
                baseline_ratio: if self.hist_denominator > 0.0 {
                    (self.hist_numerator + alpha) / (self.hist_denominator + 2.0 * alpha)
                } else {
                    0.0
                },
                ratio_multiplier: 0.0,
                surprise_bits: 0.0,
                active_days: eff_days,
            };
        }

        let baseline_ratio =
            ((self.hist_numerator + alpha) / (self.hist_denominator + 2.0 * alpha)).max(1e-6);
        let ratio_multiplier = observed_ratio / baseline_ratio;
        let sampling_var = (baseline_ratio * (1.0 + baseline_ratio)) / eff_den.max(1.0);
        let sigma = self
            .ratio_var
            .max(sampling_var)
            .max((baseline_ratio * 0.15).powi(2))
            .sqrt()
            .max(1e-4);
        let z = ((observed_ratio - baseline_ratio) / sigma).max(0.0);
        let anomalous = ratio_multiplier >= mult && z >= 3.0;
        let surprise = if anomalous {
            let tail_bits = (z * z) / (2.0 * std::f64::consts::LN_2);
            let ratio_bits = ratio_multiplier.max(1.0).log2() * 2.5;
            clamp_bits(tail_bits.max(ratio_bits))
        } else {
            0.0
        };
        SpoolRatioScore {
            is_warm: true,
            anomalous,
            numerator: eff_num,
            denominator: eff_den,
            observed_ratio,
            baseline_ratio,
            ratio_multiplier,
            surprise_bits: surprise,
            active_days: eff_days,
        }
    }

    /// Read-only scoring against learned historical state when learning is prohibited
    /// (backdated / parser-quarantined events) — zero state mutation.
    #[allow(clippy::too_many_arguments)]
    pub fn score_readonly(
        &self,
        utc_sec: i64,
        num_delta: f64,
        den_delta: f64,
        min_denominator: f64,
        laplace_alpha: f64,
        min_multiplier: f64,
        effective_active_days_override: u32,
        min_active_days: u32,
    ) -> SpoolRatioScore {
        let num_add = if num_delta.is_finite() && num_delta > 0.0 {
            num_delta
        } else {
            0.0
        };
        let den_add = if den_delta.is_finite() && den_delta > 0.0 {
            den_delta
        } else {
            0.0
        };
        let alpha = if laplace_alpha.is_finite() && laplace_alpha > 0.0 {
            laplace_alpha
        } else {
            1.0
        };
        let min_den = if min_denominator.is_finite() && min_denominator > 0.0 {
            min_denominator
        } else {
            20.0
        };
        let mult = if min_multiplier.is_finite() && min_multiplier > 1.0 {
            min_multiplier
        } else {
            3.0
        };
        let win_secs = self.window_secs.clamp(60, 7 * SECS_PER_DAY);
        let bucket = utc_sec.div_euclid(win_secs);
        let (eff_num, eff_den) = if bucket == self.cur_window_bucket {
            (self.cur_numerator + num_add, self.cur_denominator + den_add)
        } else {
            (num_add, den_add)
        };
        self.score_values(
            bucket,
            eff_num,
            eff_den,
            alpha,
            min_den,
            mult,
            effective_active_days_override,
            min_active_days,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn observe(
        &mut self,
        utc_sec: i64,
        num_delta: f64,
        den_delta: f64,
        min_denominator: f64,
        laplace_alpha: f64,
        min_multiplier: f64,
        effective_active_days_override: u32,
        min_active_days: u32,
        allow_learn: bool,
    ) -> SpoolRatioScore {
        if !allow_learn {
            return self.score_readonly(
                utc_sec,
                num_delta,
                den_delta,
                min_denominator,
                laplace_alpha,
                min_multiplier,
                effective_active_days_override,
                min_active_days,
            );
        }
        let num_add = if num_delta.is_finite() && num_delta > 0.0 {
            num_delta
        } else {
            0.0
        };
        let den_add = if den_delta.is_finite() && den_delta > 0.0 {
            den_delta
        } else {
            0.0
        };
        let alpha = if laplace_alpha.is_finite() && laplace_alpha > 0.0 {
            laplace_alpha
        } else {
            1.0
        };
        let min_den = if min_denominator.is_finite() && min_denominator > 0.0 {
            min_denominator
        } else {
            20.0
        };
        let mult = if min_multiplier.is_finite() && min_multiplier > 1.0 {
            min_multiplier
        } else {
            3.0
        };
        let win_secs = self.window_secs.clamp(60, 7 * SECS_PER_DAY);
        self.window_secs = win_secs;
        let bucket = utc_sec.div_euclid(win_secs);
        if self.cur_window_bucket != i64::MIN && bucket > self.cur_window_bucket {
            self.flush_current_window(alpha, min_den);
            self.cur_window_bucket = bucket;
        } else if self.cur_window_bucket == i64::MIN {
            self.cur_window_bucket = bucket;
        }
        if bucket == self.cur_window_bucket {
            self.cur_numerator += num_add;
            self.cur_denominator += den_add;
        }
        let day = utc_day_from_secs(utc_sec);
        if day > self.last_seen_day {
            self.last_seen_day = day;
            self.active_days = self.active_days.saturating_add(1);
        }
        if utc_sec > self.last_seen_utc_sec {
            self.last_seen_utc_sec = utc_sec;
        }
        let score = self.score_values(
            bucket,
            self.cur_numerator,
            self.cur_denominator,
            alpha,
            min_den,
            mult,
            effective_active_days_override,
            min_active_days,
        );
        if score.anomalous {
            self.last_emitted_bucket = bucket;
        }
        score
    }
}

#[derive(Debug, Clone)]
pub struct SpoolRatioBaselineStore {
    max_keys: usize,
    trackers: BTreeMap<(u64, String, String, u64), SpoolRatioState>,
    evictor: FairClockEvictor<(u64, String, String, u64)>,
}

impl Default for SpoolRatioBaselineStore {
    fn default() -> Self {
        Self::new(MAX_SPOOL_RATIO_KEYS)
    }
}

impl SpoolRatioBaselineStore {
    pub fn new(max_keys: usize) -> Self {
        Self {
            max_keys: max_keys.max(1),
            trackers: BTreeMap::new(),
            evictor: FairClockEvictor::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.trackers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.trackers.is_empty()
    }

    pub fn estimated_ram_bytes(&self) -> usize {
        self.trackers.len() * 224
    }

    #[allow(clippy::too_many_arguments)]
    pub fn observe(
        &mut self,
        t_hash: u64,
        slug: &str,
        subject: &str,
        sh: u64,
        utc_sec: i64,
        window_secs: i64,
        num_delta: f64,
        den_delta: f64,
        min_denominator: f64,
        laplace_alpha: f64,
        min_multiplier: f64,
        effective_active_days_override: u32,
        min_active_days: u32,
        allow_learn: bool,
    ) -> SpoolRatioScore {
        let key = (t_hash, slug.to_string(), subject.to_string(), sh);
        // P0-1: Lookup-only read-only scoring when learning is prohibited (`!allow_learn`).
        // Backdated / parser-quarantined events MUST NEVER insert new trackers or bypass `max_keys`!
        if !allow_learn {
            if let Some(st) = self.trackers.get(&key) {
                return st.score_readonly(
                    utc_sec,
                    num_delta,
                    den_delta,
                    min_denominator,
                    laplace_alpha,
                    min_multiplier,
                    effective_active_days_override,
                    min_active_days,
                );
            }
            let num_add = if num_delta.is_finite() && num_delta > 0.0 {
                num_delta
            } else {
                0.0
            };
            let den_add = if den_delta.is_finite() && den_delta > 0.0 {
                den_delta
            } else {
                0.0
            };
            let alpha = if laplace_alpha.is_finite() && laplace_alpha > 0.0 {
                laplace_alpha
            } else {
                1.0
            };
            return SpoolRatioScore {
                is_warm: false,
                anomalous: false,
                numerator: num_add,
                denominator: den_add,
                observed_ratio: (num_add + alpha) / (den_add + 2.0 * alpha),
                baseline_ratio: 0.0,
                ratio_multiplier: 0.0,
                surprise_bits: 0.0,
                active_days: effective_active_days_override,
            };
        }

        if !self.trackers.contains_key(&key) {
            while self.trackers.len() >= self.max_keys {
                if self
                    .evictor
                    .evict_one(&mut self.trackers, t_hash, self.max_keys, |st| {
                        st.observed_windows >= RATIO_MIN_WARMUP_WINDOWS
                    })
                    .is_none()
                {
                    break;
                }
            }
            self.trackers
                .insert(key.clone(), SpoolRatioState::new(window_secs));
            self.evictor.on_insert(t_hash, key.clone());
        }
        let st = self.trackers.get_mut(&key).unwrap();
        st.observe(
            utc_sec,
            num_delta,
            den_delta,
            min_denominator,
            laplace_alpha,
            min_multiplier,
            effective_active_days_override,
            min_active_days,
            true,
        )
    }

    pub fn erase_matching<F>(&mut self, mut predicate: F) -> usize
    where
        F: FnMut(u64, &str) -> bool,
    {
        let before = self.trackers.len();
        self.trackers
            .retain(|(th, _, subj, _), _| !predicate(*th, subj));
        let removed = before - self.trackers.len();
        if removed > 0 {
            let live = &self.trackers;
            self.evictor.retain(|k| live.contains_key(k));
        }
        removed
    }

    /// GDPR Art. 17 tenant-scoped source erasure (`P0-3`): remove all ratio trackers for any
    /// erased `(tenant_hash, source_name_hash)` pair even under ordinary subjects.
    pub fn erase_sources(&mut self, erased_sources: &HashSet<(u64, u64)>) -> usize {
        if erased_sources.is_empty() || self.trackers.is_empty() {
            return 0;
        }
        let before = self.trackers.len();
        self.trackers
            .retain(|(th, _, _, snh), _| !erased_sources.contains(&(*th, *snh)));
        let removed = before - self.trackers.len();
        if removed > 0 {
            let live = &self.trackers;
            self.evictor.retain(|k| live.contains_key(k));
        }
        removed
    }

    pub fn collect_source_hashes(&self, out: &mut HashSet<u64>) {
        for (_, _, _, snh) in self.trackers.keys() {
            out.insert(*snh);
        }
    }

    /// Reconcile legacy ASCII-lowercased source hashes onto canonical Unicode-lowercased
    /// source hashes (`P1-3`) while preserving the fresher ratio tracker if both keys exist.
    pub fn remap_source_hashes(&mut self, remap: &HashMap<u64, u64>) {
        if remap.is_empty() || self.trackers.is_empty() {
            return;
        }
        let legacy_keys: Vec<(u64, String, String, u64)> = self
            .trackers
            .keys()
            .filter(|(_, _, _, snh)| remap.contains_key(snh))
            .cloned()
            .collect();
        if legacy_keys.is_empty() {
            return;
        }
        for old_k in legacy_keys {
            if let Some(entry) = self.trackers.remove(&old_k) {
                let new_snh = remap[&old_k.3];
                let new_k = (old_k.0, old_k.1, old_k.2, new_snh);
                let replace = self
                    .trackers
                    .get(&new_k)
                    .is_none_or(|cur| entry.active_days > cur.active_days);
                if replace {
                    if self.trackers.insert(new_k.clone(), entry).is_none() {
                        self.evictor.on_insert(new_k.0, new_k);
                    }
                }
            }
        }
        let live = &self.trackers;
        self.evictor.retain(|k| live.contains_key(k));
    }

    pub fn has_checkpoint_entries(&self) -> bool {
        !self.trackers.is_empty()
    }

    /// Zero-clone borrowed serializer for checkpoint streaming (`P1-6`).
    pub fn serialize_checkpoint_seq<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(self.trackers.len()))?;
        for ((th, def_k, subj, sh), v) in &self.trackers {
            seq.serialize_element(&((th, def_k.as_str(), subj.as_str(), sh), v))?;
        }
        seq.end()
    }

    pub fn to_checkpoint_vec(
        &self,
    ) -> Vec<(
        (
            u64,
            bounded_serde::BoundedString<MAX_RESTORED_KEY_STRING_BYTES>,
            bounded_serde::BoundedString<MAX_RESTORED_KEY_STRING_BYTES>,
            u64,
        ),
        SpoolRatioState,
    )> {
        self.trackers
            .iter()
            .map(|((th, def_k, subj, sh), v)| {
                (
                    (
                        *th,
                        bounded_serde::BoundedString(def_k.clone()),
                        bounded_serde::BoundedString(subj.clone()),
                        *sh,
                    ),
                    v.clone(),
                )
            })
            .collect()
    }

    pub fn restore_from_checkpoint(
        &mut self,
        items: Vec<(
            (
                u64,
                bounded_serde::BoundedString<MAX_RESTORED_KEY_STRING_BYTES>,
                bounded_serde::BoundedString<MAX_RESTORED_KEY_STRING_BYTES>,
                u64,
            ),
            SpoolRatioState,
        )>,
    ) {
        self.trackers.clear();
        self.evictor.clear();
        for ((th, def_k, subj, sh), v) in items {
            if self.trackers.len() >= self.max_keys {
                break;
            }
            let def_s = def_k.into_inner();
            let subj_s = subj.into_inner();
            if def_s.is_empty()
                || def_s.len() > MAX_RESTORED_KEY_STRING_BYTES
                || subj_s.is_empty()
                || subj_s.len() > MAX_RESTORED_KEY_STRING_BYTES
                || !v.is_valid()
            {
                continue;
            }
            let key = (th, def_s, subj_s, sh);
            if self.trackers.insert(key.clone(), v).is_none() {
                self.evictor.on_insert(th, key);
            }
        }
    }
}

// =============================================================================
// 7. Source / Host Absence Monitor
// =============================================================================

#[inline]
fn unset_i64_min() -> i64 {
    i64::MIN
}

#[inline]
fn is_unset_i64_min(v: &i64) -> bool {
    *v == i64::MIN
}

#[inline]
fn unset_i32_min() -> i32 {
    i32::MIN
}

#[inline]
fn is_unset_i32_min(v: &i32) -> bool {
    *v == i32::MIN
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpoolSourceHeartbeat {
    /// Live skew-validated last-seen UTC epoch second (`i64::MIN` until first live heartbeat).
    pub last_seen_utc_sec: i64,
    pub last_seen_day: i32,
    /// Separate historical (`learn_only`) training cursor (`P1-22`) so future-dated backfill
    /// samples NEVER advance the live `last_seen_utc_sec` clock or blind subsequent live heartbeats.
    #[serde(default = "unset_i64_min", skip_serializing_if = "is_unset_i64_min")]
    pub last_train_utc_sec: i64,
    #[serde(default = "unset_i32_min", skip_serializing_if = "is_unset_i32_min")]
    pub last_train_day: i32,
    pub active_days: u32,
    pub gap_samples: u32,
    pub ewma_gap_secs: f64,
    pub ewma_mad_secs: f64,
    pub max_normal_gap_secs: f64,
    pub alert_latched: bool,
    /// Fail-safe suppression horizon (`utc_sec`) set when heartbeat evidence was lossy (saturated
    /// Pareto frontier eviction or expired incomplete split segment), preventing false absence
    /// alerts from incomplete data while allowing genuine subsequent outages to fire (`P1-22`, `P2-12`).
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub suppress_absence_until_utc_sec: i64,
    /// Legacy upgrade fallback (`P2-12`): armed ONLY when a restored pre-`max_segment_event_ts_ms`
    /// pending split checkpoint (`max_segment_event_ts_ms == 0`) expires or evicts while the tenant
    /// watermark may lag behind the missing partition. On the first subsequent jump past the
    /// immediate suppression horizon, re-anchors suppression once to `reference_utc_sec + grace`
    /// before disarming. Never armed for modern splits carrying `max_segment_event_ts_ms > 0`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub suppress_pending_jump_reanchor: bool,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, PartialEq)]
pub struct SpoolAbsenceEvent {
    pub tenant_hash: u64,
    pub source_key: String,
    pub last_seen_utc_sec: i64,
    pub reference_utc_sec: i64,
    pub silent_secs: i64,
    pub expected_gap_secs: f64,
    pub grace_threshold_secs: f64,
    pub active_days: u32,
    pub surprise_bits: f64,
}

impl SpoolSourceHeartbeat {
    fn new_live(utc_sec: i64) -> Self {
        Self {
            last_seen_utc_sec: utc_sec,
            last_seen_day: utc_day_from_secs(utc_sec),
            last_train_utc_sec: i64::MIN,
            last_train_day: i32::MIN,
            active_days: 1,
            gap_samples: 0,
            ewma_gap_secs: 0.0,
            ewma_mad_secs: 0.0,
            max_normal_gap_secs: 0.0,
            alert_latched: false,
            suppress_absence_until_utc_sec: 0,
            suppress_pending_jump_reanchor: false,
        }
    }

    fn new_historical(utc_sec: i64) -> Self {
        Self {
            last_seen_utc_sec: i64::MIN,
            last_seen_day: i32::MIN,
            last_train_utc_sec: utc_sec,
            last_train_day: utc_day_from_secs(utc_sec),
            active_days: 1,
            gap_samples: 0,
            ewma_gap_secs: 0.0,
            ewma_mad_secs: 0.0,
            max_normal_gap_secs: 0.0,
            alert_latched: false,
            suppress_absence_until_utc_sec: 0,
            suppress_pending_jump_reanchor: false,
        }
    }

    pub fn is_valid(&self) -> bool {
        let has_live = self.last_seen_utc_sec != i64::MIN;
        let has_train = self.last_train_utc_sec != i64::MIN;
        if !has_live && !has_train {
            return false;
        }
        if has_live && !is_sane_utc_sec(self.last_seen_utc_sec) {
            return false;
        }
        if has_train && !is_sane_utc_sec(self.last_train_utc_sec) {
            return false;
        }
        if self.suppress_absence_until_utc_sec != 0
            && !is_sane_utc_sec(self.suppress_absence_until_utc_sec)
        {
            return false;
        }
        self.active_days <= MAX_SANE_ACTIVE_DAYS
            && is_finite_non_neg(self.ewma_gap_secs)
            && is_finite_non_neg(self.ewma_mad_secs)
            && is_finite_non_neg(self.max_normal_gap_secs)
    }

    fn is_warm(&self, min_days: u32, min_samples: u32) -> bool {
        self.active_days >= min_days && self.gap_samples >= min_samples
    }

    /// Authoritative last-seen clock for absence evaluation: once ANY live heartbeat is observed,
    /// strictly uses the live `last_seen_utc_sec`; before the first live heartbeat after historical
    /// training, falls back to `last_train_utc_sec`.
    #[inline]
    fn effective_last_seen_utc_sec(&self) -> Option<i64> {
        if self.last_seen_utc_sec != i64::MIN {
            Some(self.last_seen_utc_sec)
        } else if self.last_train_utc_sec != i64::MIN {
            Some(self.last_train_utc_sec)
        } else {
            None
        }
    }

    fn learned_grace_secs(&self, grace_mult: f64, min_grace: i64) -> f64 {
        let stat_grace = self.ewma_gap_secs * grace_mult + self.ewma_mad_secs * 6.0;
        let hist_grace = self.max_normal_gap_secs * 1.5;
        stat_grace
            .max(hist_grace)
            .max(min_grace.max(ABSENCE_MIN_GRACE_SECS) as f64)
    }

    fn update_gap_stats(&mut self, gap: f64, grace_mult: f64, min_grace: i64, ignore_latch: bool) {
        let was_outage = (!ignore_latch && self.alert_latched)
            || (self.gap_samples >= ABSENCE_MIN_GAP_SAMPLES
                && gap > self.learned_grace_secs(grace_mult, min_grace));
        if !was_outage {
            self.gap_samples = self.gap_samples.saturating_add(1);
            if self.gap_samples == 1 {
                self.ewma_gap_secs = gap;
                self.ewma_mad_secs = gap * 0.25;
                self.max_normal_gap_secs = gap;
            } else {
                let alpha = (1.0 / f64::from(self.gap_samples)).max(0.08);
                let dev = (gap - self.ewma_gap_secs).abs();
                self.ewma_gap_secs += alpha * (gap - self.ewma_gap_secs);
                self.ewma_mad_secs += alpha * (dev - self.ewma_mad_secs);
                if gap > self.max_normal_gap_secs {
                    self.max_normal_gap_secs = gap;
                }
            }
        }
    }

    /// Record a live skew-validated heartbeat, advancing the live `last_seen_utc_sec` clock and
    /// clearing any latched outage.
    fn record_live(&mut self, utc_sec: i64, grace_mult: f64, min_grace: i64) {
        let day = utc_day_from_secs(utc_sec);
        if self.last_seen_utc_sec == i64::MIN {
            // First live observation (e.g. after historical backfill): establish live clock
            // unconditionally so future-dated backfill can NEVER block live heartbeats (`P1-22`).
            if self.last_train_day == i32::MIN || day > self.last_train_day {
                self.active_days = self.active_days.saturating_add(1);
            }
            self.last_seen_utc_sec = utc_sec;
            self.last_seen_day = day;
            self.alert_latched = false;
            self.suppress_pending_jump_reanchor = false;
            return;
        }
        if utc_sec <= self.last_seen_utc_sec {
            return;
        }
        let gap = (utc_sec - self.last_seen_utc_sec) as f64;
        if day > self.last_seen_day {
            self.last_seen_day = day;
            self.active_days = self.active_days.saturating_add(1);
        }
        self.update_gap_stats(gap, grace_mult, min_grace, false);
        self.last_seen_utc_sec = utc_sec;
        self.alert_latched = false;
        self.suppress_pending_jump_reanchor = false;
    }

    /// Train historical reporting cadence from a `learn_only` backfill sample WITHOUT modifying
    /// the live `last_seen_utc_sec` clock (`P1-22`).
    fn record_historical(&mut self, utc_sec: i64, grace_mult: f64, min_grace: i64) {
        let day = utc_day_from_secs(utc_sec);
        if self.last_train_utc_sec == i64::MIN {
            if self.last_seen_day == i32::MIN || day != self.last_seen_day {
                self.active_days = self.active_days.saturating_add(1);
            }
            self.last_train_utc_sec = utc_sec;
            self.last_train_day = day;
            return;
        }
        if utc_sec <= self.last_train_utc_sec {
            return;
        }
        let gap = (utc_sec - self.last_train_utc_sec) as f64;
        if day > self.last_train_day {
            self.last_train_day = day;
            if self.last_seen_day == i32::MIN || day != self.last_seen_day {
                self.active_days = self.active_days.saturating_add(1);
            }
        }
        self.update_gap_stats(gap, grace_mult, min_grace, true);
        self.last_train_utc_sec = utc_sec;
    }
}

#[derive(Debug, Clone)]
pub struct SpoolAbsenceMonitor {
    max_sources: usize,
    min_active_days: u32,
    min_gap_samples: u32,
    grace_multiplier: f64,
    min_grace_secs: i64,
    sources: BTreeMap<(u64, String), SpoolSourceHeartbeat>,
    evictor: FairClockEvictor<(u64, String)>,
}

impl Default for SpoolAbsenceMonitor {
    fn default() -> Self {
        Self::new(
            MAX_SPOOL_ABSENCE_SOURCES,
            ABSENCE_MIN_WARMUP_DAYS,
            ABSENCE_MIN_GAP_SAMPLES,
            4.0,
            ABSENCE_MIN_GRACE_SECS,
        )
    }
}

impl SpoolAbsenceMonitor {
    pub fn new(
        max_sources: usize,
        min_active_days: u32,
        min_gap_samples: u32,
        grace_multiplier: f64,
        min_grace_secs: i64,
    ) -> Self {
        Self {
            max_sources: max_sources.max(1),
            min_active_days: min_active_days.max(1),
            min_gap_samples: min_gap_samples.max(2),
            grace_multiplier: if grace_multiplier.is_finite() && grace_multiplier >= 2.0 {
                grace_multiplier
            } else {
                4.0
            },
            min_grace_secs: min_grace_secs.max(60),
            sources: BTreeMap::new(),
            evictor: FairClockEvictor::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.sources.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sources.is_empty()
    }

    pub fn estimated_ram_bytes(&self) -> usize {
        self.sources.len() * 160
    }

    pub fn has_tenant(&self, t_hash: u64) -> bool {
        self.sources
            .range((t_hash, String::new())..=(t_hash, "\u{10FFFF}".to_string()))
            .next()
            .is_some()
    }

    pub fn record_heartbeat(&mut self, t_hash: u64, source_key: &str, utc_sec: i64) {
        let norm = source_key.trim().to_lowercase();
        if norm.is_empty() {
            return;
        }
        let key = (t_hash, norm);
        if let Some(st) = self.sources.get_mut(&key) {
            st.record_live(utc_sec, self.grace_multiplier, self.min_grace_secs);
            return;
        }
        let min_d = self.min_active_days;
        let min_s = self.min_gap_samples;
        while self.sources.len() >= self.max_sources {
            if self
                .evictor
                .evict_one(&mut self.sources, t_hash, self.max_sources, |st| {
                    st.is_warm(min_d, min_s)
                })
                .is_none()
            {
                break;
            }
        }
        self.sources
            .insert(key.clone(), SpoolSourceHeartbeat::new_live(utc_sec));
        self.evictor.on_insert(t_hash, key);
    }

    /// Train historical reporting cadence from a `learn_only` backfill sample WITHOUT advancing
    /// the live `last_seen_utc_sec` clock (`P1-22`).
    pub fn record_historical_cadence(&mut self, t_hash: u64, source_key: &str, utc_sec: i64) {
        let norm = source_key.trim().to_lowercase();
        if norm.is_empty() {
            return;
        }
        let key = (t_hash, norm);
        if let Some(st) = self.sources.get_mut(&key) {
            st.record_historical(utc_sec, self.grace_multiplier, self.min_grace_secs);
            return;
        }
        let min_d = self.min_active_days;
        let min_s = self.min_gap_samples;
        while self.sources.len() >= self.max_sources {
            if self
                .evictor
                .evict_one(&mut self.sources, t_hash, self.max_sources, |st| {
                    st.is_warm(min_d, min_s)
                })
                .is_none()
            {
                break;
            }
        }
        self.sources
            .insert(key.clone(), SpoolSourceHeartbeat::new_historical(utc_sec));
        self.evictor.on_insert(t_hash, key);
    }

    /// Fail-safe absence suppression for a single source whose live heartbeat frontier suffered
    /// lossy saturation up to `window_end_utc_sec`: suppresses absence for one full learned grace
    /// window past `window_end_utc_sec` without corrupting `last_seen_utc_sec` or gap stats (`P1-22`).
    pub fn suppress_source_for_lossy_window(
        &mut self,
        t_hash: u64,
        source_key: &str,
        window_end_utc_sec: i64,
    ) {
        if !is_sane_utc_sec(window_end_utc_sec) {
            return;
        }
        let norm = source_key.trim().to_lowercase();
        if norm.is_empty() {
            return;
        }
        if let Some(st) = self.sources.get_mut(&(t_hash, norm)) {
            let grace = st
                .learned_grace_secs(self.grace_multiplier, self.min_grace_secs)
                .ceil() as i64;
            let until = window_end_utc_sec.saturating_add(grace);
            if is_sane_utc_sec(until) {
                st.suppress_absence_until_utc_sec =
                    st.suppress_absence_until_utc_sec.max(until);
            }
        }
    }

    /// Fail-safe absence suppression for all tracked sources of a tenant when an incomplete split
    /// segment expires or is cap-evicted (`P2-12`).
    ///
    /// - Modern splits (`arm_legacy_reanchor = false`, carrying `split_segment_max_event_ts_ms > 0`):
    ///   sets `suppress_absence_until_utc_sec = max(existing, window_end_utc_sec + learned_grace)`
    ///   directly so staggered watermark advances and intervening earlier heartbeats never trigger
    ///   false absence while genuine silence past that horizon still fires cleanly.
    /// - Legacy restored pending splits lacking `max_segment_event_ts_ms` (`arm_legacy_reanchor = true`):
    ///   additionally arms one-shot `suppress_pending_jump_reanchor` so a direct watermark jump
    ///   occurring after expiry over an unknown segment horizon still fails safe against false absence.
    pub fn suppress_tenant_for_incomplete_window(
        &mut self,
        t_hash: u64,
        window_end_utc_sec: i64,
        arm_legacy_reanchor: bool,
    ) {
        let sane_end = is_sane_utc_sec(window_end_utc_sec);
        if !sane_end && !arm_legacy_reanchor {
            return;
        }
        for ((th, _), st) in self
            .sources
            .range_mut((t_hash, String::new())..=(t_hash, "\u{10FFFF}".to_string()))
        {
            debug_assert_eq!(*th, t_hash);
            if arm_legacy_reanchor {
                st.suppress_pending_jump_reanchor = true;
            }
            if sane_end {
                let grace = st
                    .learned_grace_secs(self.grace_multiplier, self.min_grace_secs)
                    .ceil() as i64;
                let until = window_end_utc_sec.saturating_add(grace);
                if is_sane_utc_sec(until) {
                    st.suppress_absence_until_utc_sec =
                        st.suppress_absence_until_utc_sec.max(until);
                }
            }
        }
    }

    /// Check for absent established sources, optionally scoped to `tenant_filter`, and ONLY latch
    /// `alert_latched = true` when `accept(tenant_hash, source_key)` returns `true` (so unresolved
    /// tenants or temporarily disabled `SourceAbsence` definitions NEVER prematurely silence future
    /// absence alerts, `P1-22`).
    pub fn check_absences_with_accept<F>(
        &mut self,
        tenant_filter: Option<u64>,
        reference_utc_sec: i64,
        mut accept: F,
    ) -> Vec<SpoolAbsenceEvent>
    where
        F: FnMut(u64, &str) -> bool,
    {
        let mut out = Vec::new();
        for ((t_hash, source_key), st) in &mut self.sources {
            if tenant_filter.is_some_and(|tf| tf != *t_hash) {
                continue;
            }
            if st.alert_latched || !st.is_warm(self.min_active_days, self.min_gap_samples) {
                continue;
            }
            if st.suppress_absence_until_utc_sec > 0
                && reference_utc_sec <= st.suppress_absence_until_utc_sec
            {
                continue;
            }
            let Some(last_seen) = st.effective_last_seen_utc_sec() else {
                continue;
            };
            let silent = reference_utc_sec.saturating_sub(last_seen);
            let grace = st.learned_grace_secs(self.grace_multiplier, self.min_grace_secs);
            if (silent as f64) >= grace {
                if st.suppress_pending_jump_reanchor {
                    // Legacy pre-`max_segment_event_ts_ms` pending split expired with unknown full
                    // segment horizon: re-anchor suppression once on the first post-expiry jump so
                    // an upgrade spanning an incomplete split never triggers false absence!
                    st.suppress_pending_jump_reanchor = false;
                    let until = reference_utc_sec.saturating_add(grace.ceil() as i64);
                    if is_sane_utc_sec(until) {
                        st.suppress_absence_until_utc_sec =
                            st.suppress_absence_until_utc_sec.max(until);
                    }
                    continue;
                }
                if !accept(*t_hash, source_key) {
                    continue;
                }
                let ratio = (silent as f64 / st.ewma_gap_secs.max(1.0)).max(1.0);
                let surprise = clamp_bits(6.0 + ratio.log2() * 1.75);
                st.alert_latched = true;
                out.push(SpoolAbsenceEvent {
                    tenant_hash: *t_hash,
                    source_key: source_key.clone(),
                    last_seen_utc_sec: last_seen,
                    reference_utc_sec,
                    silent_secs: silent,
                    expected_gap_secs: st.ewma_gap_secs,
                    grace_threshold_secs: grace,
                    active_days: st.active_days,
                    surprise_bits: surprise,
                });
            }
        }
        out
    }

    pub fn check_absences(&mut self, reference_utc_sec: i64) -> Vec<SpoolAbsenceEvent> {
        self.check_absences_with_accept(None, reference_utc_sec, |_, _| true)
    }

    pub fn erase_matching<F>(&mut self, mut predicate: F) -> usize
    where
        F: FnMut(u64, &str) -> bool,
    {
        let before = self.sources.len();
        self.sources
            .retain(|(th, src), _| !predicate(*th, src));
        let removed = before - self.sources.len();
        if removed > 0 {
            let live = &self.sources;
            self.evictor.retain(|k| live.contains_key(k));
        }
        removed
    }

    pub fn collect_source_hashes<F>(&self, out: &mut HashSet<u64>, mut hash_fn: F)
    where
        F: FnMut(&str) -> u64,
    {
        for (_, src) in self.sources.keys() {
            out.insert(hash_fn(src.as_str()));
        }
    }

    pub fn has_checkpoint_entries(&self) -> bool {
        !self.sources.is_empty()
    }

    /// Zero-clone borrowed serializer for checkpoint streaming (`P1-6`).
    pub fn serialize_checkpoint_seq<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(self.sources.len()))?;
        for ((th, src), v) in &self.sources {
            seq.serialize_element(&((th, src.as_str()), v))?;
        }
        seq.end()
    }

    pub fn to_checkpoint_vec(
        &self,
    ) -> Vec<(
        (
            u64,
            bounded_serde::BoundedString<MAX_RESTORED_KEY_STRING_BYTES>,
        ),
        SpoolSourceHeartbeat,
    )> {
        self.sources
            .iter()
            .map(|((th, src), v)| ((*th, bounded_serde::BoundedString(src.clone())), v.clone()))
            .collect()
    }

    pub fn restore_from_checkpoint(
        &mut self,
        items: Vec<(
            (
                u64,
                bounded_serde::BoundedString<MAX_RESTORED_KEY_STRING_BYTES>,
            ),
            SpoolSourceHeartbeat,
        )>,
    ) {
        self.sources.clear();
        self.evictor.clear();
        for ((th, src), v) in items {
            if self.sources.len() >= self.max_sources {
                break;
            }
            let src_s = src.into_inner().trim().to_lowercase();
            if src_s.is_empty()
                || src_s.len() > MAX_RESTORED_KEY_STRING_BYTES
                || !v.is_valid()
            {
                continue;
            }
            let key = (th, src_s);
            let replace = self
                .sources
                .get(&key)
                .is_none_or(|cur| v.last_seen_utc_sec > cur.last_seen_utc_sec);
            if replace && self.sources.insert(key.clone(), v).is_none() {
                self.evictor.on_insert(th, key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    const MON_BASE: i64 = 1_767_571_200;

    #[test]
    fn spool_temporal_stores_enforce_warmup_match_quiet_and_caps() {
        // 1. Global tenure cap + accumulation
        let mut tenure = SpoolGlobalSubjectTenureStore::new(3);
        for d in 0..10 {
            tenure.observe(1, 42, MON_BASE + d * SECS_PER_DAY);
        }
        assert_eq!(tenure.active_days(1, 42), 10);
        for i in 100u128..106 {
            tenure.observe(1, i, MON_BASE + 20 * SECS_PER_DAY + i as i64);
        }
        assert_eq!(tenure.len(), 3);

        // 2. Circadian histogram match vs quiet vs warmup
        let mut circ = SpoolCircadianStore::new(3);
        assert!(!circ.score(1, 10, 1, MON_BASE, 5.0).is_warm);
        for w in 0..3 {
            for wd in 0..5 {
                for hr in [9, 13, 16] {
                    circ.record(1, 10, 1, MON_BASE + (w * 7 + wd) * SECS_PER_DAY + hr * SECS_PER_HOUR);
                }
            }
        }
        assert!(!circ.score(1, 10, 1, MON_BASE + 21 * SECS_PER_DAY + 10 * SECS_PER_HOUR, 5.0).anomalous);
        assert!(circ.score(1, 10, 1, MON_BASE + 27 * SECS_PER_DAY + 3 * SECS_PER_HOUR, 5.0).anomalous);

        // 3. Dormant account store
        let mut dorm = SpoolDormantAccountStore::new(3, 30, 7);
        for d in 0..8 {
            assert!(!dorm.observe(1, 77, MON_BASE + d * SECS_PER_DAY, true).triggered);
        }
        assert!(!dorm.observe(1, 77, MON_BASE + 20 * SECS_PER_DAY, true).triggered);
        assert!(dorm.observe(1, 77, MON_BASE + 60 * SECS_PER_DAY, true).triggered);

        // 4. Rolling 7d/30d slow-and-low volume
        let mut roll = SpoolRollingVolumeStore::new(3);
        for d in 0..20 {
            let s = roll.record_and_score(1, 5, 5, 1, MON_BASE + d * SECS_PER_DAY, 10.0, 7, 100.0, 2.2, true);
            assert!(!s.anomalous);
        }
        let mut hit_roll = false;
        for d in 20..27 {
            let s = roll.record_and_score(1, 5, 5, 1, MON_BASE + d * SECS_PER_DAY, 35.0, 7, 100.0, 2.2, true);
            if s.anomalous {
                hit_roll = true;
            }
        }
        assert!(hit_roll);

        // 5. Beaconing ring buffer
        let mut beacon = SpoolBeaconStore::new(3);
        let mut hit_beacon = false;
        for i in 0..16 {
            let s = beacon.observe(1, 9, 999, MON_BASE + i * 60 + (i % 2), 14, true);
            if s.anomalous {
                hit_beacon = true;
            }
        }
        assert!(hit_beacon);

        // 6. Ratio baseline store
        let mut ratio = SpoolRatioBaselineStore::new(3);
        for d in 0..5 {
            assert!(!ratio.observe(1, "del_read", "alice", 1, MON_BASE + d * SECS_PER_DAY, 3600, 2.0, 100.0, 20.0, 1.0, 3.0, 0, 3, true).anomalous);
        }
        assert!(ratio.observe(1, "del_read", "alice", 1, MON_BASE + 6 * SECS_PER_DAY, 3600, 45.0, 100.0, 20.0, 1.0, 3.0, 0, 3, true).anomalous);

        // 7. Absence monitor
        let mut abs = SpoolAbsenceMonitor::new(3, 7, 20, 4.0, 15 * 60);
        let mut ts = MON_BASE;
        for _ in 0..(8 * 96) {
            abs.record_heartbeat(1, "fw-1", ts);
            ts += 900;
        }
        let last_hb = ts - 900;
        assert!(abs.check_absences(last_hb + 25 * 60).is_empty());
        assert_eq!(abs.check_absences(last_hb + 90 * 60).len(), 1);
    }

    #[test]
    fn fable_p0_1_ratio_store_never_bypasses_cap_under_rejected_event_flood() {
        let mut ratio = SpoolRatioBaselineStore::new(8);
        // Flood 500 unique backdated/quarantined (`allow_learn = false`) subjects into empty store.
        for i in 0..500 {
            let s = ratio.observe(
                1,
                "del_read",
                &format!("bad_subj_{i}"),
                1,
                MON_BASE + i * 10,
                3600,
                10.0,
                50.0,
                20.0,
                1.0,
                3.0,
                0,
                3,
                false,
            );
            assert!(!s.anomalous);
        }
        assert_eq!(ratio.len(), 0, "allow_learn=false must NEVER allocate new ratio trackers");

        // Now warm 8 normal subjects to capacity, then flood 500 more rejected subjects + 100 normal.
        for i in 0..8 {
            ratio.observe(1, "del_read", &format!("ok_{i}"), 1, MON_BASE + i * 60, 3600, 1.0, 50.0, 20.0, 1.0, 3.0, 0, 3, true);
        }
        assert_eq!(ratio.len(), 8);
        for i in 0..500 {
            ratio.observe(1, "del_read", &format!("quarantined_{i}"), 1, MON_BASE + 10_000 + i, 3600, 50.0, 50.0, 20.0, 1.0, 3.0, 0, 3, false);
            assert!(ratio.len() <= 8, "cap bypassed at i={i}: len={}", ratio.len());
        }
        for i in 0..100 {
            ratio.observe(1, "del_read", &format!("learn_{i}"), 1, MON_BASE + 20_000 + i, 3600, 1.0, 50.0, 20.0, 1.0, 3.0, 0, 3, true);
            assert!(ratio.len() <= 8, "cap bypassed during normal churn: len={}", ratio.len());
        }
    }

    #[test]
    fn fable_p1_5_saturated_churn_is_o1_and_multi_tenant_fair() {
        // Multi-tenant fairness: Tenant A holds 50 established subjects in a 100-cap store;
        // Tenant B floods 20,000 unique subjects -> Tenant A retains 100% of its 50 subjects!
        let mut store = SpoolGlobalSubjectTenureStore::new(100);
        for i in 0u128..50 {
            for d in 0..5 {
                store.observe(10, i, MON_BASE + d * SECS_PER_DAY);
            }
        }
        let start = Instant::now();
        for i in 0u128..20_000 {
            store.observe(20, i, MON_BASE + 10 * SECS_PER_DAY + i as i64);
        }
        let elapsed = start.elapsed();
        assert_eq!(store.len(), 100);
        for i in 0u128..50 {
            assert_eq!(
                store.active_days(10, i),
                5,
                "noisy tenant B evicted tenant A's subject {i} below fair share!"
            );
        }

        // Saturated cardinality churn benchmark at 4,096 capacity with 30,000 evicting inserts:
        // linear scan would do ~122M comparisons (seconds); O(1) CLOCK finishes in milliseconds.
        let mut big = SpoolGlobalSubjectTenureStore::new(4_096);
        let t0 = Instant::now();
        for i in 0u128..30_000 {
            big.observe(1, i, MON_BASE + i as i64);
        }
        let churn_ms = t0.elapsed().as_millis();
        assert_eq!(big.len(), 4_096);
        assert!(
            churn_ms < 5_000 && elapsed.as_millis() < 5_000,
            "saturated churn took too long: churn_ms={churn_ms}, fair_ms={}",
            elapsed.as_millis()
        );
    }

    #[test]
    fn fable_p1_7_corrupt_restored_checkpoint_entries_rejected_without_panic() {
        // 1. Corrupt beacon with len=200 (> 32) and head=99 (>= 32) MUST be skipped cleanly on restore,
        //    and even direct struct call to score_and_dedup MUST NOT panic!
        let bad_beacon = SpoolBeaconEntry {
            timestamps: [MON_BASE; BEACON_RING_LEN],
            head: 99,
            len: 200,
            last_seen_utc_sec: MON_BASE,
            first_seen_day: 20_000,
            last_seen_day: 20_000,
            distinct_days: 1,
            last_emitted_hour: i64::MIN,
        };
        assert!(!bad_beacon.is_valid());
        let mut bstore = SpoolBeaconStore::new(16);
        bstore.restore_from_checkpoint(vec![((1, 2, 3), bad_beacon.clone())]);
        assert!(bstore.is_empty(), "corrupt beacon entry must be rejected on restore");
        let mut direct_bad = bad_beacon;
        let _ = direct_bad.score_and_dedup(MON_BASE + 100, 14); // zero panic!

        // 2. Corrupt ratio tracker with window_secs=0 and NaN floats MUST be rejected on restore,
        //    and direct observe/score_readonly MUST NOT divide by zero!
        let bad_ratio = SpoolRatioState {
            window_secs: 0,
            cur_window_bucket: 1,
            cur_numerator: f64::NAN,
            cur_denominator: -5.0,
            hist_numerator: f64::INFINITY,
            hist_denominator: 100.0,
            ratio_ewma: 0.1,
            ratio_var: 0.01,
            observed_windows: 5,
            last_seen_day: 20_000,
            active_days: 10,
            last_seen_utc_sec: MON_BASE,
            last_emitted_bucket: i64::MIN,
        };
        assert!(!bad_ratio.is_valid());
        let mut rstore = SpoolRatioBaselineStore::new(16);
        rstore.restore_from_checkpoint(vec![((1, "s".into(), "u".into(), 1), bad_ratio.clone())]);
        assert!(rstore.is_empty(), "corrupt ratio entry must be rejected on restore");
        let mut direct_ratio = bad_ratio;
        let _ = direct_ratio.score_readonly(MON_BASE, 1.0, 20.0, 20.0, 1.0, 3.0, 10, 3);
        let _ = direct_ratio.observe(MON_BASE, 1.0, 20.0, 20.0, 1.0, 3.0, 10, 3, true);

        // 3. Corrupt circadian (out-of-range slot 250 / NaN mass) rejected cleanly.
        let mut cstore = SpoolCircadianStore::new(16);
        cstore.restore_from_checkpoint(vec![(
            (1, 2, 3),
            SpoolCircadianCheckpointEntry {
                sparse_slots: vec![(250, 1.0)],
                total_mass: 1.0,
                last_decay_day: 20_000,
                last_seen_utc_sec: MON_BASE,
                recent_64d_bitmap: 1,
                active_days: 20,
                total_observations: 30,
            },
        )]);
        assert!(cstore.is_empty());

        // 4. Corrupt rolling window (NaN value) rejected cleanly.
        let mut bad_roll = SpoolRollingWindow30d::new();
        bad_roll.values[0] = f64::NAN;
        let mut wstore = SpoolRollingVolumeStore::new(16);
        wstore.restore_from_checkpoint(vec![((1, 2, 3, 4), bad_roll)]);
        assert!(wstore.is_empty());
    }

    #[test]
    fn fable_p1_8_and_p1_10_spool_ratio_reset_and_disjoint_30d_baseline() {
        // P1-8: numerator-only window (50/0) followed by clean window (0/100) must NOT leak 50!
        let mut ratio = SpoolRatioState::new(3600);
        for d in 0..5 {
            assert!(!ratio.observe(MON_BASE + d * SECS_PER_DAY, 1.0, 100.0, 20.0, 1.0, 3.0, 0, 3, true).anomalous);
        }
        let w1 = ratio.observe(MON_BASE + 6 * SECS_PER_DAY, 50.0, 0.0, 20.0, 1.0, 3.0, 0, 3, true);
        assert_eq!(w1.numerator, 50.0);
        let w2 = ratio.observe(MON_BASE + 6 * SECS_PER_DAY + 3600, 0.0, 100.0, 20.0, 1.0, 3.0, 0, 3, true);
        assert_eq!(w2.numerator, 0.0, "numerator leaked across zero-denominator rollover");
        assert!(!w2.anomalous);

        // P1-10: 30-day rolling baseline uses strictly disjoint <= D-30 training days so a
        // sustained moderate 1.8x daily ramp (< 2.0x excursion freeze) never poisons expectation!
        let mut win = SpoolRollingWindow30d::new();
        for d in 0..38 {
            win.record(MON_BASE + d * SECS_PER_DAY, 10.0);
        }
        let mut triggered = false;
        for d in 38..67 {
            let ts = MON_BASE + d * SECS_PER_DAY;
            win.record(ts, 18.0);
            let s = win.score_and_dedup(ts, 30, 100.0, 1.6);
            if s.anomalous {
                triggered = true;
                assert!((s.expected_sum - 300.0).abs() < 1.0);
            }
        }
        assert!(triggered, "disjoint 30d baseline must catch sustained 1.8x slow-and-low increase");
    }

    #[test]
    fn fable_p0_3_rolling_volume_custom_metric_erased_by_subject_hash() {
        let mut roll = SpoolRollingVolumeStore::new(16);
        let tenant = 7u64;
        let alice_hash = 0xAA11_u128;
        let custom_metric_hash = 0xDEAD_BEEF_u128; // distinct composite hash!
        roll.record_and_score(tenant, alice_hash, custom_metric_hash, 1, MON_BASE, 500.0, 7, 100.0, 2.0, true);
        assert_eq!(roll.len(), 1);
        let mut erased = HashSet::new();
        erased.insert((tenant, alice_hash));
        assert_eq!(roll.erase_subjects(&erased), 1);
        assert!(roll.is_empty());
    }

    #[test]
    fn fable_p1_5_fair_clock_evictor_invariants_under_randomized_churn() {
        // 1. All-protected small-queue case (2..=8 protected entries per tenant): Pass 2 MUST
        //    evict strictly from the chosen noisy tenant's queue without ever stealing from the
        //    quiet tenant!
        let mut ev: FairClockEvictor<(u64, u64)> = FairClockEvictor::new();
        let mut map: BTreeMap<(u64, u64), bool> = BTreeMap::new();
        // Quiet tenant 1 has 2 protected keys.
        for k in 0..2u64 {
            map.insert((1, k), true);
            ev.on_insert(1, (1, k));
        }
        // Noisy tenant 2 has 4 protected keys (all protected, small queue 2..=8!).
        for k in 0..4u64 {
            map.insert((2, k), true);
            ev.on_insert(2, (2, k));
        }
        for next_k in 4..40u64 {
            let (vic, _) = ev.evict_one(&mut map, 2, 6, |&prot| prot).unwrap();
            assert_eq!(
                vic.0, 2,
                "all-protected small-queue Pass 2 must evict strictly from chosen noisy tenant 2, not steal tenant 1!"
            );
            map.insert((2, next_k), true);
            ev.on_insert(2, (2, next_k));
            ev.assert_invariants(&map);
        }
        assert!(map.contains_key(&(1, 0)) && map.contains_key(&(1, 1)));

        // 2. High-tenant churn (> 64 tenants emptying & returning): zero duplicate tenant_ring
        //    entries, 100% map<->queue correspondence!
        let mut ev2: FairClockEvictor<(u64, u64)> = FairClockEvictor::new();
        let mut map2: BTreeMap<(u64, u64), bool> = BTreeMap::new();
        let mut rng = 0x5EED_6148_u64;
        for step in 0..2_500u64 {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let tenant = (rng >> 32) % 110;
            let key = (tenant, step);
            let prot = (rng & 1) == 1;
            if map2.len() >= 128 {
                let _ = ev2.evict_one(&mut map2, tenant, 128, |&p| p);
            }
            if map2.insert(key, prot).is_none() {
                ev2.on_insert(tenant, key);
            }
            if step % 97 == 0 {
                let drop_t = (rng >> 16) % 110;
                map2.retain(|&(t, _), _| t != drop_t);
                ev2.retain(|&(t, _)| t != drop_t);
            }
            if step % 25 == 0 {
                ev2.assert_invariants(&map2);
            }
        }
        ev2.assert_invariants(&map2);
    }

    #[test]
    fn fable_p1_6_and_p2_7_bounded_string_and_complete_restore_invariants() {
        // P1-6: BoundedString<512> rejects strings > 512 bytes DURING deserialization.
        let huge_str = "x".repeat(600);
        let huge_json = serde_json::to_string(&huge_str).unwrap();
        let err = serde_json::from_str::<bounded_serde::BoundedString<512>>(&huge_json)
            .expect_err("oversized string must fail bounded serde");
        assert!(err.to_string().contains("exceeds maximum allowed length"));

        // P2-7 (1): Rolling window with impossible anchors (future, equal to last_seen_day, within
        // 7d/30d lag horizon, negative non-sentinel, or missing last_seen_day slot) rejected!
        let mut valid_roll = SpoolRollingWindow30d::new();
        for d in 0..35 {
            valid_roll.record(MON_BASE + d * SECS_PER_DAY, 100.0);
        }
        assert!(valid_roll.is_valid(), "normal trained rolling window must be valid");

        let mut eq_anchor_7d = valid_roll.clone();
        eq_anchor_7d.last_anchored_day = eq_anchor_7d.last_seen_day;
        assert!(!eq_anchor_7d.is_valid(), "last_anchored_day == last_seen_day must be rejected");

        let mut eq_anchor_30d = valid_roll.clone();
        eq_anchor_30d.last_anchored_day_30d = eq_anchor_30d.last_seen_day - 10;
        assert!(!eq_anchor_30d.is_valid(), "last_anchored_day_30d within 30d horizon must be rejected");

        let mut neg_anchor = valid_roll.clone();
        neg_anchor.last_anchored_day = -5;
        assert!(!neg_anchor.is_valid(), "negative non-sentinel anchor must be rejected");

        let mut missing_slot = valid_roll.clone();
        let last_idx = missing_slot.last_seen_day.rem_euclid(ROLLING_RING_SLOTS as i32) as usize;
        missing_slot.days[last_idx] = i32::MIN;
        assert!(!missing_slot.is_valid(), "missing last_seen_day slot must be rejected");

        let mut bad_slot_roll = SpoolRollingWindow30d::new();
        bad_slot_roll.last_seen_day = 20_000;
        bad_slot_roll.days[0] = 20_001; // impossible: slot day > last_seen_day & wrong mod slot!
        assert!(!bad_slot_roll.is_valid());

        // P1-22: Future-dated historical backfill on the SAME source NEVER advances live
        // `last_seen_utc_sec` or blocks subsequent live heartbeats!
        let mut abs = SpoolAbsenceMonitor::new(16, 7, 20, 4.0, 900);
        let mut t = MON_BASE;
        for _ in 0..(8 * 96) {
            abs.record_historical_cadence(1, "fw_same", t);
            t += 900;
        }
        let live_t1 = t;
        abs.record_heartbeat(1, "fw_same", live_t1);
        // Bogus future-dated learn_only backfill +10h on the SAME source `fw_same`:
        abs.record_historical_cadence(1, "fw_same", live_t1 + 10 * SECS_PER_HOUR);
        // Subsequent legitimate live heartbeat at live_t1 + 15m MUST still be accepted!
        let live_t2 = live_t1 + 900;
        abs.record_heartbeat(1, "fw_same", live_t2);
        let st_same = abs.sources.get(&(1, "fw_same".to_string())).unwrap();
        assert_eq!(st_same.last_seen_utc_sec, live_t2);
        // And 2 hours after live_t2, fw_same MUST fire absence (not blinded by +10h backfill)!
        let evs = abs.check_absences(live_t2 + 2 * SECS_PER_HOUR);
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].source_key, "fw_same");

        // P2-7 (2): Ratio state with cur_window_bucket inconsistent with last_seen_utc_sec rejected!
        let mut bad_ratio = SpoolRatioState::new(3600);
        bad_ratio.last_seen_utc_sec = MON_BASE;
        bad_ratio.last_seen_day = utc_day_from_secs(MON_BASE);
        bad_ratio.cur_window_bucket = MON_BASE.div_euclid(3600) + 999; // future-pinned bucket!
        assert!(!bad_ratio.is_valid());

        // P2-7 (3): Circadian restore rejects duplicate slot indices!
        let mut cstore = SpoolCircadianStore::new(16);
        let dup_circ = SpoolCircadianCheckpointEntry {
            sparse_slots: vec![(10, 5.0), (10, 5.0)],
            total_mass: 10.0,
            last_decay_day: utc_day_from_secs(MON_BASE),
            last_seen_utc_sec: MON_BASE,
            recent_64d_bitmap: 1,
            active_days: 5,
            total_observations: 10,
        };
        cstore.restore_from_checkpoint(vec![((1, 2, 3), dup_circ)]);
        assert!(cstore.is_empty(), "duplicate circadian slot indices must be rejected");

        // P2-7 (4): Beacon entry with corrupt/out-of-range populated timestamp rejected!
        let mut bad_beacon = SpoolBeaconEntry::new();
        bad_beacon.record(MON_BASE);
        bad_beacon.timestamps[0] = -999_999; // corrupt negative epoch timestamp!
        assert!(!bad_beacon.is_valid(), "corrupt populated beacon timestamp must be rejected");
    }

    #[test]
    fn fable_r5_p1_11_rolling_windows_returns_all_qualifying_horizons_and_persists_independent_latches() {
        let mut store = SpoolRollingVolumeStore::new(16);
        let windows = [(7u32, 100.0, 2.5), (30u32, 100.0, 2.5)];
        // Warm 62 days of steady 100 bytes/day so BOTH 7d (~700) and 30d (~3_000) baselines are warmed.
        for d in 0..62i64 {
            let hits = store.record_and_score_windows(
                1,
                10,
                20,
                30,
                MON_BASE + d * SECS_PER_DAY,
                100.0,
                &windows,
                true,
            );
            assert!(hits.is_empty(), "steady warmup day {d} must not trigger");
        }
        // Day 62: massive surge (25_000) breaks BOTH 7d AND 30d thresholds simultaneously!
        let day62 = MON_BASE + 62 * SECS_PER_DAY;
        let hits = store.record_and_score_windows(1, 10, 20, 30, day62, 25_000.0, &windows, true);
        let horizons: Vec<u32> = hits.iter().map(|h| h.window_days).collect();
        assert_eq!(
            horizons,
            vec![7, 30],
            "BOTH qualifying 7d and 30d horizons MUST be returned (never drop weaker horizon after latching)"
        );

        // Same-day repeat observation MUST be suppressed for BOTH horizons independently — even after checkpoint roundtrip!
        let exported = store.to_checkpoint_vec();
        let mut restored = SpoolRollingVolumeStore::new(16);
        restored.restore_from_checkpoint(exported);
        let dup_hits = restored.record_and_score_windows(
            1,
            10,
            20,
            30,
            day62 + 3600,
            5_000.0,
            &windows,
            true,
        );
        assert!(
            dup_hits.is_empty(),
            "checkpoint-restored independent 7d & 30d latches must suppress same-day duplicate hits: {dup_hits:?}"
        );

        // P1-11 Round-6: `record_learn_only` MUST NOT consume 7d or 30d emission latches!
        // Warm 62 days -> learn-only surge on Day 62 -> checkpoint save/restore -> live event later
        // on the SAME Day 62 -> BOTH 7d and 30d MUST emit cleanly!
        let mut lo_store = SpoolRollingVolumeStore::new(16);
        for d in 0..62i64 {
            lo_store.record_learn_only(1, 11, 21, 31, MON_BASE + d * SECS_PER_DAY, 100.0);
        }
        lo_store.record_learn_only(1, 11, 21, 31, day62, 25_000.0);
        let lo_exported = lo_store.to_checkpoint_vec();
        let mut lo_restored = SpoolRollingVolumeStore::new(16);
        lo_restored.restore_from_checkpoint(lo_exported);
        let live_hits = lo_restored.record_and_score_windows(
            1,
            11,
            21,
            31,
            day62 + 3600,
            100.0,
            &windows,
            true,
        );
        let live_horizons: Vec<u32> = live_hits.iter().map(|h| h.window_days).collect();
        assert_eq!(
            live_horizons,
            vec![7, 30],
            "learn-only surge MUST NOT consume 7d or 30d emission latches on the same UTC day"
        );
    }
}
