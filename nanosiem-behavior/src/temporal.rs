// SPDX-License-Identifier: AGPL-3.0-or-later

//! Temporal & Behavioral Baseline Dimensions (`NAN-6148`, NanoSIEM `v2.7.4`).
//!
//! Pure-Rust, zero-ML-dependency, 20 TB/day-safe bounded state machines for:
//! 1. **Global Subject Tenure** ([`GlobalSubjectTenureTracker`]): tracks subject tenure
//!    globally across all packs/detectors so established users aren't treated as cold-start
//!    on every newly enabled pack while brand-new subjects still honor warm-up.
//! 2. **Circadian Profiles** ([`CircadianProfile`], [`CircadianProfileStore`]): 168-slot
//!    UTC hour-of-week decayed histogram per subject with DST-safe `±1h` smoothing and
//!    24x7/cron high-entropy exemption.
//! 3. **Dormant Account Reactivation** ([`DormantAccountTracker`]): compact
//!    `last_seen_utc_sec` per subject, firing when an established subject returns after
//!    `>= 30` idle days (configurable floor `>= 30d`).
//! 4. **Rolling 7-Day and 30-Day Windows** ([`RollingWindow30d`], [`RollingWindowStore`]):
//!    compact 30-slot daily ring buffers (`O(1)` per key) catching slow-and-low cumulative
//!    exfiltration that stays below daily spike floors.
//! 5. **Beaconing** ([`BeaconTracker`], [`BeaconStore`]): bounded recent inter-arrival
//!    interval ring buffer (`32` timestamps per `(subject, target)`) scoring coefficient of
//!    variation (CV) and IQR jitter regularity to catch periodic C2 while ignoring bursty
//!    human traffic and learned chronic healthchecks.
//! 6. **Ratio Mode** ([`RatioBaselineTracker`], [`RatioBaselineStore`]): paired
//!    numerator/denominator counters (e.g., `deletes:reads`, `failed:total`, `egress:ingress`)
//!    with Laplace smoothing and minimum denominator warm-up.
//! 7. **Absence Alerts** ([`AbsenceMonitor`]): learned reporting cadence per log source /
//!    host / heartbeat key, alerting when an established source goes silent past its learned
//!    grace interval (driven strictly by true UTC event/stream watermarks, never `Utc::now()`).
//! 8. **Cross-Source Correlation** ([`CrossSourceCorrelator`], [`CrossSourceEvidence`]):
//!    multi-source temporal progression tracker (`Okta -> M365 -> AWS`, etc.) producing
//!    glass-box evidence with every contributing source, plane, and UTC timestamp.
//!
//! # Invariants Across All Dimensions
//! - **Warm-up required**: New subjects / fresh installs NEVER flood analysts.
//! - **Strictly bounded memory & CPU**: Explicit entity caps with deterministic LRU eviction.
//! - **True UTC event time only**: Zero wall-clock `Utc::now()` calls in any state machine.
//! - **Zero `NaN` / `Inf`**: All floating-point scores are finite and clamped to `[0.0, 40.0]`.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::hash::{Hash, Hasher};

use chrono::{DateTime, Datelike, TimeZone, Timelike, Utc};
use serde::{Deserialize, Serialize};

use super::MAX_SURPRISE_BITS;

// =============================================================================
// Shared UTC Time & Numeric Helpers
// =============================================================================

/// Seconds in one UTC day (`86_400`).
pub const SECS_PER_DAY: i64 = 86_400;
/// Seconds in one UTC hour (`3_600`).
pub const SECS_PER_HOUR: i64 = 3_600;
/// Number of hour-of-week slots (`7 * 24 = 168`).
pub const HOURS_PER_WEEK: usize = 168;

/// Convert UTC epoch seconds to UTC day number (`floor(ts / 86_400)`).
#[inline]
pub fn utc_day_from_secs(utc_sec: i64) -> i32 {
    utc_sec.div_euclid(SECS_PER_DAY).clamp(i32::MIN as i64, i32::MAX as i64) as i32
}

/// Convert UTC epoch seconds to UTC hour-of-week slot `0..168` (`Mon 00:00 = 0`, `Sun 23:00 = 167`).
#[inline]
pub fn utc_hour_of_week_from_secs(utc_sec: i64) -> usize {
    if let Some(dt) = Utc.timestamp_opt(utc_sec, 0).single() {
        let wd = dt.weekday().num_days_from_monday() as usize;
        let hr = dt.hour() as usize;
        (wd * 24 + hr) % HOURS_PER_WEEK
    } else {
        // 1970-01-01 was Thursday (index 3 from Monday -> +72 hours).
        let hour = utc_sec.div_euclid(SECS_PER_HOUR);
        (hour + 72).rem_euclid(HOURS_PER_WEEK as i64) as usize
    }
}

#[inline]
fn clamp_surprise(bits: f64) -> f64 {
    if bits.is_finite() {
        bits.clamp(0.0, MAX_SURPRISE_BITS)
    } else {
        0.0
    }
}

#[inline]
fn norm_key(s: &str) -> String {
    s.trim().to_ascii_lowercase()
}

// =============================================================================
// Dimension 1: Global Subject Tenure (`tenure_scope: global_subject`)
// =============================================================================

/// Default maximum subjects held by [`GlobalSubjectTenureTracker`].
/// `65_536 × ~64 B ≈ 4.2 MiB` worst-case RAM.
pub const MAX_GLOBAL_TENURE_SUBJECTS: usize = 65_536;

/// Default minimum active days before a subject is considered established globally.
pub const DEFAULT_GLOBAL_TENURE_WARMUP_DAYS: u32 = 3;

/// Compact per-subject tenure record shared across all detectors and baseline packs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalSubjectTenure {
    pub first_seen_utc_sec: i64,
    pub last_seen_utc_sec: i64,
    pub last_seen_day: i32,
    /// Rolling 64-day UTC activity bitmap anchored at `last_seen_day` (bit 0 = `last_seen_day`).
    pub recent_64d_bitmap: u64,
    /// Lifetime distinct active UTC days observed across ALL packs and detectors.
    pub total_active_days: u32,
    /// Number of distinct detector/pack identifiers that have observed this subject (capped at `u16::MAX`).
    pub total_observations: u64,
}

impl GlobalSubjectTenure {
    fn new(utc_sec: i64) -> Self {
        let day = utc_day_from_secs(utc_sec);
        Self {
            first_seen_utc_sec: utc_sec,
            last_seen_utc_sec: utc_sec,
            last_seen_day: day,
            recent_64d_bitmap: 1u64,
            total_active_days: 1,
            total_observations: 1,
        }
    }

    /// Record an observation at true UTC event timestamp `utc_sec`.
    /// Out-of-order late events within the 64-day bitmap are folded cleanly without resetting tenure.
    pub fn record(&mut self, utc_sec: i64) {
        self.total_observations = self.total_observations.saturating_add(1);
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

    /// Active days within the rolling 64-day window.
    #[inline]
    pub fn recent_active_days(&self) -> u32 {
        self.recent_64d_bitmap.count_ones()
    }

    /// Effective tenure active days (lifetime distinct UTC days, always `>= recent_active_days`).
    #[inline]
    pub fn effective_active_days(&self) -> u32 {
        self.total_active_days.max(self.recent_active_days())
    }
}

/// Bounded tenant-scoped tracker maintaining global subject tenure across all detectors/packs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GlobalSubjectTenureTracker {
    max_subjects: usize,
    entries: BTreeMap<(String, String), GlobalSubjectTenure>,
}

impl Default for GlobalSubjectTenureTracker {
    fn default() -> Self {
        Self::new(MAX_GLOBAL_TENURE_SUBJECTS)
    }
}

impl GlobalSubjectTenureTracker {
    pub fn new(max_subjects: usize) -> Self {
        Self {
            max_subjects: max_subjects.max(1),
            entries: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.max_subjects
    }

    /// Observe `(tenant, subject)` at true UTC event time `utc_sec` from ANY detector or pack.
    pub fn observe(&mut self, tenant_id: &str, subject: &str, utc_sec: i64) -> GlobalSubjectTenure {
        let key = (norm_key(tenant_id), norm_key(subject));
        if let Some(existing) = self.entries.get_mut(&key) {
            existing.record(utc_sec);
            return *existing;
        }
        if self.entries.len() >= self.max_subjects {
            if let Some(victim) = self
                .entries
                .iter()
                .min_by_key(|(_, v)| (v.last_seen_utc_sec, v.total_active_days))
                .map(|(k, _)| k.clone())
            {
                self.entries.remove(&victim);
            }
        }
        let rec = GlobalSubjectTenure::new(utc_sec);
        self.entries.insert(key, rec);
        rec
    }

    /// Look up global active days across all detectors/packs for `(tenant, subject)`.
    pub fn active_days(&self, tenant_id: &str, subject: &str) -> u32 {
        let key = (norm_key(tenant_id), norm_key(subject));
        self.entries
            .get(&key)
            .map(GlobalSubjectTenure::effective_active_days)
            .unwrap_or(0)
    }

    /// Returns `true` iff `(tenant, subject)` meets `min_active_days` warm-up globally.
    pub fn is_warm(&self, tenant_id: &str, subject: &str, min_active_days: u32) -> bool {
        self.active_days(tenant_id, subject) >= min_active_days
    }

    /// Resolve effective tenure days when evaluating a detector:
    /// - If `use_global_scope` is `true` (`tenure_scope: global_subject`), returns
    ///   `detector_active_days.max(global_active_days)` so an established subject is not
    ///   treated as cold-start on a brand-new pack, while a brand-new subject (global = 0/1)
    ///   still respects warm-up.
    /// - Otherwise returns `detector_active_days`.
    pub fn resolve_tenure_days(
        &self,
        tenant_id: &str,
        subject: &str,
        detector_active_days: u32,
        use_global_scope: bool,
    ) -> u32 {
        if use_global_scope {
            detector_active_days.max(self.active_days(tenant_id, subject))
        } else {
            detector_active_days
        }
    }

    /// Full record lookup (e.g., for diagnostics / checkpoint inspection).
    pub fn get(&self, tenant_id: &str, subject: &str) -> Option<&GlobalSubjectTenure> {
        self.entries.get(&(norm_key(tenant_id), norm_key(subject)))
    }

    /// GDPR Art. 17 subject erasure.
    pub fn remove_subject(&mut self, tenant_id: &str, subject: &str) -> bool {
        self.entries
            .remove(&(norm_key(tenant_id), norm_key(subject)))
            .is_some()
    }
}

// =============================================================================
// Dimension 2: Circadian Profiles (168-Slot UTC Hour-of-Week Decayed Histogram)
// =============================================================================

/// Default maximum circadian subject profiles held in RAM.
/// `16_384 × ~700 B ≈ 11.5 MiB` worst-case RAM.
pub const MAX_CIRCADIAN_PROFILES: usize = 16_384;
/// Exponential half-life (days) applied lazily to the 168-slot circadian histogram.
pub const CIRCADIAN_HALF_LIFE_DAYS: f64 = 28.0;
/// Warm-up minimum distinct active UTC days before circadian scoring can emit.
pub const CIRCADIAN_MIN_ACTIVE_DAYS: u32 = 14;
/// Warm-up minimum total observations before circadian scoring can emit.
pub const CIRCADIAN_MIN_OBSERVATIONS: u32 = 20;
/// Subjects active across `>= 105` of 168 slots (~62.5% of the week: 24x7 automation / cron /
/// follow-the-sun SRE) are exempt from off-hours anomalies.
pub const CIRCADIAN_ALWAYS_ON_EXEMPT_SLOTS: u32 = 105;

/// Outcome of scoring an event against a subject's 168-slot UTC circadian histogram.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CircadianScore {
    pub hour_of_week: usize,
    pub is_warm: bool,
    pub always_on_exempt: bool,
    pub anomalous: bool,
    /// Decayed probability density in `[0.0, 1.0]` for this slot (with DST-safe `±1h` smoothing).
    pub slot_probability: f64,
    /// Peak decayed slot probability across the 168-hour week.
    pub peak_probability: f64,
    /// Information-theoretic surprise in bits (`[0.0, 40.0]`).
    pub surprise_bits: f64,
    pub active_days: u32,
    pub total_observations: u32,
}

/// Compact 168-slot UTC hour-of-week decayed histogram (`672 B` slots + metadata).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CircadianProfile {
    /// Decayed observation mass per UTC hour-of-week (`0..168`).
    slots: Vec<f32>,
    total_mass: f32,
    last_decay_day: i32,
    last_seen_utc_sec: i64,
    recent_64d_bitmap: u64,
    active_days: u32,
    total_observations: u32,
}

impl Default for CircadianProfile {
    fn default() -> Self {
        Self::new()
    }
}

impl CircadianProfile {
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
        let elapsed_days = (current_day as i64 - self.last_decay_day as i64) as f64;
        let factor = 0.5f64.powf(elapsed_days / CIRCADIAN_HALF_LIFE_DAYS) as f32;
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

    /// Number of slots holding non-trivial decayed mass (`>= 0.25` of uniform density).
    pub fn populated_slots(&self) -> u32 {
        if self.total_mass <= 0.0 {
            return 0;
        }
        let floor = (self.total_mass / HOURS_PER_WEEK as f32) * 0.25;
        self.slots.iter().filter(|&&v| v >= floor).count() as u32
    }

    pub fn active_days(&self) -> u32 {
        self.active_days
    }

    pub fn total_observations(&self) -> u32 {
        self.total_observations
    }

    pub fn last_seen_utc_sec(&self) -> i64 {
        self.last_seen_utc_sec
    }

    /// Score an event at true UTC time `utc_sec` BEFORE mutating the histogram.
    /// Uses DST-safe `±1h` circular neighbor smoothing (`0.5 * s[h] + 0.25 * (s[h-1] + s[h+1])`)
    /// so seasonal clock shifts never cause false off-hours alarms.
    pub fn score(&self, utc_sec: i64, min_surprise_bits: f64) -> CircadianScore {
        let how = utc_hour_of_week_from_secs(utc_sec);
        let is_warm = self.active_days >= CIRCADIAN_MIN_ACTIVE_DAYS
            && self.total_observations >= CIRCADIAN_MIN_OBSERVATIONS
            && self.total_mass > 1.0;

        if !is_warm {
            return CircadianScore {
                hour_of_week: how,
                is_warm: false,
                always_on_exempt: false,
                anomalous: false,
                slot_probability: 0.0,
                peak_probability: 0.0,
                surprise_bits: 0.0,
                active_days: self.active_days,
                total_observations: self.total_observations,
            };
        }

        let populated = self.populated_slots();
        if populated >= CIRCADIAN_ALWAYS_ON_EXEMPT_SLOTS {
            return CircadianScore {
                hour_of_week: how,
                is_warm: true,
                always_on_exempt: true,
                anomalous: false,
                slot_probability: 1.0 / HOURS_PER_WEEK as f64,
                peak_probability: 1.0 / HOURS_PER_WEEK as f64,
                surprise_bits: 0.0,
                active_days: self.active_days,
                total_observations: self.total_observations,
            };
        }

        let prev = (how + HOURS_PER_WEEK - 1) % HOURS_PER_WEEK;
        let next = (how + 1) % HOURS_PER_WEEK;
        let smoothed_mass = 0.5 * f64::from(self.slots[how])
            + 0.25 * f64::from(self.slots[prev])
            + 0.25 * f64::from(self.slots[next]);
        let peak_mass = self
            .slots
            .iter()
            .copied()
            .fold(0.0f32, f32::max) as f64;

        // Laplace-smoothed probability over 168 hour-of-week slots (Dirichlet prior alpha = 0.02).
        let alpha = 0.02;
        let denom = f64::from(self.total_mass) + alpha * HOURS_PER_WEEK as f64;
        let slot_prob = ((smoothed_mass + alpha) / denom).clamp(1e-9, 1.0);
        let peak_prob = ((peak_mass + alpha) / denom).clamp(1e-9, 1.0);

        // Relative surprise compares this slot against the subject's habitual active density
        // (`total_mass / populated_slots`), so normal working hours yield ~0 bits while genuinely
        // dark off-hours slots yield 6-11+ bits!
        let active_avg_prob = ((f64::from(self.total_mass) / populated.max(1) as f64 + alpha)
            / denom)
            .clamp(1e-9, 1.0);
        let ratio = (slot_prob / active_avg_prob).clamp(1e-9, 1.0);
        let surprise = clamp_surprise(-ratio.log2());
        let thresh = if min_surprise_bits.is_finite() && min_surprise_bits > 0.0 {
            min_surprise_bits
        } else {
            5.0
        };
        let anomalous = surprise >= thresh && smoothed_mass < 0.15 * peak_mass.max(1.0);

        CircadianScore {
            hour_of_week: how,
            is_warm: true,
            always_on_exempt: false,
            anomalous,
            slot_probability: slot_prob,
            peak_probability: peak_prob,
            surprise_bits: surprise,
            active_days: self.active_days,
            total_observations: self.total_observations,
        }
    }

    /// Record an observation at true UTC time `utc_sec` into the decayed 168-slot histogram.
    pub fn record(&mut self, utc_sec: i64) {
        let day = utc_day_from_secs(utc_sec);
        self.apply_lazy_decay(day);

        let how = utc_hour_of_week_from_secs(utc_sec);
        if self.slots.len() != HOURS_PER_WEEK {
            self.slots.resize(HOURS_PER_WEEK, 0.0);
        }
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

/// Bounded LRU store of 168-slot circadian histograms keyed by `(tenant_id, subject)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CircadianProfileStore {
    max_subjects: usize,
    profiles: BTreeMap<(String, String), CircadianProfile>,
}

impl Default for CircadianProfileStore {
    fn default() -> Self {
        Self::new(MAX_CIRCADIAN_PROFILES)
    }
}

impl CircadianProfileStore {
    pub fn new(max_subjects: usize) -> Self {
        Self {
            max_subjects: max_subjects.max(1),
            profiles: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.profiles.len()
    }

    pub fn is_empty(&self) -> bool {
        self.profiles.is_empty()
    }

    /// Score BEFORE learn, then optionally record into the subject's circadian profile.
    pub fn score_and_record(
        &mut self,
        tenant_id: &str,
        subject: &str,
        utc_sec: i64,
        min_surprise_bits: f64,
        allow_learn: bool,
    ) -> CircadianScore {
        let key = (norm_key(tenant_id), norm_key(subject));
        let score = self
            .profiles
            .get(&key)
            .map(|p| p.score(utc_sec, min_surprise_bits))
            .unwrap_or_else(|| CircadianProfile::new().score(utc_sec, min_surprise_bits));

        if allow_learn {
            if !self.profiles.contains_key(&key) && self.profiles.len() >= self.max_subjects {
                if let Some(victim) = self
                    .profiles
                    .iter()
                    .min_by_key(|(_, p)| (p.last_seen_utc_sec, p.active_days))
                    .map(|(k, _)| k.clone())
                {
                    self.profiles.remove(&victim);
                }
            }
            self.profiles.entry(key).or_default().record(utc_sec);
        }
        score
    }

    pub fn remove_subject(&mut self, tenant_id: &str, subject: &str) -> bool {
        self.profiles
            .remove(&(norm_key(tenant_id), norm_key(subject)))
            .is_some()
    }
}

// =============================================================================
// Dimension 3: Dormant Account Reactivation
// =============================================================================

/// Default maximum tracked subjects for [`DormantAccountTracker`].
/// `65_536 × ~32 B ≈ 2.1 MiB` worst-case RAM.
pub const MAX_DORMANT_TRACKER_SUBJECTS: usize = 65_536;
/// Enforced minimum idle threshold in days (never below 30 days).
pub const MIN_DORMANT_IDLE_DAYS: u32 = 30;
/// Warm-up minimum prior distinct active days required before a subject can trigger
/// dormant account reactivation (prevents fresh installs & ephemeral accounts from firing).
pub const DEFAULT_DORMANT_MIN_PRIOR_ACTIVE_DAYS: u32 = 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DormantSubjectState {
    pub last_seen_utc_sec: i64,
    pub last_seen_day: i32,
    pub prior_active_days: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DormantReactivationOutcome {
    pub is_warm: bool,
    pub triggered: bool,
    pub idle_days: f64,
    pub prior_active_days: u32,
    pub previous_last_seen_utc_sec: Option<i64>,
    pub surprise_bits: f64,
}

/// Compact `last_seen_utc_sec` tracker for dormant account reactivation (`>= 30` idle days).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DormantAccountTracker {
    max_subjects: usize,
    dormant_threshold_days: u32,
    min_prior_active_days: u32,
    entries: BTreeMap<(String, String), DormantSubjectState>,
}

impl Default for DormantAccountTracker {
    fn default() -> Self {
        Self::new(
            MAX_DORMANT_TRACKER_SUBJECTS,
            MIN_DORMANT_IDLE_DAYS,
            DEFAULT_DORMANT_MIN_PRIOR_ACTIVE_DAYS,
        )
    }
}

impl DormantAccountTracker {
    /// Construct a bounded dormant-account tracker.
    /// `dormant_threshold_days` is clamped to `>= 30` days (`MIN_DORMANT_IDLE_DAYS`).
    pub fn new(max_subjects: usize, dormant_threshold_days: u32, min_prior_active_days: u32) -> Self {
        Self {
            max_subjects: max_subjects.max(1),
            dormant_threshold_days: dormant_threshold_days.max(MIN_DORMANT_IDLE_DAYS),
            min_prior_active_days: min_prior_active_days.max(1),
            entries: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn dormant_threshold_days(&self) -> u32 {
        self.dormant_threshold_days
    }

    /// Observe activity for `(tenant_id, subject)` at true UTC timestamp `utc_sec`.
    /// Evaluates dormancy BEFORE updating `last_seen_utc_sec`, and ignores out-of-order
    /// older historical events (`utc_sec <= state.last_seen_utc_sec`).
    pub fn observe(
        &mut self,
        tenant_id: &str,
        subject: &str,
        utc_sec: i64,
    ) -> DormantReactivationOutcome {
        let key = (norm_key(tenant_id), norm_key(subject));
        let day = utc_day_from_secs(utc_sec);

        if let Some(st) = self.entries.get_mut(&key) {
            let prev_ts = st.last_seen_utc_sec;
            let prior_days = st.prior_active_days;
            let is_warm = prior_days >= self.min_prior_active_days;
            let idle_secs = utc_sec.saturating_sub(prev_ts);
            let idle_days = (idle_secs.max(0) as f64) / (SECS_PER_DAY as f64);
            let threshold_secs = i64::from(self.dormant_threshold_days) * SECS_PER_DAY;
            let triggered = is_warm && idle_secs >= threshold_secs;
            let surprise = if triggered {
                // Smooth monotonic surprise scaling from ~8.5 bits at 30d up to ~14 bits at 1y+.
                clamp_surprise(7.5 + (idle_days / 15.0).max(1.0).log2() * 1.4)
            } else {
                0.0
            };

            if utc_sec > st.last_seen_utc_sec {
                st.last_seen_utc_sec = utc_sec;
            }
            if day > st.last_seen_day {
                st.last_seen_day = day;
                st.prior_active_days = st.prior_active_days.saturating_add(1);
            }

            return DormantReactivationOutcome {
                is_warm,
                triggered,
                idle_days,
                prior_active_days: prior_days,
                previous_last_seen_utc_sec: Some(prev_ts),
                surprise_bits: surprise,
            };
        }

        if self.entries.len() >= self.max_subjects {
            // Prefer evicting non-warm subjects first, then oldest `last_seen_utc_sec`.
            if let Some(victim) = self
                .entries
                .iter()
                .min_by_key(|(_, v)| {
                    (
                        v.prior_active_days >= self.min_prior_active_days,
                        v.last_seen_utc_sec,
                    )
                })
                .map(|(k, _)| k.clone())
            {
                self.entries.remove(&victim);
            }
        }
        self.entries.insert(
            key,
            DormantSubjectState {
                last_seen_utc_sec: utc_sec,
                last_seen_day: day,
                prior_active_days: 1,
            },
        );

        DormantReactivationOutcome {
            is_warm: false,
            triggered: false,
            idle_days: 0.0,
            prior_active_days: 0,
            previous_last_seen_utc_sec: None,
            surprise_bits: 0.0,
        }
    }

    pub fn remove_subject(&mut self, tenant_id: &str, subject: &str) -> bool {
        self.entries
            .remove(&(norm_key(tenant_id), norm_key(subject)))
            .is_some()
    }
}

// =============================================================================
// Dimension 4: Rolling 7-Day and 30-Day Windows (Slow-and-Low Volume Anomalies)
// =============================================================================

/// Number of daily slots retained in [`RollingWindow30d`] (`30` days).
pub const ROLLING_WINDOW_SLOTS: usize = 30;
/// Internal daily ring buffer capacity (`32` days) so finalized days `<= current_day - 30`
/// are always retained long enough to flush into the disjoint 30-day lagged baseline before
/// slot reuse!
pub const ROLLING_RING_SLOTS: usize = 32;
/// Default maximum entities held in [`RollingWindowStore`].
/// `32_768 × ~560 B ≈ 18.3 MiB` worst-case RAM.
pub const MAX_ROLLING_WINDOW_KEYS: usize = 32_768;
/// Warm-up minimum distinct active days for rolling 7-day scoring.
pub const ROLLING_7D_MIN_WARMUP_DAYS: u32 = 14;
/// Warm-up minimum distinct active days for rolling 30-day scoring.
pub const ROLLING_30D_MIN_WARMUP_DAYS: u32 = 30;

/// Compact 32-slot daily ring buffer (`O(1)` memory per entity) with **window-specific disjoint
/// lagged daily baselines** (`7d` lag for 7-day scoring, `30d` lag for 30-day scoring) so neither
/// 7-day nor 30-day slow-and-low ramps can train on their own observation window!
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RollingWindow30d {
    /// Parallel arrays of `(utc_day, cumulative_value)` for `32` ring slots.
    days: [i32; ROLLING_RING_SLOTS],
    values: [f64; ROLLING_RING_SLOTS],
    last_seen_day: i32,
    total_active_days: u32,
    /// Disjoint 7-day lagged daily baseline fed strictly from finalized days `<= current_day - 7`.
    baseline_daily_mean: f64,
    baseline_daily_var: f64,
    baseline_days_ingested: u32,
    last_anchored_day: i32,
    /// Disjoint 30-day lagged daily baseline fed strictly from finalized days `<= current_day - 30`.
    #[serde(default)]
    baseline_30d_mean: f64,
    #[serde(default)]
    baseline_30d_var: f64,
    #[serde(default)]
    baseline_30d_days_ingested: u32,
    #[serde(default = "default_i32_min")]
    last_anchored_day_30d: i32,
}

fn default_i32_min() -> i32 {
    i32::MIN
}

impl Default for RollingWindow30d {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RollingWindowScore {
    pub window_days: u32,
    pub is_warm: bool,
    pub anomalous: bool,
    pub observed_sum: f64,
    pub expected_sum: f64,
    pub ratio: f64,
    pub z_score: f64,
    pub surprise_bits: f64,
    pub active_days: u32,
}

impl RollingWindow30d {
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
        }
    }

    /// Add `amount` (`>= 0`, finite) at true UTC timestamp `utc_sec`.
    pub fn record(&mut self, utc_sec: i64, amount: f64) {
        if !amount.is_finite() || amount <= 0.0 {
            return;
        }
        let day = utc_day_from_secs(utc_sec);

        // Before overwriting or advancing, flush finalized days into their respective disjoint
        // lagged baselines (`<= day - 7` for 7d, `<= day - 30` for 30d).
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
        let mut eligible: [(i32, f64); ROLLING_RING_SLOTS] = [(i32::MIN, 0.0); ROLLING_RING_SLOTS];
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
        // Freeze baseline absorption whenever a finalized day exceeds 2.0x the established
        // daily mean so sharp excursions cannot pull the historical mean upward.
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

    /// Exact sum over the trailing `window_days` (`1..=30`) ending at `reference_utc_sec` (inclusive).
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

    pub fn sum_7d(&self, reference_utc_sec: i64) -> f64 {
        self.rolling_sum(reference_utc_sec, 7)
    }

    pub fn sum_30d(&self, reference_utc_sec: i64) -> f64 {
        self.rolling_sum(reference_utc_sec, 30)
    }

    pub fn active_days(&self) -> u32 {
        self.total_active_days
    }

    pub fn last_seen_day(&self) -> i32 {
        self.last_seen_day
    }

    /// Score rolling cumulative volume over `window_days` (`7` or `30`) against its window-specific
    /// disjoint lagged baseline (`<= D-7` for 7d, `<= D-30` for 30d). Requires warm-up (`>= 14`
    /// days for 7d, `>= 30` days + `>= 7` disjoint prior training days for 30d).
    pub fn score_window(
        &self,
        reference_utc_sec: i64,
        window_days: u32,
        min_absolute_volume: f64,
        min_multiplier: f64,
    ) -> RollingWindowScore {
        let w = if window_days >= 30 { 30 } else { 7 };
        let required_days = if w >= 30 {
            ROLLING_30D_MIN_WARMUP_DAYS
        } else {
            ROLLING_7D_MIN_WARMUP_DAYS
        };
        let (b_mean, b_var, b_days) = if w >= 30 {
            (
                self.baseline_30d_mean,
                self.baseline_30d_var,
                self.baseline_30d_days_ingested,
            )
        } else {
            (
                self.baseline_daily_mean,
                self.baseline_daily_var,
                self.baseline_days_ingested,
            )
        };
        let observed = self.rolling_sum(reference_utc_sec, w);
        let is_warm = self.total_active_days >= required_days && b_days >= 7;
        if !is_warm {
            return RollingWindowScore {
                window_days: w,
                is_warm: false,
                anomalous: false,
                observed_sum: observed,
                expected_sum: 0.0,
                ratio: 0.0,
                z_score: 0.0,
                surprise_bits: 0.0,
                active_days: self.total_active_days,
            };
        }

        let wf = f64::from(w);
        let expected = (b_mean * wf).max(1e-6);
        let daily_sigma = b_var
            .max(0.0)
            .sqrt()
            .max(b_mean * 0.15)
            .max(1.0);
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
            // Convert one-sided Gaussian tail z-score into bits: z^2 / (2 * ln 2).
            clamp_surprise((z * z) / (2.0 * std::f64::consts::LN_2))
        } else {
            0.0
        };

        RollingWindowScore {
            window_days: w,
            is_warm: true,
            anomalous,
            observed_sum: observed,
            expected_sum: expected,
            ratio,
            z_score: z,
            surprise_bits: surprise,
            active_days: self.total_active_days,
        }
    }
}

/// Bounded store of [`RollingWindow30d`] ring buffers keyed by `(tenant_id, metric_key)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollingWindowStore {
    max_keys: usize,
    windows: BTreeMap<(String, String), RollingWindow30d>,
}

impl Default for RollingWindowStore {
    fn default() -> Self {
        Self::new(MAX_ROLLING_WINDOW_KEYS)
    }
}

impl RollingWindowStore {
    pub fn new(max_keys: usize) -> Self {
        Self {
            max_keys: max_keys.max(1),
            windows: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.windows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.windows.is_empty()
    }

    pub fn record_and_score(
        &mut self,
        tenant_id: &str,
        key: &str,
        utc_sec: i64,
        amount: f64,
        window_days: u32,
        min_absolute_volume: f64,
        min_multiplier: f64,
    ) -> RollingWindowScore {
        let k = (norm_key(tenant_id), norm_key(key));
        if !self.windows.contains_key(&k) && self.windows.len() >= self.max_keys {
            if let Some(victim) = self
                .windows
                .iter()
                .min_by_key(|(_, w)| (w.last_seen_day, w.total_active_days))
                .map(|(k, _)| k.clone())
            {
                self.windows.remove(&victim);
            }
        }
        let win = self.windows.entry(k).or_default();
        win.record(utc_sec, amount);
        win.score_window(utc_sec, window_days, min_absolute_volume, min_multiplier)
    }

    pub fn remove_key(&mut self, tenant_id: &str, key: &str) -> bool {
        self.windows
            .remove(&(norm_key(tenant_id), norm_key(key)))
            .is_some()
    }
}

// =============================================================================
// Dimension 5: Beaconing (Bounded Inter-Arrival Ring Buffer + CV / Jitter)
// =============================================================================

/// Fixed ring-buffer length of recent UTC timestamps per `(subject, target)` pair.
pub const BEACON_RING_LEN: usize = 32;
/// Default maximum `(tenant, subject, target)` pairs held in [`BeaconStore`].
/// `32_768 × ~288 B ≈ 9.4 MiB` worst-case RAM.
pub const MAX_BEACON_PAIRS: usize = 32_768;
/// Warm-up minimum positive inter-arrival intervals required before scoring a beacon.
pub const BEACON_MIN_INTERVALS: usize = 12;
/// Minimum total span in seconds across the observed beacon intervals (`5 minutes`).
pub const BEACON_MIN_SPAN_SECS: i64 = 300;
/// Minimum mean interval in seconds (`5s`, ignores sub-second bulk asset/HTTP page loads).
pub const BEACON_MIN_MEAN_INTERVAL_SECS: f64 = 5.0;
/// Maximum mean interval in seconds (`4 hours`, ignores daily cron/backup jobs).
pub const BEACON_MAX_MEAN_INTERVAL_SECS: f64 = 4.0 * 3600.0;
/// Maximum coefficient of variation (`std / mean`) to classify traffic as periodic C2 beaconing.
pub const BEACON_MAX_CV: f64 = 0.15;
/// Maximum normalized IQR jitter (`(q75 - q25) / median`) to classify periodic C2 beaconing.
pub const BEACON_MAX_IQR_JITTER: f64 = 0.20;
/// Pairs seen regularly across `>= 7` prior distinct UTC days are learned benign healthchecks/NTP.
pub const BEACON_BENIGN_CHRONIC_DAYS: u32 = 7;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct BeaconScore {
    pub is_warm: bool,
    pub chronic_benign_exempt: bool,
    pub anomalous: bool,
    pub interval_count: usize,
    pub span_secs: i64,
    pub mean_interval_secs: f64,
    pub std_interval_secs: f64,
    pub cv: f64,
    pub iqr_jitter: f64,
    pub surprise_bits: f64,
}

/// Bounded ring buffer of the last `32` UTC event timestamps for one `(subject, target)` pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconTracker {
    timestamps: [i64; BEACON_RING_LEN],
    head: u8,
    len: u8,
    last_seen_utc_sec: i64,
    first_seen_day: i32,
    last_seen_day: i32,
    distinct_days: u32,
}

impl Default for BeaconTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl BeaconTracker {
    pub const fn new() -> Self {
        Self {
            timestamps: [0; BEACON_RING_LEN],
            head: 0,
            len: 0,
            last_seen_utc_sec: i64::MIN,
            first_seen_day: i32::MAX,
            last_seen_day: i32::MIN,
            distinct_days: 0,
        }
    }

    /// Record a connection timestamp (true UTC epoch seconds). Deduplicates identical-second bursts.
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

    pub fn last_seen_utc_sec(&self) -> i64 {
        self.last_seen_utc_sec
    }

    pub fn distinct_days(&self) -> u32 {
        self.distinct_days
    }

    /// Score periodicity using inter-arrival CV (`std / mean`) and IQR jitter.
    /// `subject_active_days` enforces warm-up (`>= 3` days) so fresh installs don't flood.
    pub fn score(&self, subject_active_days: u32, max_cv: f64) -> BeaconScore {
        let count = self.len as usize;
        if count < BEACON_MIN_INTERVALS + 1 || subject_active_days < 3 {
            return BeaconScore {
                is_warm: false,
                chronic_benign_exempt: false,
                anomalous: false,
                interval_count: count.saturating_sub(1),
                span_secs: 0,
                mean_interval_secs: 0.0,
                std_interval_secs: 0.0,
                cv: 1.0,
                iqr_jitter: 1.0,
                surprise_bits: 0.0,
            };
        }

        // Known chronic periodic pair (healthcheck, NTP, metrics heartbeat active >= 7 prior days).
        if self.distinct_days >= BEACON_BENIGN_CHRONIC_DAYS {
            return BeaconScore {
                is_warm: true,
                chronic_benign_exempt: true,
                anomalous: false,
                interval_count: count - 1,
                span_secs: 0,
                mean_interval_secs: 0.0,
                std_interval_secs: 0.0,
                cv: 0.0,
                iqr_jitter: 0.0,
                surprise_bits: 0.0,
            };
        }

        let mut sorted = [0i64; BEACON_RING_LEN];
        for i in 0..count {
            let idx = (self.head as usize + BEACON_RING_LEN - count + i) % BEACON_RING_LEN;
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
        let span_secs = sorted[count - 1].saturating_sub(sorted[0]);
        if n < BEACON_MIN_INTERVALS || span_secs < BEACON_MIN_SPAN_SECS {
            return BeaconScore {
                is_warm: false,
                chronic_benign_exempt: false,
                anomalous: false,
                interval_count: n,
                span_secs,
                mean_interval_secs: 0.0,
                std_interval_secs: 0.0,
                cv: 1.0,
                iqr_jitter: 1.0,
                surprise_bits: 0.0,
            };
        }

        let sum: f64 = deltas[..n].iter().sum();
        let mean = sum / (n as f64);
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

        let cv_thresh = if max_cv.is_finite() && max_cv > 0.0 {
            max_cv.min(0.35)
        } else {
            BEACON_MAX_CV
        };

        let in_beacon_cadence_band =
            mean >= BEACON_MIN_MEAN_INTERVAL_SECS && mean <= BEACON_MAX_MEAN_INTERVAL_SECS;
        let anomalous =
            in_beacon_cadence_band && cv <= cv_thresh && iqr_jitter <= BEACON_MAX_IQR_JITTER;
        let surprise = if anomalous {
            // Regularity score: lower CV + more consecutive intervals -> higher surprise bits.
            let regularity = (1.0 - (cv / cv_thresh).clamp(0.0, 1.0)) * 5.0;
            let sample_bonus = ((n as f64) / (BEACON_MIN_INTERVALS as f64)).log2().max(0.0) * 2.5;
            clamp_surprise(7.0 + regularity + sample_bonus)
        } else {
            0.0
        };

        BeaconScore {
            is_warm: true,
            chronic_benign_exempt: false,
            anomalous,
            interval_count: n,
            span_secs,
            mean_interval_secs: mean,
            std_interval_secs: std,
            cv,
            iqr_jitter,
            surprise_bits: surprise,
        }
    }
}

/// Bounded store of [`BeaconTracker`] ring buffers keyed by `(tenant_id, subject, target)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BeaconStore {
    max_pairs: usize,
    pairs: BTreeMap<(String, String, String), BeaconTracker>,
}

impl Default for BeaconStore {
    fn default() -> Self {
        Self::new(MAX_BEACON_PAIRS)
    }
}

impl BeaconStore {
    pub fn new(max_pairs: usize) -> Self {
        Self {
            max_pairs: max_pairs.max(1),
            pairs: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.pairs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pairs.is_empty()
    }

    pub fn observe(
        &mut self,
        tenant_id: &str,
        subject: &str,
        target: &str,
        utc_sec: i64,
        subject_active_days: u32,
        max_cv: f64,
    ) -> BeaconScore {
        let key = (norm_key(tenant_id), norm_key(subject), norm_key(target));
        if !self.pairs.contains_key(&key) && self.pairs.len() >= self.max_pairs {
            if let Some(victim) = self
                .pairs
                .iter()
                .min_by_key(|(_, b)| (b.last_seen_utc_sec, b.len))
                .map(|(k, _)| k.clone())
            {
                self.pairs.remove(&victim);
            }
        }
        let tracker = self.pairs.entry(key).or_default();
        tracker.record(utc_sec);
        tracker.score(subject_active_days, max_cv)
    }

    pub fn remove_subject(&mut self, tenant_id: &str, subject: &str) -> usize {
        let t = norm_key(tenant_id);
        let s = norm_key(subject);
        let before = self.pairs.len();
        self.pairs.retain(|(th, sh, _), _| !(th == &t && sh == &s));
        before - self.pairs.len()
    }
}

// =============================================================================
// Dimension 6: Ratio Mode (Paired Numerator / Denominator Baselines)
// =============================================================================

/// Default maximum `(tenant, key)` ratio states held in [`RatioBaselineStore`].
/// `32_768 × ~96 B ≈ 3.1 MiB` worst-case RAM.
pub const MAX_RATIO_KEYS: usize = 32_768;
/// Default minimum denominator count/sum in the current window before scoring ratio anomalies.
pub const DEFAULT_RATIO_MIN_DENOMINATOR: f64 = 20.0;
/// Default Laplace smoothing pseudocount added to numerator & denominator.
pub const DEFAULT_RATIO_LAPLACE_ALPHA: f64 = 1.0;
/// Default minimum baseline observed windows before scoring.
pub const RATIO_MIN_WARMUP_WINDOWS: u32 = 3;
/// Default minimum active UTC days before scoring.
pub const RATIO_MIN_WARMUP_DAYS: u32 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RatioScore {
    pub is_warm: bool,
    pub anomalous: bool,
    pub numerator: f64,
    pub denominator: f64,
    pub observed_ratio: f64,
    pub baseline_ratio: f64,
    pub ratio_multiplier: f64,
    pub z_score: f64,
    pub surprise_bits: f64,
    pub active_days: u32,
}

/// Per-`(tenant, subject/detector)` paired numerator/denominator rolling ratio baseline.
/// Supports both bounded proportions (`failed:total`) and unbounded ratios (`deletes:reads`,
/// `egress:ingress`) with Laplace smoothing and minimum denominator warm-up.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RatioBaselineTracker {
    window_secs: i64,
    cur_window_bucket: i64,
    cur_numerator: f64,
    cur_denominator: f64,
    /// Decayed cumulative historical numerator & denominator across completed normal windows.
    hist_numerator: f64,
    hist_denominator: f64,
    /// EWMA of per-window smoothed ratio & variance for z-score calibration.
    ratio_ewma: f64,
    ratio_var: f64,
    observed_windows: u32,
    last_seen_day: i32,
    active_days: u32,
    last_seen_utc_sec: i64,
}

impl RatioBaselineTracker {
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
        }
    }

    fn flush_current_window(&mut self, alpha: f64, min_denominator: f64) {
        if self.cur_window_bucket == i64::MIN {
            return;
        }
        // Always reset active-window counters on rollover (even when denominator == 0) so
        // numerator-only events never leak into the subsequent window! Only historical baseline
        // updates are gated on sufficient denominator mass and non-extreme excursions.
        if self.cur_denominator > 0.0 {
            let smoothed_cur =
                (self.cur_numerator + alpha) / (self.cur_denominator + 2.0 * alpha);
            let is_extreme = self.observed_windows >= RATIO_MIN_WARMUP_WINDOWS
                && self.ratio_ewma > 0.0
                && smoothed_cur > self.ratio_ewma * 4.0;
            if self.cur_denominator >= min_denominator && !is_extreme {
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

    /// Accumulate `(num_delta, den_delta)` at true UTC timestamp `utc_sec` and score the
    /// active window's ratio against the historical baseline.
    #[allow(clippy::too_many_arguments)]
    pub fn observe(
        &mut self,
        utc_sec: i64,
        num_delta: f64,
        den_delta: f64,
        min_denominator: f64,
        laplace_alpha: f64,
        min_multiplier: f64,
        min_active_days: u32,
    ) -> RatioScore {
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
            DEFAULT_RATIO_LAPLACE_ALPHA
        };
        let min_den = if min_denominator.is_finite() && min_denominator > 0.0 {
            min_denominator
        } else {
            DEFAULT_RATIO_MIN_DENOMINATOR
        };
        let mult = if min_multiplier.is_finite() && min_multiplier > 1.0 {
            min_multiplier
        } else {
            3.0
        };

        let bucket = utc_sec.div_euclid(self.window_secs);
        if self.cur_window_bucket != i64::MIN && bucket > self.cur_window_bucket {
            self.flush_current_window(alpha, min_den);
            self.cur_window_bucket = bucket;
        } else if self.cur_window_bucket == i64::MIN {
            self.cur_window_bucket = bucket;
        }
        // Ignore stale samples from an already-closed past window.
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

        let observed_ratio = (self.cur_numerator + alpha) / (self.cur_denominator + 2.0 * alpha);
        let req_days = min_active_days.max(RATIO_MIN_WARMUP_DAYS);
        let is_warm = self.active_days >= req_days
            && self.observed_windows >= RATIO_MIN_WARMUP_WINDOWS
            && self.hist_denominator >= min_den
            && self.cur_denominator >= min_den;

        if !is_warm {
            return RatioScore {
                is_warm: false,
                anomalous: false,
                numerator: self.cur_numerator,
                denominator: self.cur_denominator,
                observed_ratio,
                baseline_ratio: if self.hist_denominator > 0.0 {
                    (self.hist_numerator + alpha) / (self.hist_denominator + 2.0 * alpha)
                } else {
                    0.0
                },
                ratio_multiplier: 0.0,
                z_score: 0.0,
                surprise_bits: 0.0,
                active_days: self.active_days,
            };
        }

        let baseline_ratio =
            ((self.hist_numerator + alpha) / (self.hist_denominator + 2.0 * alpha)).max(1e-6);
        let ratio_multiplier = observed_ratio / baseline_ratio;

        // Combine empirical window variance with Poisson/binomial sampling floor so low-variance
        // stable ratios don't trigger on tiny noise while real ratio surges score cleanly.
        let sampling_var = (baseline_ratio * (1.0 + baseline_ratio)) / self.cur_denominator.max(1.0);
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
            clamp_surprise(tail_bits.max(ratio_bits))
        } else {
            0.0
        };

        RatioScore {
            is_warm: true,
            anomalous,
            numerator: self.cur_numerator,
            denominator: self.cur_denominator,
            observed_ratio,
            baseline_ratio,
            ratio_multiplier,
            z_score: z,
            surprise_bits: surprise,
            active_days: self.active_days,
        }
    }
}

/// Bounded store of [`RatioBaselineTracker`] states keyed by `(tenant_id, detector_subject_key)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RatioBaselineStore {
    max_keys: usize,
    trackers: BTreeMap<(String, String), RatioBaselineTracker>,
}

impl Default for RatioBaselineStore {
    fn default() -> Self {
        Self::new(MAX_RATIO_KEYS)
    }
}

impl RatioBaselineStore {
    pub fn new(max_keys: usize) -> Self {
        Self {
            max_keys: max_keys.max(1),
            trackers: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.trackers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.trackers.is_empty()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn observe(
        &mut self,
        tenant_id: &str,
        key: &str,
        utc_sec: i64,
        window_secs: i64,
        num_delta: f64,
        den_delta: f64,
        min_denominator: f64,
        laplace_alpha: f64,
        min_multiplier: f64,
        min_active_days: u32,
    ) -> RatioScore {
        let k = (norm_key(tenant_id), norm_key(key));
        if !self.trackers.contains_key(&k) && self.trackers.len() >= self.max_keys {
            if let Some(victim) = self
                .trackers
                .iter()
                .min_by_key(|(_, t)| (t.last_seen_utc_sec, t.active_days))
                .map(|(k, _)| k.clone())
            {
                self.trackers.remove(&victim);
            }
        }
        let tracker = self
            .trackers
            .entry(k)
            .or_insert_with(|| RatioBaselineTracker::new(window_secs));
        tracker.observe(
            utc_sec,
            num_delta,
            den_delta,
            min_denominator,
            laplace_alpha,
            min_multiplier,
            min_active_days,
        )
    }

    pub fn remove_key(&mut self, tenant_id: &str, key: &str) -> bool {
        self.trackers
            .remove(&(norm_key(tenant_id), norm_key(key)))
            .is_some()
    }
}

// =============================================================================
// Dimension 7: Absence Alerts (Log Source / Host / Heartbeat Silence Detection)
// =============================================================================

/// Default maximum monitored sources/hosts in [`AbsenceMonitor`].
/// `16_384 × ~80 B ≈ 1.3 MiB` worst-case RAM.
pub const MAX_ABSENCE_SOURCES: usize = 16_384;
/// Warm-up minimum distinct active UTC days before a source can emit absence alerts.
pub const ABSENCE_MIN_WARMUP_DAYS: u32 = 7;
/// Warm-up minimum inter-report gap samples before a source can emit absence alerts.
pub const ABSENCE_MIN_GAP_SAMPLES: u32 = 20;
/// Minimum absolute grace floor (`15 minutes`) so brief network hiccups never alert.
pub const ABSENCE_MIN_GRACE_SECS: i64 = 15 * 60;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SourceCadenceHeartbeat {
    pub last_seen_utc_sec: i64,
    pub last_seen_day: i32,
    pub active_days: u32,
    pub gap_samples: u32,
    pub ewma_gap_secs: f64,
    pub ewma_mad_secs: f64,
    pub max_normal_gap_secs: f64,
    /// Latch set when an absence alert fires for the current outage; automatically cleared
    /// when a fresh heartbeat arrives so one outage emits at most ONE alert.
    pub alert_latched: bool,
}

impl SourceCadenceHeartbeat {
    fn new(utc_sec: i64) -> Self {
        Self {
            last_seen_utc_sec: utc_sec,
            last_seen_day: utc_day_from_secs(utc_sec),
            active_days: 1,
            gap_samples: 0,
            ewma_gap_secs: 0.0,
            ewma_mad_secs: 0.0,
            max_normal_gap_secs: 0.0,
            alert_latched: false,
        }
    }

    pub fn is_warm(&self, min_active_days: u32, min_samples: u32) -> bool {
        self.active_days >= min_active_days && self.gap_samples >= min_samples
    }

    /// Learned grace threshold in seconds before a source is considered absent.
    pub fn learned_grace_secs(&self, grace_multiplier: f64, min_grace_secs: i64) -> f64 {
        let mult = if grace_multiplier.is_finite() && grace_multiplier >= 2.0 {
            grace_multiplier
        } else {
            4.0
        };
        let stat_grace = self.ewma_gap_secs * mult + self.ewma_mad_secs * 6.0;
        let hist_grace = self.max_normal_gap_secs * 1.5;
        stat_grace
            .max(hist_grace)
            .max(min_grace_secs.max(ABSENCE_MIN_GRACE_SECS) as f64)
    }

    fn record(&mut self, utc_sec: i64) {
        if utc_sec <= self.last_seen_utc_sec {
            return;
        }
        let gap = (utc_sec - self.last_seen_utc_sec) as f64;
        let day = utc_day_from_secs(utc_sec);
        if day > self.last_seen_day {
            self.last_seen_day = day;
            self.active_days = self.active_days.saturating_add(1);
        }
        // Only learn normal gaps (don't let a multi-day outage inflate `ewma_gap_secs` or `max_normal_gap_secs`!).
        let was_outage = self.alert_latched
            || (self.gap_samples >= ABSENCE_MIN_GAP_SAMPLES
                && gap > self.learned_grace_secs(4.0, ABSENCE_MIN_GRACE_SECS));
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
        self.last_seen_utc_sec = utc_sec;
        self.alert_latched = false;
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AbsenceAlert {
    pub tenant_id: String,
    pub source_key: String,
    pub last_seen_utc_sec: i64,
    pub reference_utc_sec: i64,
    pub silent_secs: i64,
    pub expected_gap_secs: f64,
    pub grace_threshold_secs: f64,
    pub active_days: u32,
    pub surprise_bits: f64,
}

/// Bounded absence monitor learning per-source/host reporting cadence and alerting when
/// an established source goes silent past its learned grace interval.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AbsenceMonitor {
    max_sources: usize,
    min_active_days: u32,
    min_gap_samples: u32,
    grace_multiplier: f64,
    min_grace_secs: i64,
    sources: BTreeMap<(String, String), SourceCadenceHeartbeat>,
}

impl Default for AbsenceMonitor {
    fn default() -> Self {
        Self::new(
            MAX_ABSENCE_SOURCES,
            ABSENCE_MIN_WARMUP_DAYS,
            ABSENCE_MIN_GAP_SAMPLES,
            4.0,
            ABSENCE_MIN_GRACE_SECS,
        )
    }
}

impl AbsenceMonitor {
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
        }
    }

    pub fn len(&self) -> usize {
        self.sources.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sources.is_empty()
    }

    /// Record a heartbeat / event timestamp (true UTC epoch seconds) for `(tenant_id, source_key)`.
    pub fn record_heartbeat(&mut self, tenant_id: &str, source_key: &str, utc_sec: i64) {
        let key = (norm_key(tenant_id), norm_key(source_key));
        if key.0.is_empty() || key.1.is_empty() {
            return;
        }
        if let Some(st) = self.sources.get_mut(&key) {
            st.record(utc_sec);
            return;
        }
        if self.sources.len() >= self.max_sources {
            // Evict non-warm / oldest entry first.
            if let Some(victim) = self
                .sources
                .iter()
                .min_by_key(|(_, st)| {
                    (
                        st.is_warm(self.min_active_days, self.min_gap_samples),
                        st.last_seen_utc_sec,
                    )
                })
                .map(|(k, _)| k.clone())
            {
                self.sources.remove(&victim);
            }
        }
        self.sources.insert(key, SourceCadenceHeartbeat::new(utc_sec));
    }

    /// Evaluate all monitored sources against the true UTC stream watermark `reference_utc_sec`
    /// (NEVER wall-clock `Utc::now()`), returning newly triggered absence alerts and latching
    /// each source until its next heartbeat arrives.
    pub fn check_absences(&mut self, reference_utc_sec: i64) -> Vec<AbsenceAlert> {
        let mut alerts = Vec::new();
        for ((tenant_id, source_key), st) in &mut self.sources {
            if st.alert_latched || !st.is_warm(self.min_active_days, self.min_gap_samples) {
                continue;
            }
            let silent_secs = reference_utc_sec.saturating_sub(st.last_seen_utc_sec);
            let grace = st.learned_grace_secs(self.grace_multiplier, self.min_grace_secs);
            if (silent_secs as f64) >= grace {
                let ratio = (silent_secs as f64 / st.ewma_gap_secs.max(1.0)).max(1.0);
                let surprise = clamp_surprise(6.0 + ratio.log2() * 1.75);
                st.alert_latched = true;
                alerts.push(AbsenceAlert {
                    tenant_id: tenant_id.clone(),
                    source_key: source_key.clone(),
                    last_seen_utc_sec: st.last_seen_utc_sec,
                    reference_utc_sec,
                    silent_secs,
                    expected_gap_secs: st.ewma_gap_secs,
                    grace_threshold_secs: grace,
                    active_days: st.active_days,
                    surprise_bits: surprise,
                });
            }
        }
        alerts
    }

    pub fn remove_source(&mut self, tenant_id: &str, source_key: &str) -> bool {
        self.sources
            .remove(&(norm_key(tenant_id), norm_key(source_key)))
            .is_some()
    }
}

// =============================================================================
// Dimension 8: Cross-Source Correlation (Multi-Plane Glass-Box Evidence)
// =============================================================================

/// Default maximum entities tracked in [`CrossSourceCorrelator`].
/// `32_768 × ~512 B ≈ 16.7 MiB` worst-case RAM.
pub const MAX_CROSS_SOURCE_ENTITIES: usize = 32_768;
/// Maximum recent steps retained per entity inside [`CrossSourceCorrelator`].
pub const MAX_CROSS_SOURCE_STEPS_PER_ENTITY: usize = 8;
/// Default correlation window (`2 hours`, aligned with `EPISODE_MAX_WINDOW_SECS`).
pub const DEFAULT_CROSS_SOURCE_WINDOW_SECS: i64 = 2 * 3600;
/// Warm-up minimum entity tenure days before non-privileged routine cross-source chains alert.
pub const CROSS_SOURCE_MIN_WARMUP_DAYS: u32 = 3;

/// Single contributing observation inside a correlated multi-source progression.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CrossSourceStep {
    /// Contributing log source (e.g., `"okta"`, `"o365"`, `"aws_cloudtrail"`).
    pub source_type: String,
    /// Normalized security plane (`"idp"`, `"saas_collab"`, `"cloud_iam"`, `"endpoint"`, `"network"`, `"web_api"`).
    pub plane: String,
    /// Deviation relation or activity label (e.g., `"auth.user_asn"`, `"cloud.privileged_op"`).
    pub relation: String,
    /// Canonical object/target (e.g., role ARN, inbox rule, destination IP).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub object: String,
    /// True UTC event timestamp.
    pub event_time: DateTime<Utc>,
    /// Optional deviation UID linking back to the raw `dataset="deviations"` record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deviation_uid: Option<String>,
    /// Seconds elapsed since the immediately preceding step (`0` for the opening step).
    pub delta_from_prev_secs: i64,
    pub surprise_bits: f64,
    #[serde(default)]
    pub privileged: bool,
}

/// Glass-box evidence packet attached to correlated multi-source sequences/episodes showing
/// every contributing source, security plane, and true UTC timestamp.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CrossSourceEvidence {
    /// Human-readable progression summary (e.g., `"okta (idp) -> m365 (saas_collab) -> aws_cloudtrail (cloud_iam)"`).
    pub progression: String,
    /// Distinct contributing source types in chronological order of first appearance.
    pub distinct_sources: Vec<String>,
    /// Distinct security planes spanned in chronological order of first appearance.
    pub distinct_planes: Vec<String>,
    /// Total elapsed UTC seconds from first to last contributing step.
    pub span_secs: i64,
    /// Chronologically ordered contributing steps (capped at [`MAX_CROSS_SOURCE_STEPS_PER_ENTITY`]).
    pub steps: Vec<CrossSourceStep>,
    /// Combined cross-source correlation bonus bits (`[0.0, 40.0]`).
    pub correlation_score_bits: f64,
}

/// Deterministic mapping of a log `source_type` + behavioral `family`/`relation` into a
/// canonical security plane so cross-source progressions work consistently across vendors.
pub fn classify_security_plane(source_type: &str, family: &str, relation: &str) -> &'static str {
    let src = source_type.trim().to_ascii_lowercase();
    let fam = family.trim().to_ascii_lowercase();
    let rel = relation.trim().to_ascii_lowercase();

    if src.contains("okta")
        || src.contains("entra")
        || src.contains("azure_ad")
        || src.contains("ping")
        || src.contains("duo")
        || src.contains("onelogin")
        || src.contains("keycloak")
        || src.contains("jumpcloud")
    {
        return "idp";
    }
    if src.contains("m365")
        || src.contains("o365")
        || src.contains("office365")
        || src.contains("exchange")
        || src.contains("google_workspace")
        || src.contains("gworkspace")
        || src.contains("slack")
        || src.contains("box")
        || src.contains("dropbox")
        || src.contains("sharepoint")
        || src.contains("github")
        || src.contains("gitlab")
    {
        return "saas_collab";
    }
    if src.contains("cloudtrail")
        || src.contains("aws")
        || src.contains("gcp")
        || src.contains("azure_activity")
        || src.contains("kubernetes")
        || src.contains("k8s")
        || fam == "cloud_iam"
        || rel.starts_with("cloud.")
        || rel.starts_with("iam.")
    {
        return "cloud_iam";
    }
    if src.contains("crowdstrike")
        || src.contains("sentinelone")
        || src.contains("defender")
        || src.contains("sysmon")
        || src.contains("edr")
        || src.contains("osquery")
        || src.contains("auditd")
        || fam == "process"
        || fam == "file"
        || fam == "registry"
    {
        return "endpoint";
    }
    if src.contains("zeek")
        || src.contains("suricata")
        || src.contains("paloalto")
        || src.contains("fortinet")
        || src.contains("firewall")
        || src.contains("vpcflow")
        || src.contains("netflow")
        || fam == "network"
    {
        return "network";
    }
    if fam == "web_api" || rel.starts_with("web.") {
        return "web_api";
    }
    if fam == "identity" || rel.starts_with("auth.") {
        return "idp";
    }
    "other"
}

/// Build glass-box [`CrossSourceEvidence`] directly from a slice of contributing steps
/// (for example, from an episode's `measurements`). Returns `None` unless `>= 2` distinct
/// non-empty sources correlate within `max_window_secs` in true UTC event time.
pub fn build_cross_source_evidence(
    raw_steps: &[CrossSourceStep],
    max_window_secs: i64,
) -> Option<CrossSourceEvidence> {
    if raw_steps.len() < 2 {
        return None;
    }
    let window = max_window_secs.max(60);
    let mut ordered: Vec<CrossSourceStep> = raw_steps
        .iter()
        .filter(|s| {
            let src = s.source_type.trim();
            !src.is_empty() && !src.eq_ignore_ascii_case("unknown")
        })
        .cloned()
        .collect();
    if ordered.len() < 2 {
        return None;
    }
    ordered.sort_by(|a, b| {
        a.event_time
            .cmp(&b.event_time)
            .then_with(|| a.source_type.cmp(&b.source_type))
            .then_with(|| a.relation.cmp(&b.relation))
    });

    // Keep the most recent coherent cluster ending at the latest step within `window`.
    let latest_ts = ordered.last()?.event_time.timestamp();
    ordered.retain(|s| latest_ts.saturating_sub(s.event_time.timestamp()) <= window);

    // Deduplicate consecutive identical `(source_type, relation, object)` steps while preserving
    // distinct cross-source transitions, then bound to `MAX_CROSS_SOURCE_STEPS_PER_ENTITY`.
    let mut deduped: Vec<CrossSourceStep> = Vec::with_capacity(ordered.len().min(MAX_CROSS_SOURCE_STEPS_PER_ENTITY));
    for step in ordered {
        let same_as_prev = deduped.last().is_some_and(|p| {
            p.source_type.eq_ignore_ascii_case(&step.source_type)
                && p.relation == step.relation
                && p.object == step.object
        });
        if !same_as_prev {
            deduped.push(step);
        }
    }
    if deduped.len() > MAX_CROSS_SOURCE_STEPS_PER_ENTITY {
        let drop_n = deduped.len() - MAX_CROSS_SOURCE_STEPS_PER_ENTITY;
        deduped.drain(0..drop_n);
    }

    let mut distinct_sources: Vec<String> = Vec::new();
    let mut distinct_planes: Vec<String> = Vec::new();
    let mut seen_src = BTreeSet::new();
    let mut seen_plane = BTreeSet::new();
    let mut prev_ts: Option<i64> = None;
    let mut max_step_bits = 0.0f64;
    let mut any_priv = false;
    let mut prog_parts: Vec<String> = Vec::new();
    let mut last_prog_src = String::new();

    for step in &mut deduped {
        let ts = step.event_time.timestamp();
        step.delta_from_prev_secs = prev_ts.map(|p| ts.saturating_sub(p).max(0)).unwrap_or(0);
        prev_ts = Some(ts);
        let src_l = step.source_type.trim().to_ascii_lowercase();
        let plane_l = step.plane.trim().to_ascii_lowercase();
        if seen_src.insert(src_l.clone()) {
            distinct_sources.push(src_l.clone());
        }
        if seen_plane.insert(plane_l.clone()) {
            distinct_planes.push(plane_l.clone());
        }
        if last_prog_src != src_l {
            prog_parts.push(format!("{src_l} ({plane_l})"));
            last_prog_src = src_l;
        }
        if step.surprise_bits.is_finite() {
            max_step_bits = max_step_bits.max(step.surprise_bits);
        }
        any_priv |= step.privileged;
    }

    if distinct_sources.len() < 2 {
        return None;
    }

    let first_ts = deduped.first()?.event_time.timestamp();
    let last_ts = deduped.last()?.event_time.timestamp();
    let span_secs = last_ts.saturating_sub(first_ts).max(0);
    let plane_bonus = (distinct_planes.len().saturating_sub(1) as f64) * 3.5;
    let source_bonus = (distinct_sources.len().saturating_sub(1) as f64) * 2.0;
    let priv_bonus = if any_priv { 2.0 } else { 0.0 };
    let score = clamp_surprise(max_step_bits.max(3.0) + plane_bonus + source_bonus + priv_bonus);

    Some(CrossSourceEvidence {
        progression: prog_parts.join(" -> "),
        distinct_sources,
        distinct_planes,
        span_secs,
        steps: deduped,
        correlation_score_bits: (score * 100.0).round() / 100.0,
    })
}

/// Build warm-up-gated glass-box [`CrossSourceEvidence`] directly from a slice of contributing
/// steps (used by stateless API hydration and rehydrated episode recomputation).
/// Returns `None` when `entity_active_days < min_warmup_days` so cold-start entities do not
/// surface noisy multi-source chains.
pub fn build_cross_source_evidence_with_warmup(
    raw_steps: &[CrossSourceStep],
    max_window_secs: i64,
    entity_active_days: u32,
    min_warmup_days: u32,
) -> Option<CrossSourceEvidence> {
    if entity_active_days < min_warmup_days.max(1) {
        return None;
    }
    build_cross_source_evidence(raw_steps, max_window_secs)
}

/// Input observation fed into [`CrossSourceCorrelator`].
#[derive(Debug, Clone, PartialEq)]
pub struct CrossSourceObservation {
    pub tenant_id: String,
    pub entity: String,
    pub source_type: String,
    pub family: String,
    pub relation: String,
    pub object: String,
    pub event_time_utc_sec: i64,
    pub deviation_uid: Option<String>,
    pub surprise_bits: f64,
    pub privileged: bool,
    pub entity_active_days: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct EntityCrossSourceState {
    recent_steps: Vec<CrossSourceStep>,
    /// Learned routine `(plane_a, plane_b)` pairs seen across `>= 3` prior days for this entity.
    routine_plane_days: BTreeMap<(String, String), BTreeSet<i32>>,
    last_seen_utc_sec: i64,
}

/// Persisted authoritative cross-source correlation decision stored in
/// `baseline_episodes.cross_source_evidence_json` so routine-suppressed plane transitions are
/// never resurrected by stateless API recomputation across restarts, listing, or detail calls.
///
/// Bound atomically to `episode_revision` (`baseline_episodes.revision`) inside
/// `baseline_correlator`'s transactional episode upsert so any subsequent N-1 (v2.7.3) writer bumping `revision` without
/// updating `cross_source_evidence_json` is immediately detected and invalidated (`P1-13`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedCrossSourceDecision {
    pub evaluated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub episode_revision: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<CrossSourceEvidence>,
}

impl PersistedCrossSourceDecision {
    /// Returns `true` only when this decision was evaluated AND matches the authoritative
    /// `baseline_episodes.revision` (failing closed if an N-1 writer modified the episode!).
    pub fn is_fresh_for_revision(&self, current_revision: i64) -> bool {
        self.evaluated && self.episode_revision == Some(current_revision)
    }
}

/// Apply strict fail-closed per-source RBAC redaction to a persisted [`CrossSourceEvidence`]
/// WITHOUT ever recomputing or resurrecting suppressed cross-source evidence.
pub fn filter_cross_source_evidence_for_denied_sources(
    evidence: &CrossSourceEvidence,
    denied_sources: &BTreeSet<String>,
) -> Option<CrossSourceEvidence> {
    if denied_sources.is_empty() {
        return Some(evidence.clone());
    }
    let denied_norm: BTreeSet<String> = denied_sources
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if denied_norm.is_empty() {
        return Some(evidence.clone());
    }

    let mut visible_steps: Vec<CrossSourceStep> = evidence
        .steps
        .iter()
        .filter(|s| {
            let norm = s.source_type.trim().to_ascii_lowercase();
            !norm.is_empty() && !denied_norm.contains(&norm)
        })
        .cloned()
        .collect();
    if visible_steps.len() < 2 {
        return None;
    }

    let mut distinct_sources: Vec<String> = Vec::new();
    let mut distinct_planes: Vec<String> = Vec::new();
    let mut seen_src = BTreeSet::new();
    let mut seen_plane = BTreeSet::new();
    let mut prev_ts: Option<i64> = None;
    let mut max_step_bits = 0.0f64;
    let mut any_priv = false;
    let mut prog_parts: Vec<String> = Vec::new();
    let mut last_prog_src = String::new();

    for step in &mut visible_steps {
        let ts = step.event_time.timestamp();
        step.delta_from_prev_secs = prev_ts.map(|p| ts.saturating_sub(p).max(0)).unwrap_or(0);
        prev_ts = Some(ts);
        let src_l = step.source_type.trim().to_ascii_lowercase();
        let plane_l = step.plane.trim().to_ascii_lowercase();
        if seen_src.insert(src_l.clone()) {
            distinct_sources.push(src_l.clone());
        }
        if seen_plane.insert(plane_l.clone()) {
            distinct_planes.push(plane_l.clone());
        }
        if last_prog_src != src_l {
            prog_parts.push(format!("{src_l} ({plane_l})"));
            last_prog_src = src_l;
        }
        if step.surprise_bits.is_finite() {
            max_step_bits = max_step_bits.max(step.surprise_bits);
        }
        any_priv |= step.privileged;
    }

    if distinct_sources.len() < 2 {
        return None;
    }

    let first_ts = visible_steps.first()?.event_time.timestamp();
    let last_ts = visible_steps.last()?.event_time.timestamp();
    let span_secs = last_ts.saturating_sub(first_ts).max(0);
    let plane_bonus = (distinct_planes.len().saturating_sub(1) as f64) * 3.5;
    let priv_bonus = if any_priv { 2.0 } else { 0.0 };
    let score = clamp_surprise(max_step_bits + plane_bonus + priv_bonus);

    Some(CrossSourceEvidence {
        progression: prog_parts.join(" -> "),
        distinct_sources,
        distinct_planes,
        span_secs,
        steps: visible_steps,
        correlation_score_bits: score,
    })
}

#[inline]
fn hash_tenant_key(tenant: &str) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    tenant.hash(&mut h);
    h.finish()
}

/// O(1)-amortized, tenant-fair second-chance CLOCK evictor for [`CrossSourceCorrelator`] (`P1-21`).
/// Maintains strictly one `tenant_ring` slot per live tenant via `ring_members` and NEVER steals
/// a victim from another tenant on small protected queues.
#[derive(Debug, Clone, Default)]
struct CoreFairClockEvictor<K: Ord + Clone> {
    per_tenant: BTreeMap<u64, VecDeque<(K, bool)>>,
    tenant_ring: VecDeque<u64>,
    ring_members: HashSet<u64>,
}

impl<K: Ord + Clone> CoreFairClockEvictor<K> {
    fn is_empty(&self) -> bool {
        self.per_tenant.is_empty()
    }

    fn on_insert(&mut self, tenant: u64, key: K) {
        let q = self.per_tenant.entry(tenant).or_default();
        if self.ring_members.insert(tenant) {
            self.tenant_ring.push_back(tenant);
        }
        q.push_back((key, false));
    }

    /// Synchronize explicit entity removal with the eviction queue (`P2-21`) so repeated
    /// remove/reinsert churn below capacity never leaves duplicate or stale entries behind.
    fn on_remove(&mut self, tenant: u64, key: &K) {
        let mut emptied = false;
        if let Some(q) = self.per_tenant.get_mut(&tenant) {
            q.retain(|(k, _)| k != key);
            emptied = q.is_empty();
        }
        if emptied {
            self.per_tenant.remove(&tenant);
            self.compact_ring_if_needed();
        }
    }

    fn choose_victim_tenant(&mut self, incoming_tenant: u64, max_total: usize) -> Option<u64> {
        let num_tenants = self.per_tenant.len();
        if num_tenants == 0 {
            return None;
        }
        let fair_quota = (max_total / num_tenants).max(1);
        if let Some(q) = self.per_tenant.get(&incoming_tenant) {
            if q.len() >= fair_quota {
                return Some(incoming_tenant);
            }
        }
        if num_tenants <= 64 {
            return self
                .per_tenant
                .iter()
                .max_by_key(|(_, q)| q.len())
                .map(|(&t, _)| t);
        }
        let mut best: Option<(u64, usize)> = None;
        let probes = self.tenant_ring.len().min(8);
        for _ in 0..probes {
            let Some(t) = self.tenant_ring.pop_front() else {
                break;
            };
            if let Some(q) = self.per_tenant.get(&t) {
                if !q.is_empty() {
                    let qlen = q.len();
                    self.tenant_ring.push_back(t);
                    if best.is_none_or(|(_, bl)| qlen > bl) {
                        best = Some((t, qlen));
                    }
                    continue;
                }
            }
            self.ring_members.remove(&t);
            self.per_tenant.remove(&t);
        }
        best.map(|(t, _)| t)
            .or_else(|| self.per_tenant.keys().next().copied())
    }

    fn compact_ring_if_needed(&mut self) {
        if self.tenant_ring.len() > self.per_tenant.len().saturating_mul(2).saturating_add(8) {
            let per_tenant = &self.per_tenant;
            self.tenant_ring.retain(|t| per_tenant.contains_key(t));
            self.ring_members.retain(|t| per_tenant.contains_key(t));
        }
    }

    fn evict_one<V, F>(
        &mut self,
        map: &mut BTreeMap<K, V>,
        incoming_tenant: u64,
        max_total: usize,
        mut is_protected: F,
    ) -> Option<(K, V)>
    where
        F: FnMut(&V) -> bool,
    {
        if map.is_empty() {
            return None;
        }
        loop {
            let victim_tenant = self.choose_victim_tenant(incoming_tenant, max_total)?;
            let mut picked: Option<(K, V)> = None;
            let mut remove_empty_tenant = false;
            if let Some(q) = self.per_tenant.get_mut(&victim_tenant) {
                let live_probe_budget = q.len().min(8);
                let mut live_probed = 0usize;
                let max_iters = q.len().saturating_add(live_probe_budget);
                for _ in 0..max_iters {
                    let Some((k, second_chance)) = q.pop_front() else {
                        break;
                    };
                    let Some(val_ref) = map.get(&k) else {
                        continue;
                    };
                    if !second_chance && is_protected(val_ref) && live_probed < live_probe_budget {
                        q.push_back((k, true));
                        live_probed += 1;
                        continue;
                    }
                    if let Some(removed) = map.remove(&k) {
                        picked = Some((k, removed));
                        break;
                    }
                }
                // Pass 2: if every probed entry in the chosen tenant's queue was protected, evict
                // strictly from THIS SAME chosen tenant's queue (never stealing another tenant's key).
                if picked.is_none() {
                    while let Some((k, _)) = q.pop_front() {
                        if let Some(removed) = map.remove(&k) {
                            picked = Some((k, removed));
                            break;
                        }
                    }
                }
                remove_empty_tenant = q.is_empty();
            }
            if remove_empty_tenant {
                self.per_tenant.remove(&victim_tenant);
                self.compact_ring_if_needed();
            }
            if picked.is_some() {
                return picked;
            }
            if self.per_tenant.is_empty() {
                return None;
            }
        }
    }
}

/// Bounded streaming cross-source temporal correlator (e.g., `Okta -> M365 -> AWS`) with
/// entity warm-up, routine plane-transition suppression, and O(1)-amortized tenant-fair eviction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrossSourceCorrelator {
    max_entities: usize,
    window_secs: i64,
    min_warmup_days: u32,
    entities: BTreeMap<(String, String), EntityCrossSourceState>,
    #[serde(skip)]
    evictor: CoreFairClockEvictor<(String, String)>,
}

impl Default for CrossSourceCorrelator {
    fn default() -> Self {
        Self::new(
            MAX_CROSS_SOURCE_ENTITIES,
            DEFAULT_CROSS_SOURCE_WINDOW_SECS,
            CROSS_SOURCE_MIN_WARMUP_DAYS,
        )
    }
}

impl CrossSourceCorrelator {
    pub fn new(max_entities: usize, window_secs: i64, min_warmup_days: u32) -> Self {
        Self {
            max_entities: max_entities.max(1),
            window_secs: window_secs.clamp(60, 24 * SECS_PER_HOUR),
            min_warmup_days: min_warmup_days.max(1),
            entities: BTreeMap::new(),
            evictor: CoreFairClockEvictor::default(),
        }
    }

    pub fn len(&self) -> usize {
        self.entities.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entities.is_empty()
    }

    /// Observe a single deviation/event for an entity.
    /// Returns `Some(CrossSourceEvidence)` when:
    /// - Entity meets warm-up (`entity_active_days >= min_warmup_days`, unless `privileged` with
    ///   `>= 2` distinct planes), AND
    /// - `>= 2` distinct sources correlate within `window_secs`, AND
    /// - At least one plane transition is NOT already a learned routine daily transition
    ///   (or the observation is `privileged` / high-surprise `>= 6.0` bits).
    pub fn observe(&mut self, obs: &CrossSourceObservation) -> Option<CrossSourceEvidence> {
        let (key, transition_is_routine) = self.learn(obs)?;

        // Warm-up rule: require entity tenure >= min_warmup_days before emitting.
        if obs.entity_active_days < self.min_warmup_days {
            return None;
        }

        let state = self.entities.get(&key)?;
        let evidence = build_cross_source_evidence(&state.recent_steps, self.window_secs)?;
        let high_signal = obs.privileged
            || evidence.steps.iter().any(|s| s.privileged || s.surprise_bits >= 6.0);
        if transition_is_routine && !high_signal {
            return None;
        }
        Some(evidence)
    }

    /// Record an observation in the entity's step window and routine plane history without
    /// building evidence, for callers that evaluate the episode separately (NAN-6181).
    ///
    /// Returns the entity key and whether the plane transition was already routine, or `None`
    /// when the observation has no usable tenant, entity or source.
    pub(crate) fn learn(&mut self, obs: &CrossSourceObservation) -> Option<((String, String), bool)> {
        let tenant = norm_key(&obs.tenant_id);
        let entity = norm_key(&obs.entity);
        let src = norm_key(&obs.source_type);
        if tenant.is_empty() || entity.is_empty() || src.is_empty() || src == "unknown" {
            return None;
        }
        let plane = classify_security_plane(&src, &obs.family, &obs.relation).to_string();
        let event_time = Utc
            .timestamp_opt(obs.event_time_utc_sec, 0)
            .single()
            .unwrap_or_else(|| Utc.timestamp_opt(0, 0).single().unwrap());

        let key = (tenant, entity);
        let t_hash = hash_tenant_key(&key.0);
        // Lazily rebuild evictor index after serde deserialization if needed.
        if self.evictor.is_empty() && !self.entities.is_empty() {
            for k in self.entities.keys() {
                self.evictor.on_insert(hash_tenant_key(&k.0), k.clone());
            }
        }
        if !self.entities.contains_key(&key) {
            while self.entities.len() >= self.max_entities {
                if self
                    .evictor
                    .evict_one(&mut self.entities, t_hash, self.max_entities, |st| {
                        !st.routine_plane_days.is_empty()
                    })
                    .is_none()
                {
                    break;
                }
            }
            self.entities
                .insert(key.clone(), EntityCrossSourceState::default());
            self.evictor.on_insert(t_hash, key.clone());
        }
        let state = self.entities.get_mut(&key).unwrap();
        let cutoff = obs.event_time_utc_sec.saturating_sub(self.window_secs);
        state
            .recent_steps
            .retain(|s| s.event_time.timestamp() >= cutoff);

        let step = CrossSourceStep {
            source_type: src,
            plane: plane.clone(),
            relation: obs.relation.trim().to_ascii_lowercase(),
            object: obs.object.trim().to_string(),
            event_time,
            deviation_uid: obs.deviation_uid.clone(),
            delta_from_prev_secs: 0,
            surprise_bits: clamp_surprise(obs.surprise_bits),
            privileged: obs.privileged,
        };

        let prev_plane = state.recent_steps.last().map(|s| s.plane.clone());
        let day = utc_day_from_secs(obs.event_time_utc_sec);

        // Evaluate whether the plane transition is already routine (observed on >= 3 prior days).
        let transition_is_routine = if let Some(ref prev_p) = prev_plane {
            if prev_p != &plane {
                state
                    .routine_plane_days
                    .get(&(prev_p.clone(), plane.clone()))
                    .map(|days| days.iter().filter(|&&d| d < day).count() >= 3)
                    .unwrap_or(false)
            } else {
                true
            }
        } else {
            false
        };

        state.recent_steps.push(step);
        if state.recent_steps.len() > MAX_CROSS_SOURCE_STEPS_PER_ENTITY {
            let excess = state.recent_steps.len() - MAX_CROSS_SOURCE_STEPS_PER_ENTITY;
            state.recent_steps.drain(0..excess);
        }
        if obs.event_time_utc_sec > state.last_seen_utc_sec {
            state.last_seen_utc_sec = obs.event_time_utc_sec;
        }

        // Learn plane transition (capped to 16 distinct pairs / 14 days per entity).
        if let Some(prev_p) = prev_plane {
            if prev_p != plane && state.routine_plane_days.len() < 16 {
                let days = state.routine_plane_days.entry((prev_p, plane)).or_default();
                days.insert(day);
                while days.len() > 14 {
                    if let Some(&oldest) = days.iter().next() {
                        days.remove(&oldest);
                    }
                }
            }
        }

        Some((key, transition_is_routine))
    }

    /// Evaluate an episode's chronological steps using this correlator's unified warm-up and
    /// learned routine plane-transition suppression state.
    pub fn evaluate_steps_for_entity(
        &self,
        tenant_id: &str,
        entity: &str,
        raw_steps: &[CrossSourceStep],
        entity_active_days: u32,
    ) -> Option<CrossSourceEvidence> {
        let evidence = build_cross_source_evidence_with_warmup(
            raw_steps,
            self.window_secs,
            entity_active_days,
            self.min_warmup_days,
        )?;
        let high_signal = evidence
            .steps
            .iter()
            .any(|s| s.privileged || s.surprise_bits >= 6.0);
        if high_signal {
            return Some(evidence);
        }
        let key = (norm_key(tenant_id), norm_key(entity));
        if let Some(state) = self.entities.get(&key) {
            let mut has_cross_plane = false;
            let mut all_cross_plane_routine = true;
            for pair in evidence.steps.windows(2) {
                let p1 = pair[0].plane.trim().to_ascii_lowercase();
                let p2 = pair[1].plane.trim().to_ascii_lowercase();
                if p1 != p2 {
                    has_cross_plane = true;
                    let step_day = utc_day_from_secs(pair[1].event_time.timestamp());
                    let is_routine = state
                        .routine_plane_days
                        .get(&(p1, p2))
                        .map(|days| days.iter().filter(|&&d| d < step_day).count() >= 3)
                        .unwrap_or(false);
                    if !is_routine {
                        all_cross_plane_routine = false;
                        break;
                    }
                }
            }
            if has_cross_plane && all_cross_plane_routine {
                return None;
            }
        }
        Some(evidence)
    }

    /// Seed entity cross-source history from persisted episode steps during rehydration and
    /// return the resulting warm-up & routine-suppression-gated [`CrossSourceEvidence`].
    pub fn seed_from_steps(
        &mut self,
        tenant_id: &str,
        entity: &str,
        raw_steps: &[CrossSourceStep],
        entity_active_days: u32,
    ) -> Option<CrossSourceEvidence> {
        let mut ordered = raw_steps.to_vec();
        ordered.sort_by_key(|s| s.event_time);
        for s in &ordered {
            let obs = CrossSourceObservation {
                tenant_id: tenant_id.to_string(),
                entity: entity.to_string(),
                source_type: s.source_type.clone(),
                family: String::new(),
                relation: s.relation.clone(),
                object: s.object.clone(),
                event_time_utc_sec: s.event_time.timestamp(),
                deviation_uid: s.deviation_uid.clone(),
                surprise_bits: s.surprise_bits,
                privileged: s.privileged,
                entity_active_days,
            };
            let _ = self.learn(&obs);
        }
        self.evaluate_steps_for_entity(tenant_id, entity, &ordered, entity_active_days)
    }

    pub fn remove_entity(&mut self, tenant_id: &str, entity: &str) -> bool {
        let t_norm = norm_key(tenant_id);
        let key = (t_norm.clone(), norm_key(entity));
        let removed = self.entities.remove(&key).is_some();
        if removed {
            self.evictor.on_remove(hash_tenant_key(&t_norm), &key);
        }
        removed
    }

    #[cfg(test)]
    fn assert_evictor_invariants(&self) {
        assert_eq!(
            self.evictor.ring_members.len(),
            self.evictor.tenant_ring.len(),
            "ring_members must stay 1:1 with tenant_ring"
        );
        let mut seen_ring = HashSet::new();
        for &t in &self.evictor.tenant_ring {
            assert!(seen_ring.insert(t), "duplicate tenant {t} in tenant_ring");
            assert!(self.evictor.ring_members.contains(&t));
        }
        assert!(
            self.evictor.tenant_ring.len() <= self.evictor.per_tenant.len() * 2 + 8,
            "tenant_ring exceeded bound: {} vs {}",
            self.evictor.tenant_ring.len(),
            self.evictor.per_tenant.len()
        );
        let mut queued = 0usize;
        let mut seen_keys = BTreeSet::new();
        for (t, q) in &self.evictor.per_tenant {
            assert!(!q.is_empty(), "empty queue left for tenant {t}");
            assert!(self.evictor.ring_members.contains(t));
            for (k, _) in q {
                assert!(
                    self.entities.contains_key(k),
                    "stale removed key {:?} left in eviction queue",
                    k
                );
                assert!(
                    seen_keys.insert(k.clone()),
                    "duplicate key {:?} left in eviction queue",
                    k
                );
                queued += 1;
            }
        }
        assert_eq!(
            queued,
            self.entities.len(),
            "evictor queue count must equal live entity count"
        );
    }
}

// =============================================================================
// Unit Tests: Match, Quiet/Benign, Warm-Up, and Bounded Capacity for ALL 8 Dims
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    // Monday 2026-01-05 00:00:00 UTC (exact Monday boundary for deterministic circadian tests).
    const MON_BASE_UTC: i64 = 1_767_571_200;

    #[test]
    fn dim1_global_subject_tenure_match_quiet_warmup_and_cap() {
        let mut tracker = GlobalSubjectTenureTracker::new(4);

        // Warm-up / insufficient history: brand-new user with 1 day is NOT warm on a 3d pack.
        tracker.observe("t1", "new_hire@corp.com", MON_BASE_UTC);
        assert_eq!(tracker.active_days("t1", "new_hire@corp.com"), 1);
        assert!(!tracker.is_warm("t1", "new_hire@corp.com", 3));
        assert_eq!(
            tracker.resolve_tenure_days("t1", "new_hire@corp.com", 0, true),
            1
        );

        // Match: established user active for 14 days in Pack A immediately satisfies global tenure
        // on brand-new Pack B (`detector_active_days = 0`), whereas detector-local scope stays 0.
        for d in 0..14 {
            tracker.observe("t1", "Alice@Corp.com", MON_BASE_UTC + d * SECS_PER_DAY);
        }
        assert_eq!(tracker.active_days("t1", "alice@corp.com"), 14);
        assert!(tracker.is_warm("t1", "alice@corp.com", 14));
        assert_eq!(
            tracker.resolve_tenure_days("t1", "alice@corp.com", 0, true),
            14
        );
        assert_eq!(
            tracker.resolve_tenure_days("t1", "alice@corp.com", 0, false),
            0
        );

        // Quiet/tenant isolation: different tenant does NOT inherit alice's tenure.
        assert_eq!(tracker.active_days("t2", "alice@corp.com"), 0);

        // Capacity enforcement: inserting beyond cap=4 evicts oldest and never exceeds cap.
        for i in 0..10 {
            tracker.observe(
                "t1",
                &format!("user_{i}"),
                MON_BASE_UTC + 20 * SECS_PER_DAY + i * 60,
            );
        }
        assert_eq!(tracker.len(), 4);
    }

    #[test]
    fn dim2_circadian_profile_match_quiet_cron_exempt_warmup_and_cap() {
        let mut store = CircadianProfileStore::new(3);

        // Warm-up: brand-new user at 03:00 UTC Sunday MUST NOT alert.
        let cold = store.score_and_record("t1", "alice", MON_BASE_UTC + 6 * SECS_PER_DAY + 3 * SECS_PER_HOUR, 5.0, true);
        assert!(!cold.is_warm);
        assert!(!cold.anomalous);

        // Train alice strictly on Mon-Fri 09:00-17:00 UTC for 3 weeks (15 active days, 45 obs).
        let mut store = CircadianProfileStore::new(3);
        for week in 0..3 {
            for wd in 0..5 {
                for hr in [9, 13, 16] {
                    let ts = MON_BASE_UTC + (week * 7 + wd) * SECS_PER_DAY + hr * SECS_PER_HOUR;
                    let s = store.score_and_record("t1", "alice", ts, 5.0, true);
                    assert!(!s.anomalous, "weekday business hour must not alert");
                }
            }
        }

        // Quiet / benign: Mon 10:00 UTC (within ±1h DST smoothing of 09:00) is NOT anomalous.
        let benign = store.score_and_record(
            "t1",
            "alice",
            MON_BASE_UTC + 21 * SECS_PER_DAY + 10 * SECS_PER_HOUR,
            5.0,
            false,
        );
        assert!(benign.is_warm);
        assert!(!benign.anomalous);

        // Match: Sunday 03:00 UTC is deeply off-hours -> anomalous!
        let off_hours = store.score_and_record(
            "t1",
            "alice",
            MON_BASE_UTC + 27 * SECS_PER_DAY + 3 * SECS_PER_HOUR,
            5.0,
            false,
        );
        assert!(off_hours.is_warm);
        assert!(off_hours.anomalous, "Sunday 03:00 UTC must trigger circadian anomaly: {off_hours:?}");
        assert!(off_hours.surprise_bits >= 5.0);

        // Quiet / 24x7 cron service account active all 168 hours -> always_on_exempt.
        for day in 0..16 {
            for hr in 0..24 {
                let ts = MON_BASE_UTC + day * SECS_PER_DAY + hr * SECS_PER_HOUR;
                store.score_and_record("t1", "svc_cron", ts, 5.0, true);
            }
        }
        let cron_score = store.score_and_record(
            "t1",
            "svc_cron",
            MON_BASE_UTC + 20 * SECS_PER_DAY + 3 * SECS_PER_HOUR,
            5.0,
            false,
        );
        assert!(cron_score.always_on_exempt);
        assert!(!cron_score.anomalous);

        // Cap enforcement: cap=3 holds at most 3 profiles.
        for i in 0..8 {
            store.score_and_record("t1", &format!("u{i}"), MON_BASE_UTC + 30 * SECS_PER_DAY + i * 10, 5.0, true);
        }
        assert_eq!(store.len(), 3);
    }

    #[test]
    fn dim3_dormant_account_match_quiet_warmup_and_cap() {
        // Attempting threshold < 30 days is clamped up to 30 days.
        let mut tracker = DormantAccountTracker::new(4, 10, 7);
        assert_eq!(tracker.dormant_threshold_days(), 30);

        // Warm-up: fresh account seen once then 45 days later MUST NOT fire (< 7 prior active days).
        let first = tracker.observe("t1", "ephemeral", MON_BASE_UTC);
        assert!(!first.is_warm);
        assert!(!first.triggered);
        let after_gap_unwarm = tracker.observe("t1", "ephemeral", MON_BASE_UTC + 45 * SECS_PER_DAY);
        assert!(!after_gap_unwarm.is_warm);
        assert!(!after_gap_unwarm.triggered);

        // Establish bob over 10 active days.
        for d in 0..10 {
            let r = tracker.observe("t1", "bob", MON_BASE_UTC + d * SECS_PER_DAY);
            assert!(!r.triggered);
        }

        // Quiet: returning after 14 days (< 30d threshold) does NOT trigger.
        let quiet = tracker.observe("t1", "bob", MON_BASE_UTC + 23 * SECS_PER_DAY);
        assert!(quiet.is_warm);
        assert!(!quiet.triggered);

        // Match: returning after 45 idle days triggers dormant reactivation!
        let reactivated = tracker.observe("t1", "bob", MON_BASE_UTC + 68 * SECS_PER_DAY);
        assert!(reactivated.is_warm);
        assert!(reactivated.triggered);
        assert!(reactivated.idle_days >= 44.9);
        assert!(reactivated.surprise_bits >= 8.0);

        // Immediate follow-up event 10 minutes later is quiet (no duplicate storm).
        let follow = tracker.observe("t1", "bob", MON_BASE_UTC + 68 * SECS_PER_DAY + 600);
        assert!(!follow.triggered);

        // Cap enforcement: cap=4 never exceeded.
        for i in 0..10 {
            tracker.observe("t1", &format!("acct_{i}"), MON_BASE_UTC + 80 * SECS_PER_DAY + i * 60);
        }
        assert_eq!(tracker.len(), 4);
    }

    #[test]
    fn dim4_rolling_7d_and_30d_windows_match_quiet_warmup_and_cap() {
        let mut store = RollingWindowStore::new(4);

        // Warm-up: 5 days of traffic is insufficient for 7d (needs 14d) or 30d (needs 30d).
        for d in 0..5 {
            let s = store.record_and_score(
                "t1",
                "host-a:bytes_out",
                MON_BASE_UTC + d * SECS_PER_DAY,
                100_000_000.0,
                7,
                50_000_000.0,
                2.2,
            );
            assert!(!s.is_warm);
            assert!(!s.anomalous);
        }

        // Train steady 10 MiB/day for 30 days on host-exfil.
        for d in 0..30 {
            let ts = MON_BASE_UTC + d * SECS_PER_DAY;
            let s7 = store.record_and_score("t1", "host-exfil:bytes_out", ts, 10.0, 7, 100.0, 2.2);
            assert!(!s7.anomalous, "steady baseline day {d} must stay quiet");
        }

        // Quiet day 30: normal 10 MiB.
        let quiet_7d = store.record_and_score(
            "t1",
            "host-exfil:bytes_out",
            MON_BASE_UTC + 30 * SECS_PER_DAY,
            10.0,
            7,
            100.0,
            2.2,
        );
        assert!(quiet_7d.is_warm);
        assert!(!quiet_7d.anomalous);

        // Match (slow-and-low 7d exfiltration): 35 MiB/day for 7 days (never triggers a 10x single-day spike,
        // yet 7-day cumulative sum = 245 MiB vs 70 MiB expected = 3.5x!).
        let mut triggered_7d = false;
        for d in 31..38 {
            let s = store.record_and_score(
                "t1",
                "host-exfil:bytes_out",
                MON_BASE_UTC + d * SECS_PER_DAY,
                35.0,
                7,
                100.0,
                2.2,
            );
            if s.anomalous {
                triggered_7d = true;
                assert!(s.ratio >= 2.2);
                assert!(s.surprise_bits > 0.0);
            }
        }
        assert!(triggered_7d, "slow-and-low 7d cumulative exfil must trigger");

        // Match (slow-and-low 30d window): sustain 32 MiB/day across 30 days -> 30d sum surges.
        let mut triggered_30d = false;
        for d in 38..62 {
            let s = store.record_and_score(
                "t1",
                "host-exfil:bytes_out",
                MON_BASE_UTC + d * SECS_PER_DAY,
                32.0,
                30,
                500.0,
                2.2,
            );
            if s.anomalous {
                triggered_30d = true;
            }
        }
        assert!(triggered_30d, "slow-and-low 30d cumulative exfil must trigger");

        // Cap enforcement: cap=4 never exceeded.
        for i in 0..10 {
            store.record_and_score("t1", &format!("k{i}"), MON_BASE_UTC + 70 * SECS_PER_DAY + i, 5.0, 7, 100.0, 2.2);
        }
        assert_eq!(store.len(), 4);
    }

    #[test]
    fn dim5_beaconing_match_quiet_bursty_chronic_warmup_and_cap() {
        let mut store = BeaconStore::new(4);

        // Warm-up: only 6 samples (or immature subject with active_days=1) MUST NOT alert.
        for i in 0..6 {
            let s = store.observe("t1", "ws-01", "198.51.100.77", MON_BASE_UTC + i * 60, 10, 0.15);
            assert!(!s.is_warm);
            assert!(!s.anomalous);
        }
        for i in 0..20 {
            let s = store.observe("t1", "brand-new-host", "198.51.100.88", MON_BASE_UTC + i * 60, 1, 0.15);
            assert!(!s.is_warm);
            assert!(!s.anomalous);
        }

        // Match: C2 beacon every 60s ± 2s jitter over 18 callbacks on established host.
        let mut beacon_hit = None;
        let jitter = [0, 1, -1, 2, -2, 0, 1, -1, 2, 0, -1, 1, 0, -2, 2, 1, -1, 0];
        let mut ts = MON_BASE_UTC;
        for j in jitter {
            ts += 60 + j;
            let s = store.observe("t1", "ws-finance-04", "203.0.113.42", ts, 14, 0.15);
            if s.anomalous {
                beacon_hit = Some(s);
            }
        }
        let hit = beacon_hit.expect("periodic 60s±2s C2 beacon must trigger");
        assert!(hit.cv < 0.05);
        assert!(hit.surprise_bits >= 9.0);

        // Quiet / benign: bursty human browsing traffic (wildly varying intervals).
        let human_gaps = [5, 12, 480, 3, 2, 900, 17, 1400, 6, 45, 2200, 8, 9, 600, 11, 310, 4];
        let mut hts = MON_BASE_UTC;
        for g in human_gaps {
            hts += g;
            let s = store.observe("t1", "ws-finance-04", "cdn.example.com", hts, 14, 0.15);
            assert!(!s.anomalous, "bursty human traffic must not trigger beaconing: {s:?}");
        }

        // Quiet / benign chronic healthcheck active across 8 distinct days -> exempt.
        for d in 0..8 {
            for k in 0..4 {
                let ts_hc = MON_BASE_UTC + d * SECS_PER_DAY + k * 60;
                store.observe("t1", "app-01", "ntp.internal", ts_hc, 20, 0.15);
            }
        }
        let chronic = store.observe("t1", "app-01", "ntp.internal", MON_BASE_UTC + 8 * SECS_PER_DAY + 60, 20, 0.15);
        assert!(chronic.chronic_benign_exempt);
        assert!(!chronic.anomalous);

        // Cap enforcement: cap=4 never exceeded.
        for i in 0..10 {
            store.observe("t1", "host", &format!("dst-{i}"), MON_BASE_UTC + 20 * SECS_PER_DAY + i * 60, 14, 0.15);
        }
        assert_eq!(store.len(), 4);
    }

    #[test]
    fn dim6_ratio_mode_match_quiet_warmup_and_cap() {
        let mut store = RatioBaselineStore::new(4);

        // Warm-up: day 1 even with high ratio MUST NOT alert (insufficient windows/days).
        let cold = store.observe("t1", "del_reads:alice", MON_BASE_UTC, 3600, 50.0, 50.0, 20.0, 1.0, 3.0, 3);
        assert!(!cold.is_warm);
        assert!(!cold.anomalous);

        // Train 5 normal hourly windows across 5 days: ~2 deletes per 100 reads (ratio ~0.029).
        let mut store = RatioBaselineStore::new(4);
        for d in 0..5 {
            let ts = MON_BASE_UTC + d * SECS_PER_DAY;
            let s = store.observe("t1", "del_reads:alice", ts, 3600, 2.0, 100.0, 20.0, 1.0, 3.0, 3);
            assert!(!s.anomalous);
        }

        // Quiet: small denominator (< 20 reads) even with 4 deletes does NOT fire (min_denominator guard).
        let low_den = store.observe("t1", "del_reads:alice", MON_BASE_UTC + 5 * SECS_PER_DAY, 3600, 4.0, 5.0, 20.0, 1.0, 3.0, 3);
        assert!(!low_den.is_warm);
        assert!(!low_den.anomalous);

        // Quiet: normal day with 3 deletes / 100 reads.
        let quiet = store.observe("t1", "del_reads:alice", MON_BASE_UTC + 6 * SECS_PER_DAY, 3600, 3.0, 100.0, 20.0, 1.0, 3.0, 3);
        assert!(quiet.is_warm);
        assert!(!quiet.anomalous);

        // Match: mass deletion surge (45 deletes / 100 reads -> ~15x normal ratio!).
        let surge = store.observe("t1", "del_reads:alice", MON_BASE_UTC + 7 * SECS_PER_DAY, 3600, 45.0, 100.0, 20.0, 1.0, 3.0, 3);
        assert!(surge.is_warm);
        assert!(surge.anomalous, "mass delete:read surge must alert: {surge:?}");
        assert!(surge.ratio_multiplier >= 10.0);
        assert!(surge.surprise_bits >= 8.0);

        // Cap enforcement.
        for i in 0..10 {
            store.observe("t1", &format!("k{i}"), MON_BASE_UTC + 8 * SECS_PER_DAY + i, 3600, 1.0, 30.0, 20.0, 1.0, 3.0, 3);
        }
        assert_eq!(store.len(), 4);
    }

    #[test]
    fn dim7_absence_monitor_match_quiet_warmup_latch_and_cap() {
        let mut mon = AbsenceMonitor::new(4, 7, 20, 4.0, 15 * 60);

        // Warm-up: brand-new source seen only 3 times over 1 day MUST NOT alert when silent.
        for i in 0..3 {
            mon.record_heartbeat("t1", "new_sensor", MON_BASE_UTC + i * 300);
        }
        assert!(mon.check_absences(MON_BASE_UTC + 10 * SECS_PER_DAY).is_empty());

        // Train established firewall reporting every 15 minutes (900s) over 8 days (96/day = 768 ticks).
        let mut ts = MON_BASE_UTC;
        for _ in 0..(8 * 96) {
            mon.record_heartbeat("t1", "fw-edge-01", ts);
            ts += 900; // every 15 min
        }
        let final_hb = ts - 900;

        // Quiet: 30 min after last heartbeat (< 4x 15m = 60m) -> NO alert.
        assert!(mon.check_absences(final_hb + 30 * 60).is_empty());

        // Match: 90 min after last heartbeat (>= 60m learned grace) -> emits absence alert!
        let alerts = mon.check_absences(final_hb + 90 * 60);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].source_key, "fw-edge-01");
        assert!(alerts[0].surprise_bits >= 6.0);

        // Latch dedup: checking again during same outage does NOT duplicate alert.
        assert!(mon.check_absences(final_hb + 120 * 60).is_empty());

        // Recovery re-arms latch: fresh heartbeat clears latch; subsequent silence alerts again.
        let recovered_ts = final_hb + 130 * 60;
        mon.record_heartbeat("t1", "fw-edge-01", recovered_ts);
        assert!(mon.check_absences(recovered_ts + 20 * 60).is_empty());
        assert_eq!(mon.check_absences(recovered_ts + 95 * 60).len(), 1);

        // Cap enforcement: cap=4 never exceeded.
        for i in 0..10 {
            mon.record_heartbeat("t1", &format!("src-{i}"), recovered_ts + 1000 + i);
        }
        assert_eq!(mon.len(), 4);
    }

    #[test]
    fn dim8_cross_source_correlator_match_quiet_warmup_and_cap() {
        let mut corr = CrossSourceCorrelator::new(4, 2 * 3600, 3);

        // Warm-up: brand-new entity (active_days = 1 < 3) does NOT fire cross-source chain.
        let warm1 = CrossSourceObservation {
            tenant_id: "t1".into(),
            entity: "new_user@corp.com".into(),
            source_type: "okta".into(),
            family: "identity".into(),
            relation: "auth.user_asn".into(),
            object: "as64512".into(),
            event_time_utc_sec: MON_BASE_UTC,
            deviation_uid: Some("d-w1".into()),
            surprise_bits: 7.5,
            privileged: false,
            entity_active_days: 1,
        };
        let warm2 = CrossSourceObservation {
            source_type: "aws_cloudtrail".into(),
            family: "cloud_iam".into(),
            relation: "cloud.privileged_op".into(),
            object: "iam:policy_write".into(),
            event_time_utc_sec: MON_BASE_UTC + 300,
            deviation_uid: Some("d-w2".into()),
            privileged: true,
            ..warm1.clone()
        };
        assert!(corr.observe(&warm1).is_none());
        assert!(corr.observe(&warm2).is_none());

        // Match: established user Okta -> M365 -> AWS within 20 minutes produces full glass-box evidence!
        let step1 = CrossSourceObservation {
            tenant_id: "t1".into(),
            entity: "alice@corp.com".into(),
            source_type: "okta".into(),
            family: "identity".into(),
            relation: "auth.user_asn".into(),
            object: "as49981".into(),
            event_time_utc_sec: MON_BASE_UTC + 10_000,
            deviation_uid: Some("dev-okta-1".into()),
            surprise_bits: 8.2,
            privileged: false,
            entity_active_days: 21,
        };
        let step2 = CrossSourceObservation {
            source_type: "m365".into(),
            family: "saas".into(),
            relation: "custom.m365_inbox_rule".into(),
            object: "forward:external".into(),
            event_time_utc_sec: MON_BASE_UTC + 10_420,
            deviation_uid: Some("dev-m365-2".into()),
            surprise_bits: 9.1,
            privileged: true,
            ..step1.clone()
        };
        let step3 = CrossSourceObservation {
            source_type: "aws_cloudtrail".into(),
            family: "cloud_iam".into(),
            relation: "cloud.privileged_op".into(),
            object: "iam:create_access_key".into(),
            event_time_utc_sec: MON_BASE_UTC + 11_100,
            deviation_uid: Some("dev-aws-3".into()),
            surprise_bits: 11.4,
            privileged: true,
            ..step1.clone()
        };
        assert!(corr.observe(&step1).is_none(), "single source cannot correlate alone");
        let ev2 = corr.observe(&step2).expect("Okta -> M365 must correlate");
        assert_eq!(ev2.distinct_sources, vec!["okta", "m365"]);
        let ev3 = corr.observe(&step3).expect("Okta -> M365 -> AWS must correlate");
        assert_eq!(ev3.distinct_sources, vec!["okta", "m365", "aws_cloudtrail"]);
        assert_eq!(ev3.distinct_planes, vec!["idp", "saas_collab", "cloud_iam"]);
        assert_eq!(ev3.span_secs, 1100);
        assert_eq!(ev3.steps.len(), 3);
        assert_eq!(ev3.steps[1].delta_from_prev_secs, 420);
        assert_eq!(ev3.steps[2].delta_from_prev_secs, 680);
        assert!(ev3.progression.contains("okta (idp) -> m365 (saas_collab) -> aws_cloudtrail (cloud_iam)"));

        // Quiet: single-source repeated events NEVER emit cross-source evidence.
        let single_a = CrossSourceObservation {
            entity: "single_src_user".into(),
            source_type: "okta".into(),
            event_time_utc_sec: MON_BASE_UTC + 20_000,
            deviation_uid: Some("s1".into()),
            ..step1.clone()
        };
        let single_b = CrossSourceObservation {
            relation: "auth.user_app".into(),
            event_time_utc_sec: MON_BASE_UTC + 20_120,
            deviation_uid: Some("s2".into()),
            ..single_a.clone()
        };
        assert!(corr.observe(&single_a).is_none());
        assert!(corr.observe(&single_b).is_none());

        // Quiet: events outside the 2-hour correlation window do NOT correlate.
        let far_aws = CrossSourceObservation {
            source_type: "aws_cloudtrail".into(),
            family: "cloud_iam".into(),
            relation: "cloud.principal_service".into(),
            event_time_utc_sec: MON_BASE_UTC + 20_000 + 4 * 3600,
            deviation_uid: Some("s3".into()),
            ..single_a.clone()
        };
        assert!(corr.observe(&far_aws).is_none());

        // Cap enforcement: cap=4 never exceeded.
        for i in 0..10 {
            let o = CrossSourceObservation {
                entity: format!("ent_{i}"),
                event_time_utc_sec: MON_BASE_UTC + 50_000 + i * 10,
                ..step1.clone()
            };
            corr.observe(&o);
        }
        assert_eq!(corr.len(), 4);
    }

    #[test]
    fn fable_p1_8_ratio_numerator_only_window_resets_cleanly_on_rollover() {
        let mut tracker = RatioBaselineTracker::new(3600);
        // Warm up 5 clean windows across 5 days: 1/100 ratio.
        for d in 0..5 {
            let s = tracker.observe(
                MON_BASE_UTC + d * SECS_PER_DAY,
                1.0,
                100.0,
                20.0,
                1.0,
                3.0,
                3,
            );
            assert!(!s.anomalous);
        }

        // Window A (hour 1): 50 numerator events and ZERO denominator events!
        let win_a = tracker.observe(
            MON_BASE_UTC + 6 * SECS_PER_DAY,
            50.0,
            0.0,
            20.0,
            1.0,
            3.0,
            3,
        );
        assert!(!win_a.anomalous);
        assert_eq!(win_a.numerator, 50.0);
        assert_eq!(win_a.denominator, 0.0);

        // Window B (hour 2): 0 numerator events and 100 denominator events.
        // Window A's 50 numerator events MUST NOT leak into Window B!
        let win_b = tracker.observe(
            MON_BASE_UTC + 6 * SECS_PER_DAY + 3600,
            0.0,
            100.0,
            20.0,
            1.0,
            3.0,
            3,
        );
        assert!(win_b.is_warm);
        assert_eq!(win_b.numerator, 0.0, "numerator from zero-denominator window leaked!");
        assert_eq!(win_b.denominator, 100.0);
        assert!(
            win_b.observed_ratio < 0.02,
            "expected ~0.0098 smoothed ratio, got {}",
            win_b.observed_ratio
        );
        assert!(!win_b.anomalous, "clean window must not falsely alert: {win_b:?}");
    }

    #[test]
    fn fable_p1_10_rolling_30d_disjoint_baseline_catches_sustained_moderate_1_8x_increase() {
        let mut win = RollingWindow30d::new();
        // Train 38 clean baseline days at 10.0/day -> baseline_30d has >= 8 strictly disjoint days.
        for d in 0..38 {
            win.record(MON_BASE_UTC + d * SECS_PER_DAY, 10.0);
        }
        let quiet = win.score_window(MON_BASE_UTC + 37 * SECS_PER_DAY, 30, 100.0, 1.6);
        assert!(quiet.is_warm, "30d window should be warm after 38 days: {quiet:?}");
        assert!(!quiet.anomalous);
        assert!((quiet.expected_sum - 300.0).abs() < 1.0);

        // Sustained moderate 1.8x increase (18.0/day — BELOW the 2.0x single-day excursion freeze!)
        // for 29 days (days 38..=66). Because baseline_30d only ingests days <= D-30, ZERO of the
        // elevated days leak into the 30-day expectation!
        let mut last = quiet;
        for d in 38..67 {
            let ts = MON_BASE_UTC + d * SECS_PER_DAY;
            win.record(ts, 18.0);
            last = win.score_window(ts, 30, 100.0, 1.6);
        }
        assert!(
            (last.expected_sum - 300.0).abs() < 1.0,
            "30d baseline was poisoned by its own observation window: expected ~300, got {}",
            last.expected_sum
        );
        assert!(
            last.ratio >= 1.75,
            "expected sustained ~1.77x ratio, got {}",
            last.ratio
        );
        assert!(
            last.anomalous,
            "sustained moderate 1.8x slow-and-low increase must trigger 30d detector: {last:?}"
        );
    }

    #[test]
    fn fable_p1_21_cross_source_correlator_o1_fair_eviction_under_saturation() {
        let mut corr = CrossSourceCorrelator::new(64, DEFAULT_CROSS_SOURCE_WINDOW_SECS, 3);
        // Establish 4 entities for quiet tenant B with learned routine transitions.
        for i in 0..4 {
            let ent = format!("tenant_b_user_{i}@corp.com");
            for d in 0..2i64 {
                let ts = MON_BASE_UTC + d * SECS_PER_DAY;
                let _ = corr.observe(&CrossSourceObservation {
                    tenant_id: "tenant-b".into(),
                    entity: ent.clone(),
                    source_type: "okta".into(),
                    family: "identity".into(),
                    relation: "auth.user_app".into(),
                    object: "o365".into(),
                    event_time_utc_sec: ts,
                    deviation_uid: None,
                    surprise_bits: 4.5,
                    privileged: false,
                    entity_active_days: 15,
                });
                let _ = corr.observe(&CrossSourceObservation {
                    tenant_id: "tenant-b".into(),
                    entity: ent.clone(),
                    source_type: "m365".into(),
                    family: "saas".into(),
                    relation: "saas.file_read".into(),
                    object: "doc".into(),
                    event_time_utc_sec: ts + 60,
                    deviation_uid: None,
                    surprise_bits: 4.5,
                    privileged: false,
                    entity_active_days: 15,
                });
            }
        }
        // Flood 4,000 ephemeral entities from noisy tenant A under cap=64.
        for i in 0..4_000usize {
            let _ = corr.observe(&CrossSourceObservation {
                tenant_id: "noisy-tenant-a".into(),
                entity: format!("ephemeral-{i}@noisy.io"),
                source_type: "okta".into(),
                family: "identity".into(),
                relation: "auth.user_asn".into(),
                object: "as1".into(),
                event_time_utc_sec: MON_BASE_UTC + 3 * SECS_PER_DAY + (i as i64),
                deviation_uid: None,
                surprise_bits: 5.0,
                privileged: false,
                entity_active_days: 5,
            });
        }
        assert!(corr.len() <= 64, "cap must hold strictly under churn");
        // All 4 established tenant-B entities MUST survive noisy tenant-A flood!
        for i in 0..4 {
            let key = ("tenant-b".to_string(), format!("tenant_b_user_{i}@corp.com"));
            assert!(
                corr.entities.contains_key(&key),
                "noisy tenant A must never evict quiet tenant B entity {i}"
            );
        }
        corr.assert_evictor_invariants();
    }

    #[test]
    fn fable_p2_21_cross_source_correlator_remove_and_reinsert_invariants() {
        let mut corr = CrossSourceCorrelator::new(16, DEFAULT_CROSS_SOURCE_WINDOW_SECS, 3);
        let mut rng: u64 = 0xD1B5_4A32_D192_ED03;
        let mut next_u64 = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };

        for step in 0..2_000u64 {
            let tid = format!("tenant-{}", next_u64() % 10);
            let ent = format!("user-{}@corp.com", next_u64() % 24);
            if next_u64() % 3 == 0 {
                let _ = corr.remove_entity(&tid, &ent);
            } else {
                let _ = corr.observe(&CrossSourceObservation {
                    tenant_id: tid,
                    entity: ent,
                    source_type: "okta".into(),
                    family: "identity".into(),
                    relation: "auth.user_asn".into(),
                    object: "as1".into(),
                    event_time_utc_sec: MON_BASE_UTC + (step as i64) * 10,
                    deviation_uid: None,
                    surprise_bits: 5.0,
                    privileged: false,
                    entity_active_days: 10,
                });
            }
            assert!(corr.len() <= 16);
            corr.assert_evictor_invariants();
        }
    }
}
