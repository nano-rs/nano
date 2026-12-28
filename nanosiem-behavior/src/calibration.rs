// SPDX-License-Identifier: AGPL-3.0-or-later

//! Per-stratum shadow quantile calibration for `live` bake-in detection rules
//! and custom/shadow behavioral baselines (`NAN-6167`, `v2.7.4`).
//!
//! # Architecture & Invariants
//! 1. **Pure Rust, zero ML/ONNX:** Fixed-capacity exponentially decayed, trimmed
//!    weighted empirical quantile sketches per stratum. Zero `NaN`/`Inf` outputs
//!    and panic-free on arbitrary or adversarial inputs.
//! 2. **Strict tenant isolation:** Strata are partitioned by `tenant_id` in
//!    separate [`TenantCalibrationPartition`] tables. Hierarchical fallback
//!    (`Fine -> TargetSourceClass -> Target -> TenantGlobal`) NEVER crosses a
//!    `tenant_id` boundary.
//! 3. **Bounded `O(1)` memory at 20 TB/day:** Hard ceilings on tenants
//!    (`max_tenants`), strata per tenant (`max_strata_per_tenant`), and samples
//!    per stratum (`max_samples_per_stratum`). High-cardinality stratum floods
//!    evict low-frequency / stale fine strata via LFU+LRU while preserving coarse
//!    fallback strata.
//! 4. **Burst-poisoning resistance:** Top and bottom `trimmed_fraction` of
//!    decayed cumulative mass is trimmed before computing empirical quantiles
//!    (`p50`, `p90`, `p95`, `p99`, `p995`), stabilizing threshold recommendations
//!    and projected FP rates under skewed bursts.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::definitions::BaselineDefinitionMode;

/// Current serialization format version for [`StratumCalibrationSnapshot`].
///
/// Version 2 stores self-referenced sample weights (decayed strictly at evaluation
/// time, never pre-decayed against `last_event_time_ms`). Legacy v1 snapshots are
/// rejected fail-closed on reload (`Fable P2-32`).
pub const CALIBRATION_SNAPSHOT_VERSION: u32 = 2;

/// Default maximum distinct tenants held concurrently in memory.
pub const DEFAULT_MAX_CALIBRATION_TENANTS: usize = 256;
/// Hard upper bound on `max_tenants`.
pub const HARD_MAX_CALIBRATION_TENANTS: usize = 4_096;

/// Default maximum strata held per tenant partition.
pub const DEFAULT_MAX_STRATA_PER_TENANT: usize = 512;
/// Hard upper bound on `max_strata_per_tenant`.
pub const HARD_MAX_STRATA_PER_TENANT: usize = 4_096;

/// Default maximum weighted quantile buckets stored per stratum (`2,160` = 90 days
/// * 24 UTC hours so full 7d, 30d, and 90d calibration windows retain every hourly
/// bucket without capacity eviction; `Fable P1-35`).
pub const DEFAULT_MAX_SAMPLES_PER_STRATUM: usize = 2_160;
/// Hard upper bound on `max_samples_per_stratum`.
pub const HARD_MAX_SAMPLES_PER_STRATUM: usize = 4_096;

/// Default exponential decay half-life (7 days in seconds, true UTC event time).
pub const DEFAULT_HALF_LIFE_SECS: f64 = 7.0 * 86_400.0;

/// Default symmetric tail trim fraction (2% bottom + 2% top weight trimmed).
/// Keeps trimmed quantiles resistant to small upper-tail bursts while ensuring
/// untrimmed exceedance of `p99` stays honest and within the 5% promotion ceiling.
pub const DEFAULT_TRIMMED_FRACTION: f64 = 0.02;

/// Default minimum raw observations required for promotion readiness.
pub const DEFAULT_MIN_SAMPLES_REQUIRED: u64 = 30;

/// Default minimum effective decayed weight required for promotion readiness.
pub const DEFAULT_MIN_EFFECTIVE_WEIGHT: f64 = 15.0;

/// Default target false-positive rate (1% -> p99 recommended threshold).
pub const DEFAULT_TARGET_FP_RATE: f64 = 0.01;

/// Default maximum projected FP rate permitted for `ready_for_promotion = true`.
pub const DEFAULT_MAX_PROMOTION_FP_RATE: f64 = 0.05;

/// Wildcard token used for rolled-up fallback stratum dimensions.
pub const WILDCARD_STRATUM: &str = "*";

/// Minimum non-negligible sample weight kept before pruning during compaction.
const MIN_RETAINED_WEIGHT: f64 = 1e-6;

/// Milliseconds per UTC hour and UTC day.
const MS_PER_HOUR: i64 = 3_600_000;

/// Maximum forward clock skew tolerated by [`StratumCalibrator::record_observation_at`]
/// before rejecting an untrusted future-dated observation (`5 minutes`, `Fable P1-15`).
pub const MAX_CALIBRATION_FUTURE_SKEW_MS: i64 = 5 * 60 * 1_000;

/// Select the dimensionally consistent calibration observation value for a
/// baseline definition mode so recorded observations match the mode's threshold
/// unit (`surprise_bits`, `distinct_objects`, `events_per_window`, `volume_units`, `ratio`).
pub fn calibration_measurement_for_mode(
    mode: BaselineDefinitionMode,
    surprise_bits: f64,
    observed: f64,
) -> Option<f64> {
    let v = match mode {
        BaselineDefinitionMode::Categorical => {
            if surprise_bits.is_finite() && surprise_bits >= 0.0 {
                surprise_bits
            } else {
                return None;
            }
        }
        BaselineDefinitionMode::Cardinality
        | BaselineDefinitionMode::RateBurst
        | BaselineDefinitionMode::Volume
        | BaselineDefinitionMode::Ratio => {
            if observed.is_finite() && observed >= 0.0 {
                observed
            } else {
                return None;
            }
        }
    };
    v.is_finite().then_some(v)
}

/// Canonical measurement unit name matching [`calibration_measurement_for_mode`].
pub const fn calibration_unit_for_mode(mode: BaselineDefinitionMode) -> &'static str {
    match mode {
        BaselineDefinitionMode::Categorical => "surprise_bits",
        BaselineDefinitionMode::Cardinality => "distinct_objects",
        BaselineDefinitionMode::RateBurst => "events_per_window",
        BaselineDefinitionMode::Volume => "volume_units",
        BaselineDefinitionMode::Ratio => "ratio",
    }
}

/// Fail-closed source visibility predicate matching `episodes::episode_visible_to_scope`:
/// when a viewer has ANY denied sources, empty, wildcard (`*`), `"unknown"`,
/// `UNRESOLVED_SOURCE_SENTINEL`, and denied sources are all rejected.
pub fn is_source_denied_or_unresolved(source: &str, denied_sources: &BTreeSet<String>) -> bool {
    if denied_sources.is_empty() {
        return false;
    }
    let norm = source.trim().to_lowercase();
    norm.is_empty()
        || norm == WILDCARD_STRATUM
        || norm == "unknown"
        || norm == nanosiem_core::auth::UNRESOLVED_SOURCE_SENTINEL
        || denied_sources.contains(&norm)
}

/// Target surface being shadow-calibrated.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum CalibrationTargetKind {
    LiveRule,
    CustomBaseline,
}

impl CalibrationTargetKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LiveRule => "live_rule",
            Self::CustomBaseline => "custom_baseline",
        }
    }
}

/// Coarse event-rate cadence band for stratifying noisy vs quiet workloads.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum CadenceBand {
    Low,
    Medium,
    High,
    Burst,
    #[default]
    All,
}

impl CadenceBand {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Burst => "burst",
            Self::All => "all",
        }
    }

    /// Classify an hourly observation rate into a stable cadence band.
    pub fn from_hourly_rate(events_per_hour: f64) -> Self {
        if !events_per_hour.is_finite() || events_per_hour <= 0.0 {
            Self::Low
        } else if events_per_hour < 10.0 {
            Self::Low
        } else if events_per_hour <= 500.0 {
            Self::Medium
        } else if events_per_hour <= 5_000.0 {
            Self::High
        } else {
            Self::Burst
        }
    }

    /// Parse an optional query/wire cadence label into a [`CadenceBand`].
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "low" => Some(Self::Low),
            "medium" | "med" => Some(Self::Medium),
            "high" => Some(Self::High),
            "burst" => Some(Self::Burst),
            "all" | "*" => Some(Self::All),
            _ => None,
        }
    }
}

/// Asset/entity criticality tier for stratified calibration.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum EntityTier {
    Tier0,
    Tier1,
    Standard,
    Service,
    #[default]
    All,
}

impl EntityTier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tier0 => "tier0",
            Self::Tier1 => "tier1",
            Self::Standard => "standard",
            Self::Service => "service",
            Self::All => "all",
        }
    }

    /// Parse an optional tier label (matching `baseline_entity_tags.tier`).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "tier0" | "tier_0" | "crown_jewel" => Some(Self::Tier0),
            "tier1" | "tier_1" | "privileged" => Some(Self::Tier1),
            "standard" | "normal" | "user" | "host" => Some(Self::Standard),
            "service" | "machine" | "workload" | "bot" => Some(Self::Service),
            "all" | "*" => Some(Self::All),
            _ => None,
        }
    }
}

/// Level in the strictly intra-tenant hierarchical fallback chain that supplied
/// the quantile estimate.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum StratumFallbackLevel {
    /// Exact `(tenant, target, source_type, class_uid, cadence_band, entity_tier)`.
    Fine,
    /// `(tenant, target, source_type, class_uid, *, *)`.
    TargetSourceClass,
    /// `(tenant, target, *, 0, *, *)`.
    Target,
    /// `(tenant, *, *, 0, *, *)` (still strictly isolated to `tenant_id`).
    TenantGlobal,
    /// No samples observed at any level inside this tenant.
    Insufficient,
}

impl StratumFallbackLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fine => "fine",
            Self::TargetSourceClass => "target_source_class",
            Self::Target => "target",
            Self::TenantGlobal => "tenant_global",
            Self::Insufficient => "insufficient",
        }
    }
}

/// Canonical measurement unit partitioning calibration strata & tenant-global fallback
/// so incompatible units (surprise bits vs distinct objects vs event counts vs volume)
/// NEVER mix in the same distribution (`Fable P1-14`).
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum CalibrationUnit {
    #[default]
    SurpriseBits,
    DistinctObjects,
    EventsPerWindow,
    VolumeUnits,
    Ratio,
    MatchEvents,
}

impl CalibrationUnit {
    pub const fn from_baseline_mode(mode: BaselineDefinitionMode) -> Self {
        match mode {
            BaselineDefinitionMode::Categorical => Self::SurpriseBits,
            BaselineDefinitionMode::Cardinality => Self::DistinctObjects,
            BaselineDefinitionMode::RateBurst => Self::EventsPerWindow,
            BaselineDefinitionMode::Volume => Self::VolumeUnits,
            BaselineDefinitionMode::Ratio => Self::Ratio,
        }
    }

    pub const fn default_for_target_kind(kind: CalibrationTargetKind) -> Self {
        match kind {
            CalibrationTargetKind::LiveRule => Self::MatchEvents,
            CalibrationTargetKind::CustomBaseline => Self::SurpriseBits,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SurpriseBits => "surprise_bits",
            Self::DistinctObjects => "distinct_objects",
            Self::EventsPerWindow => "events_per_window",
            Self::VolumeUnits => "volume_units",
            Self::Ratio => "ratio",
            Self::MatchEvents => "match_events",
        }
    }
}

/// Canonical per-stratum calibration key.
///
/// Captures `(tenant_id, target_kind, unit, target_id, log_source, class_uid,
/// cadence_band, entity_tier)` and provides a strictly tenant-preserving and
/// unit-preserving hierarchical fallback chain.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct StratumKey {
    pub tenant_id: String,
    pub target_kind: CalibrationTargetKind,
    #[serde(default)]
    pub unit: CalibrationUnit,
    pub target_id: String,
    /// Canonical OCSF log source identifier (wire field `logSource`, accepting
    /// legacy `sourceType` alias on deserialization).
    #[serde(rename = "logSource", alias = "sourceType")]
    pub source_type: String,
    pub class_uid: u32,
    pub cadence_band: CadenceBand,
    pub entity_tier: EntityTier,
}

fn normalize_key_token(raw: &str, fallback: &str, max_len: usize) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return fallback.to_string();
    }
    trimmed
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| c.to_ascii_lowercase())
        .take(max_len)
        .collect()
}

impl StratumKey {
    pub fn new(
        tenant_id: &str,
        target_kind: CalibrationTargetKind,
        target_id: &str,
        source_type: &str,
        class_uid: u32,
        cadence_band: CadenceBand,
        entity_tier: EntityTier,
    ) -> Self {
        Self::new_with_unit(
            tenant_id,
            target_kind,
            CalibrationUnit::default_for_target_kind(target_kind),
            target_id,
            source_type,
            class_uid,
            cadence_band,
            entity_tier,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_unit(
        tenant_id: &str,
        target_kind: CalibrationTargetKind,
        unit: CalibrationUnit,
        target_id: &str,
        source_type: &str,
        class_uid: u32,
        cadence_band: CadenceBand,
        entity_tier: EntityTier,
    ) -> Self {
        Self {
            tenant_id: normalize_key_token(tenant_id, "default", 128),
            target_kind,
            unit,
            target_id: normalize_key_token(target_id, WILDCARD_STRATUM, 160),
            source_type: normalize_key_token(source_type, WILDCARD_STRATUM, 128),
            class_uid,
            cadence_band,
            entity_tier,
        }
    }

    /// Build a target-level key `(tenant, target_kind, default_unit, target_id, "*", 0, All, All)`.
    pub fn for_target(
        tenant_id: &str,
        target_kind: CalibrationTargetKind,
        target_id: &str,
    ) -> Self {
        Self::for_target_with_unit(
            tenant_id,
            target_kind,
            CalibrationUnit::default_for_target_kind(target_kind),
            target_id,
        )
    }

    /// Build a unit-specific target-level key.
    pub fn for_target_with_unit(
        tenant_id: &str,
        target_kind: CalibrationTargetKind,
        unit: CalibrationUnit,
        target_id: &str,
    ) -> Self {
        Self::new_with_unit(
            tenant_id,
            target_kind,
            unit,
            target_id,
            WILDCARD_STRATUM,
            0,
            CadenceBand::All,
            EntityTier::All,
        )
    }

    /// Strictly intra-tenant AND unit-preserving fallback chain ordered from finest to coarsest:
    /// 1. `Fine`: exact stratum
    /// 2. `TargetSourceClass`: `(tenant, target_kind, unit, target_id, log_source, class_uid, All, All)`
    /// 3. `Target`: `(tenant, target_kind, unit, target_id, "*", 0, All, All)`
    /// 4. `TenantGlobal`: `(tenant, target_kind, unit, "*", "*", 0, All, All)`
    ///
    /// Every element preserves `self.tenant_id` AND `self.unit` verbatim.
    pub fn fallback_chain(&self) -> [(StratumFallbackLevel, StratumKey); 4] {
        let fine = self.clone();
        let target_source_class = StratumKey {
            tenant_id: self.tenant_id.clone(),
            target_kind: self.target_kind,
            unit: self.unit,
            target_id: self.target_id.clone(),
            source_type: self.source_type.clone(),
            class_uid: self.class_uid,
            cadence_band: CadenceBand::All,
            entity_tier: EntityTier::All,
        };
        let target = StratumKey {
            tenant_id: self.tenant_id.clone(),
            target_kind: self.target_kind,
            unit: self.unit,
            target_id: self.target_id.clone(),
            source_type: WILDCARD_STRATUM.to_string(),
            class_uid: 0,
            cadence_band: CadenceBand::All,
            entity_tier: EntityTier::All,
        };
        let tenant_global = StratumKey {
            tenant_id: self.tenant_id.clone(),
            target_kind: self.target_kind,
            unit: self.unit,
            target_id: WILDCARD_STRATUM.to_string(),
            source_type: WILDCARD_STRATUM.to_string(),
            class_uid: 0,
            cadence_band: CadenceBand::All,
            entity_tier: EntityTier::All,
        };
        [
            (StratumFallbackLevel::Fine, fine),
            (StratumFallbackLevel::TargetSourceClass, target_source_class),
            (StratumFallbackLevel::Target, target),
            (StratumFallbackLevel::TenantGlobal, tenant_global),
        ]
    }

    /// True if this key is a coarse target or tenant-global fallback key.
    pub fn is_coarse_fallback(&self) -> bool {
        self.source_type == WILDCARD_STRATUM
            && self.class_uid == 0
            && self.cadence_band == CadenceBand::All
            && self.entity_tier == EntityTier::All
    }

    /// True if this key represents the tenant-global fallback bucket.
    pub fn is_tenant_global(&self) -> bool {
        self.target_id == WILDCARD_STRATUM && self.is_coarse_fallback()
    }
}

/// Empirical trimmed quantiles computed from a stratum's decayed score distribution.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CalibrationQuantiles {
    pub p50: f64,
    pub p90: f64,
    pub p95: f64,
    pub p99: f64,
    pub p995: f64,
}

/// Output readiness and promotion recommendation for a calibrated target stratum.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CalibrationReadiness {
    pub stratum_requested: StratumKey,
    pub stratum_used: StratumKey,
    pub fallback_level: StratumFallbackLevel,
    pub sample_count: u64,
    pub effective_sample_weight: f64,
    pub min_samples_required: u64,
    pub ready_for_promotion: bool,
    pub recommended_threshold: f64,
    /// Unlabeled empirical threshold exceedance rate used for promotion gating
    /// (conservative maximum of full-window untrimmed exceedance and recent 30%
    /// chronological held-out exceedance; distinct from analyst-labeled `dispositionFpRate`).
    pub projected_fp_rate: f64,
    /// Unlabeled untrimmed empirical threshold exceedance across the evaluated window.
    #[serde(default)]
    pub empirical_exceedance_rate: f64,
    /// Independent chronological held-out validation exceedance (recent 30% split
    /// scored against threshold fit on earlier 70% split), when sample count permits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_out_exceedance_rate: Option<f64>,
    pub quantiles: CalibrationQuantiles,
    pub trimmed_fraction: f64,
    pub warning_notes: Vec<String>,
}

/// Bounded configuration for [`StratumCalibrator`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CalibrationConfig {
    pub max_tenants: usize,
    pub max_strata_per_tenant: usize,
    pub max_samples_per_stratum: usize,
    pub half_life_secs: f64,
    pub trimmed_fraction: f64,
    pub min_samples_required: u64,
    pub min_effective_weight: f64,
    pub target_fp_rate: f64,
    pub max_projected_fp_rate_for_promotion: f64,
}

impl Default for CalibrationConfig {
    fn default() -> Self {
        Self {
            max_tenants: DEFAULT_MAX_CALIBRATION_TENANTS,
            max_strata_per_tenant: DEFAULT_MAX_STRATA_PER_TENANT,
            max_samples_per_stratum: DEFAULT_MAX_SAMPLES_PER_STRATUM,
            half_life_secs: DEFAULT_HALF_LIFE_SECS,
            trimmed_fraction: DEFAULT_TRIMMED_FRACTION,
            min_samples_required: DEFAULT_MIN_SAMPLES_REQUIRED,
            min_effective_weight: DEFAULT_MIN_EFFECTIVE_WEIGHT,
            target_fp_rate: DEFAULT_TARGET_FP_RATE,
            max_projected_fp_rate_for_promotion: DEFAULT_MAX_PROMOTION_FP_RATE,
        }
    }
}

impl CalibrationConfig {
    /// Clamp every config knob into safe, bounded, finite operating limits.
    pub fn sanitized(mut self) -> Self {
        self.max_tenants = self.max_tenants.clamp(1, HARD_MAX_CALIBRATION_TENANTS);
        self.max_strata_per_tenant = self
            .max_strata_per_tenant
            .clamp(4, HARD_MAX_STRATA_PER_TENANT);
        self.max_samples_per_stratum = self
            .max_samples_per_stratum
            .clamp(8, HARD_MAX_SAMPLES_PER_STRATUM);
        if !self.half_life_secs.is_finite() || self.half_life_secs < 60.0 {
            self.half_life_secs = DEFAULT_HALF_LIFE_SECS;
        }
        self.trimmed_fraction = if self.trimmed_fraction.is_finite() {
            self.trimmed_fraction.clamp(0.0, 0.25)
        } else {
            DEFAULT_TRIMMED_FRACTION
        };
        self.min_samples_required = self.min_samples_required.max(1);
        self.min_effective_weight = if self.min_effective_weight.is_finite() {
            self.min_effective_weight.clamp(1.0, self.min_samples_required as f64)
        } else {
            DEFAULT_MIN_EFFECTIVE_WEIGHT.min(self.min_samples_required as f64)
        };
        self.target_fp_rate = if self.target_fp_rate.is_finite() {
            self.target_fp_rate.clamp(0.001, 0.25)
        } else {
            DEFAULT_TARGET_FP_RATE
        };
        self.max_projected_fp_rate_for_promotion =
            if self.max_projected_fp_rate_for_promotion.is_finite() {
                self.max_projected_fp_rate_for_promotion.clamp(0.001, 0.5)
            } else {
                DEFAULT_MAX_PROMOTION_FP_RATE
            };
        self
    }
}

fn default_sample_obs_count() -> u64 {
    1
}

/// Maximum retained distinct UTC-hour buckets per stratum (`2,160` = full 90-day
/// hourly coverage without silently discarding valid in-window history; `Fable P1-35`).
const MAX_RETAINED_TIME_BUCKETS: usize = 2_160;

/// One weighted point in a stratum's bounded per-day quantile sketch.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct WeightedSample {
    pub value: f64,
    pub weight: f64,
    /// Latest UTC event timestamp represented by this point (`max_event_time_ms`).
    pub event_time_ms: i64,
    /// Earliest UTC event timestamp represented by this point so rolling window
    /// boundaries never admit an expired sample merged inside the same day.
    #[serde(default)]
    pub min_event_time_ms: i64,
    #[serde(default = "default_sample_obs_count")]
    pub obs_count: u64,
}

impl WeightedSample {
    #[inline]
    fn effective_min_time_ms(&self) -> i64 {
        if self.min_event_time_ms == 0 && self.event_time_ms != 0 {
            self.event_time_ms
        } else {
            self.min_event_time_ms.min(self.event_time_ms)
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct MergeCandidate {
    cost: f64,
    left: usize,
    right: usize,
    left_gen: u32,
    right_gen: u32,
}

impl PartialEq for MergeCandidate {
    fn eq(&self, other: &Self) -> bool {
        self.cost.to_bits() == other.cost.to_bits()
            && self.left == other.left
            && self.right == other.right
    }
}

impl Eq for MergeCandidate {}

impl PartialOrd for MergeCandidate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for MergeCandidate {
    fn cmp(&self, other: &Self) -> Ordering {
        // Min-heap ordering: smallest cost popped first, deterministic index tie-break.
        other
            .cost
            .total_cmp(&self.cost)
            .then_with(|| other.left.cmp(&self.left))
            .then_with(|| other.right.cmp(&self.right))
    }
}

/// Overflow-resistant weighted mean of two finite values with positive weights.
fn safe_weighted_mean(a_val: f64, a_w: f64, b_val: f64, b_w: f64) -> Option<f64> {
    let total_w = a_w + b_w;
    if !a_val.is_finite() || !b_val.is_finite() || !total_w.is_finite() || total_w <= 0.0 {
        return None;
    }
    let ratio_b = (b_w / total_w).clamp(0.0, 1.0);
    let diff = b_val - a_val;
    let cand = if diff.is_finite() {
        a_val + diff * ratio_b
    } else {
        let ratio_a = (a_w / total_w).clamp(0.0, 1.0);
        a_val * ratio_a + b_val * ratio_b
    };
    cand.is_finite().then_some(cand)
}

fn utc_hour_bucket(ts_ms: i64) -> i64 {
    ts_ms.div_euclid(MS_PER_HOUR)
}

fn adjacent_merge_cost(a: WeightedSample, b: WeightedSample) -> f64 {
    let raw_gap = (b.value - a.value).abs();
    let gap = if raw_gap.is_finite() {
        raw_gap
    } else {
        f64::MAX / 4.0
    };
    let combined_w = (a.weight + b.weight).max(MIN_RETAINED_WEIGHT);
    let base = gap * combined_w;
    // Break equal-value merge ties by temporal proximity so identical scores
    // merge with their nearest-in-time neighbors, preserving chronological
    // resolution within each time bucket.
    let dt_tie = (a.event_time_ms.abs_diff(b.event_time_ms) as f64) * 1e-12;
    let total = base + dt_tie;
    if total.is_finite() {
        total
    } else {
        f64::MAX / 4.0
    }
}

/// Compress a single time-bucket sample vector down to `<= target_len` points in
/// `O(M log M)` via a min-heap + doubly-linked index array. Each sample's weight is
/// self-referenced to its own `event_time_ms`, so merging decays the older point to
/// `max(a.event_time_ms, b.event_time_ms)` (multiplicatively exact under exponential
/// decay!) while preserving `[min_event_time_ms, event_time_ms]`.
fn compress_single_bucket_vec(
    samples: &mut Vec<WeightedSample>,
    target_len: usize,
    half_life_secs: f64,
) {
    samples
        .retain(|s| s.value.is_finite() && s.weight.is_finite() && s.weight >= MIN_RETAINED_WEIGHT);
    let n = samples.len();
    let cap = target_len.max(1);
    if n <= cap || n < 2 {
        return;
    }
    samples.sort_by(|a, b| {
        a.value
            .total_cmp(&b.value)
            .then_with(|| a.event_time_ms.cmp(&b.event_time_ms))
    });

    let mut nodes = std::mem::take(samples);
    let mut alive = vec![true; n];
    let mut gens = vec![0u32; n];
    let mut prev: Vec<Option<usize>> = (0..n).map(|i| i.checked_sub(1)).collect();
    let mut next: Vec<Option<usize>> = (0..n).map(|i| (i + 1 < n).then_some(i + 1)).collect();

    let mut heap = BinaryHeap::with_capacity(n);
    for i in 0..(n - 1) {
        heap.push(MergeCandidate {
            cost: adjacent_merge_cost(nodes[i], nodes[i + 1]),
            left: i,
            right: i + 1,
            left_gen: 0,
            right_gen: 0,
        });
    }

    let mut remaining = n;
    while remaining > cap {
        let Some(cand) = heap.pop() else {
            break;
        };
        if !alive[cand.left]
            || !alive[cand.right]
            || gens[cand.left] != cand.left_gen
            || gens[cand.right] != cand.right_gen
            || next[cand.left] != Some(cand.right)
        {
            continue;
        }
        let a = nodes[cand.left];
        let b = nodes[cand.right];
        let t_max = a.event_time_ms.max(b.event_time_ms);
        let wa = a.weight
            * StratumState::decay_factor(t_max.saturating_sub(a.event_time_ms), half_life_secs);
        let wb = b.weight
            * StratumState::decay_factor(t_max.saturating_sub(b.event_time_ms), half_life_secs);
        let total_w = wa + wb;
        let merged_val = safe_weighted_mean(a.value, wa, b.value, wb).unwrap_or(a.value);
        nodes[cand.left] = WeightedSample {
            value: merged_val,
            weight: if total_w.is_finite() && total_w >= MIN_RETAINED_WEIGHT {
                total_w
            } else {
                wa.max(wb).max(MIN_RETAINED_WEIGHT)
            },
            event_time_ms: t_max,
            min_event_time_ms: a.effective_min_time_ms().min(b.effective_min_time_ms()),
            obs_count: a.obs_count.saturating_add(b.obs_count),
        };
        gens[cand.left] = gens[cand.left].wrapping_add(1);
        alive[cand.right] = false;
        remaining -= 1;

        let after_right = next[cand.right];
        next[cand.left] = after_right;
        if let Some(nr) = after_right {
            prev[nr] = Some(cand.left);
            heap.push(MergeCandidate {
                cost: adjacent_merge_cost(nodes[cand.left], nodes[nr]),
                left: cand.left,
                right: nr,
                left_gen: gens[cand.left],
                right_gen: gens[nr],
            });
        }
        if let Some(pl) = prev[cand.left] {
            if alive[pl] {
                heap.push(MergeCandidate {
                    cost: adjacent_merge_cost(nodes[pl], nodes[cand.left]),
                    left: pl,
                    right: cand.left,
                    left_gen: gens[pl],
                    right_gen: gens[cand.left],
                });
            }
        }
    }

    let mut compacted = Vec::with_capacity(remaining.min(cap));
    for (i, node) in nodes.into_iter().enumerate() {
        if alive[i] {
            compacted.push(node);
        }
    }
    *samples = compacted;
}

/// Per-stratum non-destructive time-bucketed weighted quantile reservoir (`Fable P1-15`,
/// `P1-18`):
/// - Samples are stored in UTC-hour buckets (`key = utc_hour_bucket(ts)`), keeping
///   recent observations at 1-hour chronological resolution (coarsening ONLY older
///   days into single same-day buckets when total buckets exceed `max_samples`).
/// - Each [`WeightedSample`]'s `weight` is self-referenced to its own `event_time_ms`
///   (decayed ONLY at evaluation time `eval_time_ms`), so untrusted future timestamps
///   can NEVER destructively decay or wipe historical buckets!
#[derive(Debug, Clone)]
struct StratumState {
    hour_buckets: BTreeMap<i64, Vec<WeightedSample>>,
    total_samples: usize,
    total_observations: u64,
    last_event_time_ms: i64,
    /// Latest UTC event timestamp among hourly buckets evicted due to per-stratum
    /// capacity bounds (`Fable P1-35`). When `Some(ts)` overlaps an evaluated
    /// window, promotion readiness fails closed and counts reflect only retained data.
    evicted_hour_max_ts: Option<i64>,
    last_access_seq: u64,
}

impl StratumState {
    fn new(access_seq: u64) -> Self {
        Self {
            hour_buckets: BTreeMap::new(),
            total_samples: 0,
            total_observations: 0,
            last_event_time_ms: i64::MIN,
            evicted_hour_max_ts: None,
            last_access_seq: access_seq,
        }
    }

    fn decay_factor(dt_ms: i64, half_life_secs: f64) -> f64 {
        if dt_ms <= 0 || !half_life_secs.is_finite() || half_life_secs <= 0.0 {
            return 1.0;
        }
        let dt_secs = (dt_ms as f64) / 1_000.0;
        let half_lives = dt_secs / half_life_secs;
        if half_lives >= 40.0 {
            return 0.0;
        }
        (-std::f64::consts::LN_2 * half_lives).exp()
    }

    fn record(
        &mut self,
        value: f64,
        event_time_ms: i64,
        access_seq: u64,
        cfg: &CalibrationConfig,
    ) {
        self.record_preserved_sample(
            value,
            1.0,
            1,
            event_time_ms,
            event_time_ms,
            event_time_ms,
            access_seq,
            cfg,
        );
    }

    /// Record a sample whose `base_weight` is referenced to `weight_ref_time_ms`
    /// (`sample_max_time_ms` for both live arrivals and self-referenced replays).
    /// Non-destructive: NEVER mutates, decays, or wipes existing historical buckets
    /// when a future timestamp arrives (`Fable P1-15`)!
    #[allow(clippy::too_many_arguments)]
    fn record_preserved_sample(
        &mut self,
        value: f64,
        base_weight: f64,
        obs_delta: u64,
        sample_min_time_ms: i64,
        sample_max_time_ms: i64,
        weight_ref_time_ms: i64,
        access_seq: u64,
        cfg: &CalibrationConfig,
    ) {
        if !value.is_finite() || !base_weight.is_finite() || base_weight < MIN_RETAINED_WEIGHT {
            return;
        }
        self.last_access_seq = access_seq;
        let obs_inc = obs_delta.max(1);
        self.total_observations = self.total_observations.saturating_add(obs_inc);
        if self.last_event_time_ms == i64::MIN || sample_max_time_ms > self.last_event_time_ms {
            self.last_event_time_ms = sample_max_time_ms;
        }

        // Convert incoming weight cleanly to be self-referenced at `sample_max_time_ms`
        // if a legacy replay provided a later `weight_ref_time_ms`.
        let self_ref_weight = if weight_ref_time_ms > sample_max_time_ms {
            let forward = Self::decay_factor(
                weight_ref_time_ms.saturating_sub(sample_max_time_ms),
                cfg.half_life_secs,
            );
            if forward > 1e-9 {
                (base_weight / forward).min(obs_inc as f64)
            } else {
                base_weight
            }
        } else {
            base_weight
        };
        if !self_ref_weight.is_finite() || self_ref_weight < MIN_RETAINED_WEIGHT {
            return;
        }

        let hour = utc_hour_bucket(sample_max_time_ms);
        let bucket = self.hour_buckets.entry(hour).or_default();
        bucket.push(WeightedSample {
            value,
            weight: self_ref_weight,
            event_time_ms: sample_max_time_ms,
            min_event_time_ms: sample_min_time_ms.min(sample_max_time_ms),
            obs_count: obs_inc,
        });
        self.total_samples = self.total_samples.saturating_add(1);

        let max_buckets = MAX_RETAINED_TIME_BUCKETS.max(cfg.max_samples_per_stratum);
        if self.hour_buckets.len() > max_buckets {
            self.drop_oldest_buckets_to_limit(max_buckets);
        }

        // Amortized per-bucket compression: NEVER merges across UTC-hour boundaries!
        let trigger = cfg.max_samples_per_stratum.saturating_mul(2).max(16);
        if self.total_samples >= trigger {
            self.compress(cfg.max_samples_per_stratum, cfg.half_life_secs);
        }
    }

    /// Enforce maximum distinct UTC-hour buckets by dropping the oldest hourly
    /// buckets (`Fable P1-15`, `P1-18`, `P1-35`): NEVER coarsens or merges samples
    /// across UTC-hour boundaries, and records `evicted_hour_max_ts` so evaluations
    /// covering any discarded timestamp fail promotion closed.
    fn drop_oldest_buckets_to_limit(&mut self, limit: usize) {
        let cap = limit.max(1);
        while self.hour_buckets.len() > cap {
            if let Some((&oldest_key, _)) = self.hour_buckets.iter().next() {
                if let Some(removed) = self.hour_buckets.remove(&oldest_key) {
                    self.total_samples = self.total_samples.saturating_sub(removed.len());
                    let max_removed_ts = removed
                        .iter()
                        .map(|s| s.event_time_ms)
                        .max()
                        .unwrap_or_else(|| {
                            oldest_key
                                .saturating_add(1)
                                .saturating_mul(MS_PER_HOUR)
                                .saturating_sub(1)
                        });
                    self.evicted_hour_max_ts = Some(
                        self.evicted_hour_max_ts
                            .map_or(max_removed_ts, |prev| prev.max(max_removed_ts)),
                    );
                }
            } else {
                break;
            }
        }
    }

    /// Compress individual UTC-hour buckets independently so total retained points
    /// stays `<= max_samples` while NEVER merging samples across UTC-hour boundaries.
    fn compress(&mut self, max_samples: usize, half_life_secs: f64) {
        let cap = max_samples.max(1);
        if self.hour_buckets.len() > cap {
            self.drop_oldest_buckets_to_limit(cap);
        }
        let bucket_count = self.hour_buckets.len().max(1);
        let base_per_bucket = (cap / bucket_count).max(1);
        let mut remainder = cap.saturating_sub(base_per_bucket * bucket_count);
        // Allocate proportionally, giving fresher buckets (newest-first) any extra budget.
        let mut keys_desc: Vec<i64> = self.hour_buckets.keys().copied().rev().collect();
        keys_desc.sort_by(|a, b| b.cmp(a));
        let mut new_total = 0usize;
        for bkey in keys_desc {
            if let Some(vec) = self.hour_buckets.get_mut(&bkey) {
                let mut target = base_per_bucket;
                if remainder > 0 && vec.len() > target {
                    let extra = (vec.len() - target).min(remainder);
                    target += extra;
                    remainder -= extra;
                }
                if vec.len() > target {
                    compress_single_bucket_vec(vec, target, half_life_secs);
                }
                new_total += vec.len();
            }
        }
        self.hour_buckets.retain(|_, v| !v.is_empty());
        self.total_samples = new_total;
    }

    fn all_samples_flat(&self) -> Vec<WeightedSample> {
        let mut out = Vec::with_capacity(self.total_samples);
        for vec in self.hour_buckets.values() {
            out.extend_from_slice(vec);
        }
        out
    }

    /// Return interval-preserving `(min_ts, max_ts, value, decayed_weight, obs_count)`
    /// entries strictly contained inside `[min_event_time_ms, eval_time_ms]`, along
    /// with `(total_effective_weight, window_obs_count, boundary_compressed_excluded, history_evicted_in_window)`.
    ///
    /// **Strict uncontaminated boundary & retention invariants (`Fable P1-15`, `P1-35`):**
    /// - Any sample or compressed centroid whose interval `[s_min, s_max]` extends
    ///   outside `[min_event_time_ms, eval_time_ms]` is EXCLUDED so expired or future
    ///   scores can NEVER contaminate quantiles, threshold, or exceedance!
    /// - If a compressed centroid straddled the boundary (partly inside, partly outside),
    ///   `boundary_compressed_excluded` is returned as `true` so callers fail promotion closed.
    /// - If capacity eviction dropped any hourly bucket overlapping `[min_event_time_ms, eval_time_ms]`
    ///   (or ANY bucket on an unwindowed read), `history_evicted_in_window` is `true` so
    ///   callers fail promotion closed and report only the retained observation count.
    fn decayed_window_samples(
        &self,
        eval_time_ms: i64,
        min_event_time_ms: Option<i64>,
        half_life_secs: f64,
    ) -> (Vec<(i64, i64, f64, f64, u64)>, f64, u64, bool, bool) {
        let history_evicted_in_window = self
            .evicted_hour_max_ts
            .is_some_and(|ev_ts| min_event_time_ms.map_or(true, |min_ts| ev_ts >= min_ts));
        if self.hour_buckets.is_empty() {
            return (Vec::new(), 0.0, 0, false, history_evicted_in_window);
        }
        let min_bucket = min_event_time_ms.map(utc_hour_bucket);
        let max_bucket = utc_hour_bucket(eval_time_ms);
        let mut out: Vec<(i64, i64, f64, f64, u64)> = Vec::with_capacity(self.total_samples);
        let mut total_w = 0.0f64;
        let mut window_obs = 0u64;
        let mut boundary_compressed_excluded = false;

        let range = match min_bucket {
            Some(mb) => self.hour_buckets.range(mb..=max_bucket),
            None => self.hour_buckets.range(..=max_bucket),
        };
        for (_, vec) in range {
            for s in vec {
                let s_min = s.effective_min_time_ms();
                let s_max = s.event_time_ms;
                // Purely future sample: skip cleanly.
                if s_min > eval_time_ms {
                    continue;
                }
                // Purely expired sample: skip cleanly.
                if let Some(min_ts) = min_event_time_ms {
                    if s_max < min_ts {
                        continue;
                    }
                }
                // Straddling upper or lower boundary: NEVER emit a merged centroid
                // whose value may be contaminated by an expired or future observation!
                let crosses_lower = min_event_time_ms.is_some_and(|min_ts| s_min < min_ts);
                let crosses_upper = s_max > eval_time_ms;
                if crosses_lower || crosses_upper {
                    if s.obs_count > 1 || s_min < s_max {
                        boundary_compressed_excluded = true;
                    }
                    continue;
                }
                let decay =
                    Self::decay_factor(eval_time_ms.saturating_sub(s_max), half_life_secs);
                let w = s.weight * decay;
                let obs = s.obs_count.max(1);
                if s.value.is_finite() && w.is_finite() && w >= MIN_RETAINED_WEIGHT {
                    out.push((s_min, s_max, s.value, w, obs));
                    total_w += w;
                    window_obs = window_obs.saturating_add(obs);
                }
            }
        }
        let obs_count = if min_event_time_ms.is_some()
            || boundary_compressed_excluded
            || history_evicted_in_window
        {
            window_obs
        } else if self.last_event_time_ms <= eval_time_ms && !out.is_empty() {
            self.total_observations.max(window_obs)
        } else {
            window_obs
        };
        (
            out,
            total_w,
            obs_count,
            boundary_compressed_excluded,
            history_evicted_in_window,
        )
    }

    fn estimated_bytes(&self) -> usize {
        let bucket_b: usize = self
            .hour_buckets
            .values()
            .map(|v| 48 + v.capacity() * std::mem::size_of::<WeightedSample>())
            .sum();
        std::mem::size_of::<Self>() + bucket_b
    }
}

/// Trim `trim_fraction` of weight from both ends of a sorted `(value, weight)`
/// distribution, returning the surviving trimmed `(value, weight)` slices and
/// their total trimmed mass.
fn trim_weighted_distribution(
    sorted_pairs: &[(f64, f64)],
    total_weight: f64,
    trim_fraction: f64,
) -> (Vec<(f64, f64)>, f64, bool) {
    if sorted_pairs.is_empty() || !total_weight.is_finite() || total_weight <= 0.0 {
        return (Vec::new(), 0.0, false);
    }
    let frac = if trim_fraction.is_finite() {
        trim_fraction.clamp(0.0, 0.25)
    } else {
        0.0
    };
    if frac <= 0.0 || sorted_pairs.len() < 5 {
        return (sorted_pairs.to_vec(), total_weight, false);
    }

    let low_cut = total_weight * frac;
    let high_cut = total_weight * (1.0 - frac);
    if high_cut <= low_cut + 1e-12 {
        return (sorted_pairs.to_vec(), total_weight, false);
    }

    let mut out = Vec::with_capacity(sorted_pairs.len());
    let mut cum = 0.0f64;
    let mut kept_w = 0.0f64;
    for &(val, w) in sorted_pairs {
        let seg_start = cum;
        let seg_end = cum + w;
        cum = seg_end;

        let overlap_start = seg_start.max(low_cut);
        let overlap_end = seg_end.min(high_cut);
        let keep = overlap_end - overlap_start;
        if keep > 1e-12 {
            out.push((val, keep));
            kept_w += keep;
        }
    }

    if out.is_empty() || kept_w <= 0.0 {
        (sorted_pairs.to_vec(), total_weight, false)
    } else {
        (out, kept_w, true)
    }
}

/// Evaluate a weighted empirical quantile `q in [0.0, 1.0]` on a sorted,
/// non-empty `(value, weight)` slice with precomputed `total_weight`.
fn weighted_quantile(sorted_pairs: &[(f64, f64)], total_weight: f64, q: f64) -> f64 {
    if sorted_pairs.is_empty() || !total_weight.is_finite() || total_weight <= 0.0 {
        return 0.0;
    }
    if sorted_pairs.len() == 1 {
        return sorted_pairs[0].0;
    }
    let target = q.clamp(0.0, 1.0) * total_weight;
    let mut cum = 0.0f64;
    for (idx, &(val, w)) in sorted_pairs.iter().enumerate() {
        let prev_cum = cum;
        cum += w;
        if cum >= target {
            if idx == 0 || w <= 1e-12 {
                return val;
            }
            // Smooth linear interpolation across adjacent bucket midpoints so
            // quantile steps remain monotonic and continuous.
            let prev_val = sorted_pairs[idx - 1].0;
            let frac = ((target - prev_cum) / w).clamp(0.0, 1.0);
            let interp = prev_val + (val - prev_val) * frac;
            return if interp.is_finite() { interp } else { val };
        }
    }
    sorted_pairs.last().map(|(v, _)| *v).unwrap_or(0.0)
}

/// Fraction of decayed empirical mass strictly exceeding `threshold`.
/// Returns `None` on non-finite threshold or invalid distribution mass so callers
/// fail readiness closed rather than treating invalid arithmetic as 0% exceedance.
fn empirical_exceedance_rate_checked(
    sorted_pairs: &[(f64, f64)],
    total_weight: f64,
    threshold: f64,
) -> Option<f64> {
    if sorted_pairs.is_empty()
        || !total_weight.is_finite()
        || total_weight <= 0.0
        || !threshold.is_finite()
    {
        return None;
    }
    let mut exceed_w = 0.0f64;
    for &(v, w) in sorted_pairs {
        if !v.is_finite() || !w.is_finite() || w < 0.0 {
            return None;
        }
        if v > threshold {
            exceed_w += w;
        }
    }
    if !exceed_w.is_finite() {
        return None;
    }
    Some((exceed_w / total_weight).clamp(0.0, 1.0))
}

/// Overflow-resistant rounding to 4 decimal places; avoids `v * 10_000.0` overflow
/// for huge finite numbers and returns `None` on non-finite inputs.
fn round4_checked(v: f64) -> Option<f64> {
    if !v.is_finite() {
        return None;
    }
    if v.abs() >= 1e11 {
        let r = v.round();
        return r.is_finite().then_some(r);
    }
    let scaled = v * 10_000.0;
    if !scaled.is_finite() {
        return Some(v.round());
    }
    let r = scaled.round() / 10_000.0;
    r.is_finite().then_some(r)
}

fn round4_or_zero(v: f64) -> f64 {
    round4_checked(v).unwrap_or(0.0)
}

/// Isolated per-tenant stratum partition. Structurally guarantees tenant A's
/// calibration samples can NEVER be queried or used as a fallback by tenant B.
/// Individual strata are stored behind `Arc<StratumState>` so read-lock snapshots
/// perform `O(1)` refcount bumps instead of deep-cloning sample vectors (`Fable P2-21`).
#[derive(Debug, Clone, Default)]
struct TenantCalibrationPartition {
    strata: HashMap<StratumKey, Arc<StratumState>>,
    last_access_seq: u64,
}

impl TenantCalibrationPartition {
    #[allow(clippy::too_many_arguments)]
    fn record_single_stratum_preserved(
        &mut self,
        key: StratumKey,
        value: f64,
        base_weight: f64,
        obs_delta: u64,
        sample_min_time_ms: i64,
        sample_max_time_ms: i64,
        weight_ref_time_ms: i64,
        access_seq: u64,
        cfg: &CalibrationConfig,
    ) {
        self.last_access_seq = access_seq;
        if !self.strata.contains_key(&key) && self.strata.len() >= cfg.max_strata_per_tenant {
            self.evict_strata_batch(cfg.max_strata_per_tenant);
        }
        let state_arc = self
            .strata
            .entry(key)
            .or_insert_with(|| Arc::new(StratumState::new(access_seq)));
        Arc::make_mut(state_arc).record_preserved_sample(
            value,
            base_weight,
            obs_delta,
            sample_min_time_ms,
            sample_max_time_ms,
            weight_ref_time_ms,
            access_seq,
            cfg,
        );
    }

    fn record_single_stratum(
        &mut self,
        key: StratumKey,
        value: f64,
        event_time_ms: i64,
        access_seq: u64,
        cfg: &CalibrationConfig,
    ) {
        self.last_access_seq = access_seq;
        if !self.strata.contains_key(&key) && self.strata.len() >= cfg.max_strata_per_tenant {
            self.evict_strata_batch(cfg.max_strata_per_tenant);
        }
        let state_arc = self
            .strata
            .entry(key)
            .or_insert_with(|| Arc::new(StratumState::new(access_seq)));
        Arc::make_mut(state_arc).record(value, event_time_ms, access_seq, cfg);
    }

    /// Amortized LFU + LRU batch eviction (`O(1)` amortized per insert under
    /// saturation): pins `TenantGlobal` fallback strata and protects established
    /// high-frequency strata from 1-shot high-cardinality stratum floods.
    fn evict_strata_batch(&mut self, max_strata: usize) {
        if self.strata.is_empty() {
            return;
        }
        let batch = (max_strata / 16).max(1).min(self.strata.len());
        let mut ranked: Vec<((bool, u64, bool, u64), StratumKey)> = self
            .strata
            .iter()
            .map(|(k, st)| {
                (
                    (
                        k.is_tenant_global(),
                        st.total_observations.min(64),
                        k.is_coarse_fallback(),
                        st.last_access_seq,
                    ),
                    k.clone(),
                )
            })
            .collect();
        if batch < ranked.len() {
            ranked.select_nth_unstable_by(batch, |(pa, ka), (pb, kb)| {
                pa.cmp(pb).then_with(|| ka.cmp(kb))
            });
            ranked.truncate(batch);
        }
        for (_, victim) in ranked {
            self.strata.remove(&victim);
        }
    }

    fn estimated_bytes(&self) -> usize {
        self.strata
            .iter()
            .map(|(k, st)| {
                std::mem::size_of::<StratumKey>()
                    + k.tenant_id.capacity()
                    + k.target_id.capacity()
                    + k.source_type.capacity()
                    + st.estimated_bytes()
            })
            .sum()
    }
}

/// Serializable snapshot of one stratum for persistence/reload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StratumSnapshotEntry {
    pub key: StratumKey,
    pub total_observations: u64,
    pub last_event_time_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evicted_hour_max_ts: Option<i64>,
    pub samples: Vec<WeightedSample>,
}

/// Compact, bounded serializable snapshot of [`StratumCalibrator`] state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StratumCalibrationSnapshot {
    pub version: u32,
    pub captured_at_ms: i64,
    pub config: CalibrationConfig,
    pub strata: Vec<StratumSnapshotEntry>,
}

/// Pure-Rust per-stratum shadow quantile calibrator.
#[derive(Debug, Clone)]
pub struct StratumCalibrator {
    config: CalibrationConfig,
    tenants: HashMap<String, TenantCalibrationPartition>,
    access_seq: u64,
}

impl Default for StratumCalibrator {
    fn default() -> Self {
        Self::new(CalibrationConfig::default())
    }
}

impl StratumCalibrator {
    pub fn new(config: CalibrationConfig) -> Self {
        Self {
            config: config.sanitized(),
            tenants: HashMap::new(),
            access_seq: 0,
        }
    }

    pub fn config(&self) -> &CalibrationConfig {
        &self.config
    }

    /// Number of active tenants currently tracked.
    pub fn tenant_count(&self) -> usize {
        self.tenants.len()
    }

    /// Number of strata currently held for `tenant_id`.
    pub fn stratum_count_for_tenant(&self, tenant_id: &str) -> usize {
        let norm = normalize_key_token(tenant_id, "default", 128);
        self.tenants.get(&norm).map_or(0, |p| p.strata.len())
    }

    /// Estimated heap memory footprint across all tenants and strata (bytes).
    pub fn estimated_memory_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self
                .tenants
                .iter()
                .map(|(t, p)| t.capacity() + p.estimated_bytes())
                .sum::<usize>()
    }

    /// Record a shadow observation with explicit future-skew rejection against
    /// `reference_now_ms` (`Fable P1-15`: drops untrusted future timestamps exceeding
    /// `reference_now_ms + MAX_CALIBRATION_FUTURE_SKEW_MS`).
    pub fn record_observation_at(
        &mut self,
        key: &StratumKey,
        value: f64,
        event_time_ms: i64,
        reference_now_ms: i64,
    ) {
        if event_time_ms > reference_now_ms.saturating_add(MAX_CALIBRATION_FUTURE_SKEW_MS) {
            return;
        }
        self.record_observation(key, value, event_time_ms);
    }

    /// Record a shadow observation into `key` AND its coarser intra-tenant,
    /// unit-preserving fallback levels (`Fine`, `TargetSourceClass`, `Target`,
    /// `TenantGlobal`) so hierarchical fallback always has statistically sound
    /// rollups without ever crossing tenant or measurement-unit boundaries.
    pub fn record_observation(&mut self, key: &StratumKey, value: f64, event_time_ms: i64) {
        if !value.is_finite() {
            return;
        }
        let tenant = normalize_key_token(&key.tenant_id, "default", 128);
        let norm_key = StratumKey {
            tenant_id: tenant.clone(),
            target_kind: key.target_kind,
            unit: key.unit,
            target_id: normalize_key_token(&key.target_id, WILDCARD_STRATUM, 160),
            source_type: normalize_key_token(&key.source_type, WILDCARD_STRATUM, 128),
            class_uid: key.class_uid,
            cadence_band: key.cadence_band,
            entity_tier: key.entity_tier,
        };

        self.access_seq = self.access_seq.saturating_add(1);
        let seq = self.access_seq;

        if !self.tenants.contains_key(&tenant) && self.tenants.len() >= self.config.max_tenants {
            self.evict_tenants_batch();
        }

        let partition = self.tenants.entry(tenant).or_default();
        let chain = norm_key.fallback_chain();
        // Deduplicate identical keys in the chain (e.g., if caller passed an already-coarse key).
        let mut seen: Vec<StratumKey> = Vec::with_capacity(4);
        for (_, level_key) in chain {
            if !seen.contains(&level_key) {
                partition.record_single_stratum(
                    level_key.clone(),
                    value,
                    event_time_ms,
                    seq,
                    &self.config,
                );
                seen.push(level_key);
            }
        }
    }

    fn evict_tenants_batch(&mut self) {
        if self.tenants.is_empty() {
            return;
        }
        let batch = (self.config.max_tenants / 16).max(1).min(self.tenants.len());
        let mut ranked: Vec<(u64, String)> = self
            .tenants
            .iter()
            .map(|(t, p)| (p.last_access_seq, t.clone()))
            .collect();
        if batch < ranked.len() {
            ranked.select_nth_unstable_by(batch, |(sa, ta), (sb, tb)| {
                sa.cmp(sb).then_with(|| ta.cmp(tb))
            });
            ranked.truncate(batch);
        }
        for (_, victim) in ranked {
            self.tenants.remove(&victim);
        }
    }

    /// Cheap copy-on-write snapshot of a single tenant's calibration partition
    /// (`O(strata)` `Arc` refcount bumps, zero sample-vector deep-cloning) so
    /// callers can drop a shared `RwLock` immediately.
    pub fn clone_tenant_only(&self, tenant_id: &str) -> Self {
        let norm_tenant = normalize_key_token(tenant_id, "default", 128);
        let mut out = Self::new(self.config.clone());
        if let Some(part) = self.tenants.get(&norm_tenant) {
            out.tenants.insert(norm_tenant, part.clone());
            out.access_seq = self.access_seq;
        }
        out
    }

    /// Target-specific `O(matching_strata)` copy-on-write snapshot (`Arc` refcount
    /// bumps ONLY for the requested `target_ids` + the tenant's `TenantGlobal`
    /// buckets for `target_kind`, zero deep-cloning of sample buffers or
    /// unrelated targets under the read lock; `Fable P2-21`).
    pub fn clone_target_strata_only(
        &self,
        tenant_id: &str,
        target_kind: CalibrationTargetKind,
        target_ids: &BTreeSet<String>,
    ) -> Self {
        let norm_tenant = normalize_key_token(tenant_id, "default", 128);
        let norm_targets: BTreeSet<String> = target_ids
            .iter()
            .map(|id| normalize_key_token(id, WILDCARD_STRATUM, 160))
            .collect();
        let mut out = Self::new(self.config.clone());
        if let Some(part) = self.tenants.get(&norm_tenant) {
            let mut dst = TenantCalibrationPartition {
                strata: HashMap::new(),
                last_access_seq: part.last_access_seq,
            };
            for (k, st) in &part.strata {
                if k.target_kind == target_kind
                    && (k.is_tenant_global() || norm_targets.contains(&k.target_id))
                {
                    dst.strata.insert(k.clone(), Arc::clone(st));
                }
            }
            if !dst.strata.is_empty() {
                out.tenants.insert(norm_tenant, dst);
                out.access_seq = self.access_seq;
            }
        }
        out
    }

    /// Returns `true` iff this tenant has at least one target-specific observation
    /// (excluding `TenantGlobal` fallback) inside `[eval_time_ms - window_ms, eval_time_ms]`.
    pub fn has_target_specific_samples_in_window(
        &self,
        tenant_id: &str,
        target_kind: CalibrationTargetKind,
        target_id: &str,
        eval_time_ms: i64,
        window_ms: Option<i64>,
    ) -> bool {
        let norm_tenant = normalize_key_token(tenant_id, "default", 128);
        let norm_target = normalize_key_token(target_id, WILDCARD_STRATUM, 160);
        if norm_target == WILDCARD_STRATUM {
            return false;
        }
        let Some(partition) = self.tenants.get(&norm_tenant) else {
            return false;
        };
        let min_ts = window_ms.map(|w| eval_time_ms.saturating_sub(w.max(0)));
        partition.strata.iter().any(|(k, st)| {
            if k.target_kind != target_kind || k.target_id != norm_target {
                return false;
            }
            let (_, _, obs, _, _) =
                st.decayed_window_samples(eval_time_ms, min_ts, self.config.half_life_secs);
            obs > 0
        })
    }

    /// Evaluate calibration readiness for `requested` at true UTC timestamp
    /// `eval_time_ms`, optionally evaluating empirical exceedance against a
    /// caller-supplied `current_threshold`.
    pub fn evaluate_readiness(
        &self,
        requested: &StratumKey,
        eval_time_ms: i64,
        current_threshold: Option<f64>,
    ) -> CalibrationReadiness {
        self.evaluate_readiness_in_window(requested, eval_time_ms, None, current_threshold)
    }

    /// Compute independent chronological held-out validation exceedance (`Fable P1-18`):
    /// preserves the FULL `[min_ts, max_ts]` timestamp interval of every sample/centroid,
    /// merges overlapping intervals into strictly disjoint atomic chronological blocks
    /// (`block[k].max_ts < block[k+1].min_ts`), and splits ONLY at disjoint block
    /// boundaries so `max_train_ts < min_val_ts` is mathematically guaranteed even after
    /// arbitrary per-hour compression! Returns `None` if no disjoint split has enough
    /// training and validation mass (causing auto-derived promotion to fail closed).
    fn compute_chronological_held_out_exceedance(
        &self,
        entries: &[(i64, i64, f64, f64, u64)],
        total_weight: f64,
        current_threshold: Option<f64>,
    ) -> Option<f64> {
        let min_train_w = (self.config.min_effective_weight * 0.65).max(5.0);
        let min_val_w = (self.config.min_effective_weight * 0.25).max(3.0);
        if entries.is_empty()
            || !total_weight.is_finite()
            || total_weight < (min_train_w + min_val_w)
        {
            return None;
        }
        let mut chrono: Vec<(i64, i64, f64, f64, u64)> = entries.to_vec();
        chrono.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        // Sweep intervals left-to-right to form atomic disjoint chronological blocks:
        // for every k, `blocks[k].max_ts < blocks[k+1].min_ts`.
        // Each block stores `(min_ts, max_ts, start_idx, end_idx, block_weight, block_obs)`.
        let mut blocks: Vec<(i64, i64, usize, usize, f64, u64)> = Vec::new();
        let mut b_start = 0usize;
        let mut b_min = chrono[0].0;
        let mut b_max = chrono[0].1;
        let mut b_w = chrono[0].3;
        let mut b_obs = chrono[0].4;
        for (idx, &(s_min, s_max, _, w, obs)) in chrono.iter().enumerate().skip(1) {
            if s_min <= b_max {
                b_max = b_max.max(s_max);
                b_w += w;
                b_obs = b_obs.saturating_add(obs);
            } else {
                blocks.push((b_min, b_max, b_start, idx, b_w, b_obs));
                b_start = idx;
                b_min = s_min;
                b_max = s_max;
                b_w = w;
                b_obs = obs;
            }
        }
        blocks.push((b_min, b_max, b_start, chrono.len(), b_w, b_obs));

        if blocks.len() < 2 {
            // All intervals overlap into one single temporal block: no independent split!
            return None;
        }

        // Choose the disjoint block boundary closest to 70% training weight that satisfies
        // minimum training & validation weight and observation counts.
        let target_train_w = total_weight * 0.70;
        let mut best_split: Option<(usize, f64)> = None;
        let mut cum_w = 0.0f64;
        let mut cum_obs = 0u64;
        let total_obs: u64 = blocks.iter().map(|b| b.5).sum();
        for k in 1..blocks.len() {
            cum_w += blocks[k - 1].4;
            cum_obs = cum_obs.saturating_add(blocks[k - 1].5);
            let val_w = total_weight - cum_w;
            let val_obs = total_obs.saturating_sub(cum_obs);
            if cum_w >= min_train_w && val_w >= min_val_w && cum_obs >= 5 && val_obs >= 3 {
                let err = (cum_w - target_train_w).abs();
                if best_split.is_none_or(|(_, best_err)| err < best_err) {
                    best_split = Some((k, err));
                }
            }
        }

        let (split_block, _) = best_split?;
        // Mathematical invariant: strictly non-overlapping training & validation intervals!
        let max_train_ts = blocks[split_block - 1].1;
        let min_val_ts = blocks[split_block].0;
        if max_train_ts >= min_val_ts {
            return None;
        }
        let split_idx = blocks[split_block].2;

        let mut train_dist: Vec<(f64, f64)> = chrono[..split_idx]
            .iter()
            .map(|&(_, _, v, w, _)| (v, w))
            .collect();
        let mut val_dist: Vec<(f64, f64)> = chrono[split_idx..]
            .iter()
            .map(|&(_, _, v, w, _)| (v, w))
            .collect();
        let train_w: f64 = train_dist.iter().map(|(_, w)| *w).sum();
        let val_w: f64 = val_dist.iter().map(|(_, w)| *w).sum();
        if !train_w.is_finite()
            || !val_w.is_finite()
            || train_w < min_train_w
            || val_w < min_val_w
        {
            return None;
        }

        train_dist.sort_by(|a, b| a.0.total_cmp(&b.0));
        val_dist.sort_by(|a, b| a.0.total_cmp(&b.0));

        let eval_thresh = match current_threshold {
            Some(t) if t.is_finite() => t,
            Some(_) => return None,
            None => {
                let (trimmed_train, trimmed_train_w, _) = trim_weighted_distribution(
                    &train_dist,
                    train_w,
                    self.config.trimmed_fraction,
                );
                let target_q = (1.0 - self.config.target_fp_rate).clamp(0.50, 0.999);
                weighted_quantile(&trimmed_train, trimmed_train_w, target_q)
            }
        };

        empirical_exceedance_rate_checked(&val_dist, val_w, eval_thresh).and_then(round4_checked)
    }

    /// Evaluate calibration readiness strictly bounded to observations whose
    /// `event_time_ms` lies in `[eval_time_ms - window_ms, eval_time_ms]` (or
    /// `<= eval_time_ms` when `window_ms` is `None`).
    ///
    /// Trimmed quantiles are computed on the symmetrically trimmed distribution
    /// to resist extreme burst outliers, while threshold exceedance is ALWAYS
    /// evaluated against the UNTRIMMED decayed distribution AND independently
    /// validated against the recent 30% chronological held-out split when
    /// timestamps span a chronological range. Non-finite thresholds or
    /// arithmetic fail readiness closed.
    pub fn evaluate_readiness_in_window(
        &self,
        requested: &StratumKey,
        eval_time_ms: i64,
        window_ms: Option<i64>,
        current_threshold: Option<f64>,
    ) -> CalibrationReadiness {
        let tenant = normalize_key_token(&requested.tenant_id, "default", 128);
        let norm_req = StratumKey {
            tenant_id: tenant.clone(),
            target_kind: requested.target_kind,
            unit: requested.unit,
            target_id: normalize_key_token(&requested.target_id, WILDCARD_STRATUM, 160),
            source_type: normalize_key_token(&requested.source_type, WILDCARD_STRATUM, 128),
            class_uid: requested.class_uid,
            cadence_band: requested.cadence_band,
            entity_tier: requested.entity_tier,
        };
        let chain = norm_req.fallback_chain();

        let Some(partition) = self.tenants.get(&tenant) else {
            return self.empty_readiness(norm_req);
        };

        let min_ts = window_ms.map(|w| eval_time_ms.saturating_sub(w.max(0)));

        // Pass 1: find the finest stratum within THIS tenant (and unit!) that meets
        // both sample_count and effective_sample_weight requirements inside the window.
        let mut chosen: Option<(
            StratumFallbackLevel,
            StratumKey,
            u64,
            Vec<(i64, i64, f64, f64, u64)>,
            f64,
            bool,
            bool,
        )> = None;
        let mut finest_nonempty: Option<(
            StratumFallbackLevel,
            StratumKey,
            u64,
            Vec<(i64, i64, f64, f64, u64)>,
            f64,
            bool,
            bool,
        )> = None;

        for (level, candidate_key) in chain {
            if let Some(state) = partition.strata.get(&candidate_key) {
                let (entries, eff_w, obs_cnt, boundary_excluded, history_evicted) = state
                    .decayed_window_samples(eval_time_ms, min_ts, self.config.half_life_secs);
                if obs_cnt > 0 && finest_nonempty.is_none() {
                    finest_nonempty = Some((
                        level,
                        candidate_key.clone(),
                        obs_cnt,
                        entries.clone(),
                        eff_w,
                        boundary_excluded,
                        history_evicted,
                    ));
                }
                if obs_cnt >= self.config.min_samples_required
                    && eff_w >= self.config.min_effective_weight
                {
                    chosen = Some((
                        level,
                        candidate_key,
                        obs_cnt,
                        entries,
                        eff_w,
                        boundary_excluded,
                        history_evicted,
                    ));
                    break;
                }
            }
        }

        let Some((level, used_key, obs_cnt, entries, eff_w, boundary_excluded, history_evicted)) =
            chosen.or(finest_nonempty)
        else {
            return self.empty_readiness(norm_req);
        };

        let mut dist: Vec<(f64, f64)> = entries.iter().map(|&(_, _, v, w, _)| (v, w)).collect();
        dist.sort_by(|a, b| a.0.total_cmp(&b.0));

        let (trimmed_dist, trimmed_w, was_trimmed) =
            trim_weighted_distribution(&dist, eff_w, self.config.trimmed_fraction);
        let q_p50 = round4_checked(weighted_quantile(&trimmed_dist, trimmed_w, 0.50));
        let q_p90 = round4_checked(weighted_quantile(&trimmed_dist, trimmed_w, 0.90));
        let q_p95 = round4_checked(weighted_quantile(&trimmed_dist, trimmed_w, 0.95));
        let q_p99 = round4_checked(weighted_quantile(&trimmed_dist, trimmed_w, 0.99));
        let q_p995 = round4_checked(weighted_quantile(&trimmed_dist, trimmed_w, 0.995));
        let target_q = (1.0 - self.config.target_fp_rate).clamp(0.50, 0.999);
        let raw_rec = weighted_quantile(&trimmed_dist, trimmed_w, target_q);
        let rec_opt = round4_checked(raw_rec);

        let invalid_supplied_threshold = current_threshold.is_some_and(|t| !t.is_finite());
        let quantiles_valid = q_p50.is_some()
            && q_p90.is_some()
            && q_p95.is_some()
            && q_p99.is_some()
            && q_p995.is_some()
            && rec_opt.is_some()
            && eff_w.is_finite();

        let quantiles = CalibrationQuantiles {
            p50: q_p50.unwrap_or(0.0),
            p90: q_p90.unwrap_or(0.0),
            p95: q_p95.unwrap_or(0.0),
            p99: q_p99.unwrap_or(0.0),
            p995: q_p995.unwrap_or(0.0),
        };
        let recommended_threshold = rec_opt.unwrap_or(0.0);

        // Evaluate threshold exceedance STRICTLY against the UNTRIMMED decayed
        // distribution so upper-tail mass is never masked by trimming! Use the
        // exact unrounded quantile when no caller threshold was supplied so 1-ULP
        // display rounding never manufactures false boundary exceedances.
        let eval_threshold_opt = if invalid_supplied_threshold {
            None
        } else {
            current_threshold.or_else(|| raw_rec.is_finite().then_some(raw_rec))
        };
        let exceedance_opt = eval_threshold_opt
            .and_then(|t| empirical_exceedance_rate_checked(&dist, eff_w, t))
            .and_then(round4_checked);

        let arithmetic_valid =
            !invalid_supplied_threshold && quantiles_valid && exceedance_opt.is_some();
        let empirical_exceedance_rate = exceedance_opt.unwrap_or(1.0);
        let held_out_exceedance_rate = if arithmetic_valid {
            self.compute_chronological_held_out_exceedance(&entries, eff_w, current_threshold)
        } else {
            None
        };
        // Conservative gating rate: max of full-window untrimmed exceedance and
        // independent chronological held-out exceedance (`Fable P1-18`).
        let gating_exceedance_rate = held_out_exceedance_rate
            .map_or(empirical_exceedance_rate, |ho| {
                empirical_exceedance_rate.max(ho)
            });
        let projected_fp_rate = gating_exceedance_rate;

        let mut warning_notes = Vec::new();
        if !arithmetic_valid {
            warning_notes.push(
                "Invalid or non-finite calibration threshold or score distribution; readiness failed closed."
                    .to_string(),
            );
        }
        if obs_cnt < self.config.min_samples_required {
            warning_notes.push(format!(
                "Insufficient shadow samples: observed {} of {} required.",
                obs_cnt, self.config.min_samples_required
            ));
        }
        if eff_w < self.config.min_effective_weight {
            warning_notes.push(format!(
                "Effective decayed sample weight ({:.2}) is below minimum ({:.2}); collect fresher observations.",
                eff_w, self.config.min_effective_weight
            ));
        }
        if !was_trimmed && self.config.trimmed_fraction > 0.0 {
            warning_notes.push(
                "Sample count is too small for symmetric tail trimming; quantiles are untrimmed."
                    .to_string(),
            );
        }
        match level {
            StratumFallbackLevel::Fine => {}
            StratumFallbackLevel::TargetSourceClass => {
                warning_notes.push(
                    "Fell back to target+source+class stratum because the fine cadence/tier stratum had insufficient samples."
                        .to_string(),
                );
            }
            StratumFallbackLevel::Target => {
                warning_notes.push(
                    "Fell back to target-level stratum because finer strata had insufficient samples."
                        .to_string(),
                );
            }
            StratumFallbackLevel::TenantGlobal => {
                warning_notes.push(
                    "Fell back to tenant-global stratum; collect target-specific observations before promoting."
                        .to_string(),
                );
            }
            StratumFallbackLevel::Insufficient => {
                warning_notes.push("No shadow calibration samples observed for this tenant.".to_string());
            }
        }
        if arithmetic_valid && empirical_exceedance_rate > self.config.max_projected_fp_rate_for_promotion {
            warning_notes.push(format!(
                "Untrimmed empirical threshold exceedance rate ({:.2}%) exceeds promotion ceiling ({:.2}%); consider raising threshold to {:.4}.",
                empirical_exceedance_rate * 100.0,
                self.config.max_projected_fp_rate_for_promotion * 100.0,
                recommended_threshold
            ));
        }
        let requires_held_out = current_threshold.is_none();
        let held_out_validated = !requires_held_out || held_out_exceedance_rate.is_some();
        if let Some(ho) = held_out_exceedance_rate {
            if arithmetic_valid && ho > self.config.max_projected_fp_rate_for_promotion {
                warning_notes.push(format!(
                    "Chronological held-out exceedance rate ({:.2}%) on the most recent 30% of observations exceeds promotion ceiling ({:.2}%); distribution may be drifting.",
                    ho * 100.0,
                    self.config.max_projected_fp_rate_for_promotion * 100.0,
                ));
            }
        } else if requires_held_out
            && arithmetic_valid
            && obs_cnt >= self.config.min_samples_required
            && eff_w >= self.config.min_effective_weight
        {
            warning_notes.push(
                "Insufficient chronological split for independent held-out validation; collect observations spanning a wider time range before promoting."
                    .to_string(),
            );
        }

        if boundary_excluded {
            warning_notes.push(
                "Excluded compressed boundary sample(s) spanning the window cutoff to prevent out-of-window contamination; promotion blocked until boundary clears."
                    .to_string(),
            );
        }
        if history_evicted {
            warning_notes.push(
                "Earlier in-window hourly calibration bucket(s) were evicted due to per-stratum capacity; promotion blocked until full window coverage is retained."
                    .to_string(),
            );
        }
        let target_specific_level = !matches!(
            level,
            StratumFallbackLevel::TenantGlobal | StratumFallbackLevel::Insufficient
        );
        let ready_for_promotion = arithmetic_valid
            && !boundary_excluded
            && !history_evicted
            && target_specific_level
            && held_out_validated
            && obs_cnt >= self.config.min_samples_required
            && eff_w >= self.config.min_effective_weight
            && gating_exceedance_rate <= self.config.max_projected_fp_rate_for_promotion;

        CalibrationReadiness {
            stratum_requested: norm_req,
            stratum_used: used_key,
            fallback_level: level,
            sample_count: obs_cnt,
            effective_sample_weight: round4_or_zero(eff_w),
            min_samples_required: self.config.min_samples_required,
            ready_for_promotion,
            recommended_threshold,
            projected_fp_rate,
            empirical_exceedance_rate,
            held_out_exceedance_rate,
            quantiles,
            trimmed_fraction: if was_trimmed {
                self.config.trimmed_fraction
            } else {
                0.0
            },
            warning_notes,
        }
    }

    fn empty_readiness(&self, norm_req: StratumKey) -> CalibrationReadiness {
        CalibrationReadiness {
            stratum_used: norm_req.clone(),
            stratum_requested: norm_req,
            fallback_level: StratumFallbackLevel::Insufficient,
            sample_count: 0,
            effective_sample_weight: 0.0,
            min_samples_required: self.config.min_samples_required,
            ready_for_promotion: false,
            recommended_threshold: 0.0,
            projected_fp_rate: 0.0,
            empirical_exceedance_rate: 0.0,
            held_out_exceedance_rate: None,
            quantiles: CalibrationQuantiles::default(),
            trimmed_fraction: 0.0,
            warning_notes: vec![format!(
                "No shadow calibration samples observed yet (0 of {} required).",
                self.config.min_samples_required
            )],
        }
    }

    /// List per-stratum readiness entries for a specific target inside `tenant_id`,
    /// ordered deterministically by sample count descending, capped at `limit`.
    pub fn list_strata_for_target(
        &self,
        tenant_id: &str,
        target_kind: CalibrationTargetKind,
        target_id: &str,
        eval_time_ms: i64,
        current_threshold: Option<f64>,
        limit: usize,
    ) -> Vec<CalibrationReadiness> {
        self.list_strata_for_target_in_window(
            tenant_id,
            target_kind,
            target_id,
            eval_time_ms,
            None,
            current_threshold,
            limit,
        )
    }

    /// Rolling-window-bounded variant of [`Self::list_strata_for_target`].
    #[allow(clippy::too_many_arguments)]
    pub fn list_strata_for_target_in_window(
        &self,
        tenant_id: &str,
        target_kind: CalibrationTargetKind,
        target_id: &str,
        eval_time_ms: i64,
        window_ms: Option<i64>,
        current_threshold: Option<f64>,
        limit: usize,
    ) -> Vec<CalibrationReadiness> {
        let tenant = normalize_key_token(tenant_id, "default", 128);
        let norm_target = normalize_key_token(target_id, WILDCARD_STRATUM, 160);
        let Some(partition) = self.tenants.get(&tenant) else {
            return Vec::new();
        };
        let min_ts = window_ms.map(|w| eval_time_ms.saturating_sub(w.max(0)));

        let mut matching: Vec<(&StratumKey, u64)> = partition
            .strata
            .iter()
            .filter_map(|(k, st)| {
                if k.target_kind != target_kind || k.target_id != norm_target {
                    return None;
                }
                let (_, _, obs, _, _) = st.decayed_window_samples(
                    eval_time_ms,
                    min_ts,
                    self.config.half_life_secs,
                );
                (obs > 0).then_some((k, obs))
            })
            .collect();
        matching.sort_by(|(a, ca), (b, cb)| cb.cmp(ca).then_with(|| a.cmp(b)));

        matching
            .into_iter()
            .take(limit.clamp(1, 64))
            .map(|(k, _)| {
                self.evaluate_readiness_in_window(k, eval_time_ms, window_ms, current_threshold)
            })
            .collect()
    }

    /// Return all distinct calibrated `target_id`s for `(tenant_id, target_kind)`
    /// (excluding the wildcard tenant-global bucket), sorted deterministically.
    pub fn targets_for_tenant(
        &self,
        tenant_id: &str,
        target_kind: CalibrationTargetKind,
    ) -> Vec<String> {
        let tenant = normalize_key_token(tenant_id, "default", 128);
        let Some(partition) = self.tenants.get(&tenant) else {
            return Vec::new();
        };
        let mut targets = BTreeMap::<String, u64>::new();
        for (k, st) in &partition.strata {
            if k.target_kind == target_kind && k.target_id != WILDCARD_STRATUM {
                let entry = targets.entry(k.target_id.clone()).or_insert(0);
                *entry = (*entry).max(st.total_observations);
            }
        }
        targets.into_keys().collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn record_observation_preserved(
        &mut self,
        key: &StratumKey,
        value: f64,
        base_weight: f64,
        obs_delta: u64,
        sample_min_time_ms: i64,
        sample_max_time_ms: i64,
        weight_ref_time_ms: i64,
    ) {
        if !value.is_finite() || !base_weight.is_finite() || base_weight <= 0.0 {
            return;
        }
        let tenant = normalize_key_token(&key.tenant_id, "default", 128);
        let norm_key = StratumKey {
            tenant_id: tenant.clone(),
            target_kind: key.target_kind,
            unit: key.unit,
            target_id: normalize_key_token(&key.target_id, WILDCARD_STRATUM, 160),
            source_type: normalize_key_token(&key.source_type, WILDCARD_STRATUM, 128),
            class_uid: key.class_uid,
            cadence_band: key.cadence_band,
            entity_tier: key.entity_tier,
        };
        self.access_seq = self.access_seq.saturating_add(1);
        let seq = self.access_seq;
        let partition = self.tenants.entry(tenant).or_default();
        let chain = norm_key.fallback_chain();
        let mut seen: Vec<StratumKey> = Vec::with_capacity(4);
        for (_, level_key) in chain {
            if !seen.contains(&level_key) {
                partition.record_single_stratum_preserved(
                    level_key.clone(),
                    value,
                    base_weight,
                    obs_delta,
                    sample_min_time_ms,
                    sample_max_time_ms,
                    weight_ref_time_ms,
                    seq,
                    &self.config,
                );
                seen.push(level_key);
            }
        }
    }

    /// Return a strictly tenant-scoped, source-RBAC-filtered copy of this
    /// calibrator containing ONLY observations visible to `tenant_id` for
    /// `(target_kind, target_id)` (plus the tenant's own `TenantGlobal` bucket).
    ///
    /// - When `denied_sources` is empty, copies the matching tenant strata via
    ///   `O(1)` `Arc::clone` refcount bumps with exact observation counts.
    /// - When `denied_sources` is non-empty, rebuilds target and tenant-global
    ///   rollups exclusively from resolved, non-denied leaf strata while
    ///   preserving each source stratum's original weight reference timestamp
    ///   and measurement unit (ZERO double-decay and fail-closed rejection of
    ///   empty/unknown/unresolved provenance!).
    pub fn scoped_clone_for_target(
        &self,
        tenant_id: &str,
        target_kind: CalibrationTargetKind,
        target_id: &str,
        denied_sources: &BTreeSet<String>,
    ) -> Self {
        let norm_tenant = normalize_key_token(tenant_id, "default", 128);
        let norm_target = normalize_key_token(target_id, WILDCARD_STRATUM, 160);
        let mut out = Self::new(self.config.clone());
        let Some(partition) = self.tenants.get(&norm_tenant) else {
            return out;
        };

        if denied_sources.is_empty() {
            let mut dst = TenantCalibrationPartition::default();
            for (k, st) in &partition.strata {
                if k.target_kind == target_kind
                    && (k.target_id == norm_target || k.is_tenant_global())
                {
                    dst.strata.insert(k.clone(), Arc::clone(st));
                }
            }
            if !dst.strata.is_empty() {
                out.tenants.insert(norm_tenant, dst);
            }
            return out;
        }

        // Source-restricted viewer: only replay leaf fine strata whose
        // `source_type` is explicitly resolved (never `*`, `unknown`, empty,
        // or `UNRESOLVED_SOURCE_SENTINEL`) and NOT denied.
        let mut has_finer_index: BTreeSet<(CalibrationUnit, String, String, u32)> = BTreeSet::new();
        for k in partition.strata.keys() {
            if k.target_kind == target_kind
                && (k.cadence_band != CadenceBand::All || k.entity_tier != EntityTier::All)
            {
                has_finer_index.insert((
                    k.unit,
                    k.target_id.clone(),
                    k.source_type.clone(),
                    k.class_uid,
                ));
            }
        }

        for (k, st) in &partition.strata {
            if k.target_kind != target_kind {
                continue;
            }
            if is_source_denied_or_unresolved(&k.source_type, denied_sources) {
                continue;
            }
            // Replay only finest-level keys (avoid double-counting TargetSourceClass
            // when Fine exists for the same (unit, target, source, class)).
            let is_target_source_class_rollup =
                k.cadence_band == CadenceBand::All && k.entity_tier == EntityTier::All;
            if is_target_source_class_rollup
                && has_finer_index.contains(&(
                    k.unit,
                    k.target_id.clone(),
                    k.source_type.clone(),
                    k.class_uid,
                ))
            {
                continue;
            }
            if st.last_event_time_ms == i64::MIN {
                continue;
            }
            for bucket in st.hour_buckets.values() {
                for sample in bucket {
                    let share = sample.obs_count.max(1);
                    let min_ts = sample.effective_min_time_ms();
                    if k.target_id == norm_target {
                        out.record_observation_preserved(
                            k,
                            sample.value,
                            sample.weight,
                            share,
                            min_ts,
                            sample.event_time_ms,
                            sample.event_time_ms,
                        );
                    } else {
                        let global_key = StratumKey {
                            tenant_id: norm_tenant.clone(),
                            target_kind,
                            unit: k.unit,
                            target_id: WILDCARD_STRATUM.to_string(),
                            source_type: WILDCARD_STRATUM.to_string(),
                            class_uid: 0,
                            cadence_band: CadenceBand::All,
                            entity_tier: EntityTier::All,
                        };
                        out.record_observation_preserved(
                            &global_key,
                            sample.value,
                            sample.weight,
                            share,
                            min_ts,
                            sample.event_time_ms,
                            sample.event_time_ms,
                        );
                    }
                }
            }
            if let Some(ev_ts) = st.evicted_hour_max_ts {
                let target_key = if k.target_id == norm_target {
                    k.clone()
                } else {
                    StratumKey {
                        tenant_id: norm_tenant.clone(),
                        target_kind,
                        unit: k.unit,
                        target_id: WILDCARD_STRATUM.to_string(),
                        source_type: WILDCARD_STRATUM.to_string(),
                        class_uid: 0,
                        cadence_band: CadenceBand::All,
                        entity_tier: EntityTier::All,
                    }
                };
                if let Some(out_part) = out.tenants.get_mut(&norm_tenant) {
                    for (_, level_key) in target_key.fallback_chain() {
                        if let Some(dst_arc) = out_part.strata.get_mut(&level_key) {
                            let dst = Arc::make_mut(dst_arc);
                            dst.evicted_hour_max_ts = Some(
                                dst.evicted_hour_max_ts
                                    .map_or(ev_ts, |prev| prev.max(ev_ts)),
                            );
                        }
                    }
                }
            }
        }
        out
    }

    /// Export a compact, bounded, versioned snapshot suitable for persistence.
    pub fn to_snapshot(&self, captured_at_ms: i64) -> StratumCalibrationSnapshot {
        let mut strata = Vec::new();
        let mut tenant_names: Vec<&String> = self.tenants.keys().collect();
        tenant_names.sort();
        for tenant_name in tenant_names.into_iter().take(self.config.max_tenants) {
            let Some(part) = self.tenants.get(tenant_name) else {
                continue;
            };
            let mut entries: Vec<(&StratumKey, &Arc<StratumState>)> = part.strata.iter().collect();
            entries.sort_by(|(ka, sa), (kb, sb)| {
                kb.is_coarse_fallback()
                    .cmp(&ka.is_coarse_fallback())
                    .then_with(|| sb.total_observations.cmp(&sa.total_observations))
                    .then_with(|| ka.cmp(kb))
            });
            for (k, st) in entries.into_iter().take(self.config.max_strata_per_tenant) {
                let (samples, evicted_hour_max_ts) =
                    if st.total_samples > self.config.max_samples_per_stratum {
                        let mut tmp = (**st).clone();
                        tmp.compress(self.config.max_samples_per_stratum, self.config.half_life_secs);
                        (tmp.all_samples_flat(), tmp.evicted_hour_max_ts)
                    } else {
                        (st.all_samples_flat(), st.evicted_hour_max_ts)
                    };
                strata.push(StratumSnapshotEntry {
                    key: k.clone(),
                    total_observations: st.total_observations,
                    last_event_time_ms: st.last_event_time_ms,
                    evicted_hour_max_ts,
                    samples,
                });
            }
        }
        StratumCalibrationSnapshot {
            version: CALIBRATION_SNAPSHOT_VERSION,
            captured_at_ms,
            config: self.config.clone(),
            strata,
        }
    }

    /// Restore a [`StratumCalibrator`] from a snapshot while strictly enforcing
    /// version compatibility (`Fable P2-32`: rejects legacy v1 pre-decayed snapshots
    /// fail-closed) and every tenant, stratum, and per-stratum sample bound.
    pub fn from_snapshot(snapshot: StratumCalibrationSnapshot) -> Self {
        let cfg = snapshot.config.sanitized();
        let mut cal = Self::new(cfg.clone());
        if snapshot.version != CALIBRATION_SNAPSHOT_VERSION {
            return cal;
        }
        for entry in snapshot.strata {
            let tenant = normalize_key_token(&entry.key.tenant_id, "default", 128);
            if !cal.tenants.contains_key(&tenant) && cal.tenants.len() >= cfg.max_tenants {
                continue;
            }
            cal.access_seq = cal.access_seq.saturating_add(1);
            let seq = cal.access_seq;
            let norm_key = StratumKey {
                tenant_id: tenant.clone(),
                target_kind: entry.key.target_kind,
                unit: entry.key.unit,
                target_id: normalize_key_token(&entry.key.target_id, WILDCARD_STRATUM, 160),
                source_type: normalize_key_token(&entry.key.source_type, WILDCARD_STRATUM, 128),
                class_uid: entry.key.class_uid,
                cadence_band: entry.key.cadence_band,
                entity_tier: entry.key.entity_tier,
            };
            let part = cal.tenants.entry(tenant).or_default();
            part.last_access_seq = seq;
            if !part.strata.contains_key(&norm_key)
                && part.strata.len() >= cfg.max_strata_per_tenant
            {
                part.evict_strata_batch(cfg.max_strata_per_tenant);
            }
            let mut hour_buckets: BTreeMap<i64, Vec<WeightedSample>> = BTreeMap::new();
            let mut total_samples = 0usize;
            for mut s in entry.samples {
                if !s.value.is_finite() || !s.weight.is_finite() || s.weight < MIN_RETAINED_WEIGHT {
                    continue;
                }
                s.min_event_time_ms = s.effective_min_time_ms();
                s.obs_count = s.obs_count.max(1);
                let hb = utc_hour_bucket(s.event_time_ms);
                hour_buckets.entry(hb).or_default().push(s);
                total_samples += 1;
            }
            let mut st = StratumState {
                hour_buckets,
                total_samples,
                total_observations: entry.total_observations,
                last_event_time_ms: entry.last_event_time_ms,
                evicted_hour_max_ts: entry.evicted_hour_max_ts,
                last_access_seq: seq,
            };
            let max_buckets = MAX_RETAINED_TIME_BUCKETS.max(cfg.max_samples_per_stratum);
            if st.hour_buckets.len() > max_buckets {
                st.drop_oldest_buckets_to_limit(max_buckets);
            }
            if st.total_samples > cfg.max_samples_per_stratum {
                st.compress(cfg.max_samples_per_stratum, cfg.half_life_secs);
            }
            part.strata.insert(norm_key, Arc::new(st));
        }
        cal
    }
}

// =============================================================================
// Shared Wilson 95% Calibration Math & Reliability Buckets (NAN-6215)
// =============================================================================

/// Two-sided 95% normal quantile (`z_{0.975}`) for the Wilson score interval.
pub const WILSON_Z_95: f64 = 1.959_963_984_540_054;

/// Canonical Wilson 95% lower bound of binomial precision `successes / total`.
///
/// - Returns `0.0` when `total == 0` (fail-closed cold start).
/// - Clamps `successes <= total` defensively so malformed inputs never exceed `1.0`
///   or produce `NaN`.
/// - Output is always finite and clamped to `[0.0, 1.0]`.
pub fn wilson_lower_bound(successes: u64, total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let n = total as f64;
    let p = successes.min(total) as f64 / n;
    let z = WILSON_Z_95;
    let z2 = z * z;
    let centre = p + z2 / (2.0 * n);
    let margin = z * ((p * (1.0 - p) / n) + z2 / (4.0 * n * n)).sqrt();
    let lb = (centre - margin) / (1.0 + z2 / n);
    if lb.is_finite() {
        lb.clamp(0.0, 1.0)
    } else {
        0.0
    }
}

/// Optional-returning variant of [`wilson_lower_bound`]: returns `None` when
/// `total == 0` (used by hunt reviewer calibration reports and evals).
pub fn wilson_lower_bound_opt(successes: u64, total: u64) -> Option<f64> {
    (total > 0).then(|| wilson_lower_bound(successes, total))
}

/// Confidence bands (§14.2 step 7): low < 0.5 <= medium < 0.8 <= high.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ConfidenceBand {
    Low,
    Medium,
    High,
}

impl ConfidenceBand {
    pub fn as_str(self) -> &'static str {
        match self {
            ConfidenceBand::Low => "low",
            ConfidenceBand::Medium => "medium",
            ConfidenceBand::High => "high",
        }
    }

    /// `[lower, upper)` (the high band includes 1.0).
    pub fn bounds(self) -> (f64, f64) {
        match self {
            ConfidenceBand::Low => (0.0, 0.5),
            ConfidenceBand::Medium => (0.5, 0.8),
            ConfidenceBand::High => (0.8, 1.0),
        }
    }
}

/// Map a self-reported confidence score in `[0.0, 1.0]` to its canonical
/// [`ConfidenceBand`]. Non-finite values map fail-closed to [`ConfidenceBand::Low`].
pub fn confidence_band(confidence: f64) -> ConfidenceBand {
    if !confidence.is_finite() {
        return ConfidenceBand::Low;
    }
    if confidence >= 0.8 {
        ConfidenceBand::High
    } else if confidence >= 0.5 {
        ConfidenceBand::Medium
    } else {
        ConfidenceBand::Low
    }
}

/// One confidence band of the reliability table: does the reviewer's
/// self-reported confidence match how often it was right? (review N5).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ReliabilityBucket {
    /// `low` | `medium` | `high`.
    pub band: String,
    pub lower: f64,
    pub upper: f64,
    pub verdicts: i64,
    /// Verdicts whose lead resolved real or not real.
    pub resolved: i64,
    /// Resolved verdicts that matched the outcome (escalated and real, or
    /// benign and not real).
    pub correct: i64,
    pub accuracy: Option<f64>,
    pub mean_confidence: Option<f64>,
}

/// Build the canonical 3-band (`low`, `medium`, `high`) reliability table from
/// `(predicted_confidence, resolved_outcome_correct)` pairs.
///
/// - `Some(true)` counts as resolved & correct.
/// - `Some(false)` counts as resolved & incorrect.
/// - `None` counts toward `verdicts` and `mean_confidence`, not `resolved`.
pub fn build_reliability_buckets(samples: &[(f64, Option<bool>)]) -> Vec<ReliabilityBucket> {
    let bands = [ConfidenceBand::Low, ConfidenceBand::Medium, ConfidenceBand::High];
    let mut accum: [(i64, i64, i64, f64); 3] = [(0, 0, 0, 0.0); 3];
    for &(conf, outcome) in samples {
        let clamped = if conf.is_finite() {
            conf.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let idx = confidence_band(clamped) as usize;
        let b = &mut accum[idx];
        b.0 += 1;
        b.3 += clamped;
        if let Some(correct) = outcome {
            b.1 += 1;
            if correct {
                b.2 += 1;
            }
        }
    }
    bands
        .iter()
        .zip(accum)
        .map(|(band, (verdicts, resolved, correct, sum))| {
            let (lower, upper) = band.bounds();
            ReliabilityBucket {
                band: band.as_str().to_string(),
                lower,
                upper,
                verdicts,
                resolved,
                correct,
                accuracy: (resolved > 0).then(|| correct as f64 / resolved as f64),
                mean_confidence: (verdicts > 0).then(|| sum / verdicts as f64),
            }
        })
        .collect()
}

// =============================================================================
// Server-Recorded EvidenceLedger & Deterministic Citation Verification (NAN-6215)
// =============================================================================

/// Bounded memory ceiling on server-recorded event IDs in one [`EvidenceLedger`].
pub const MAX_LEDGER_EVENT_IDS: usize = 4_096;
/// Bounded memory ceiling on server-recorded file hashes in one [`EvidenceLedger`].
pub const MAX_LEDGER_FILE_HASHES: usize = 1_024;
/// Bounded memory ceiling on server-recorded SOAR artifacts in one [`EvidenceLedger`].
pub const MAX_LEDGER_SOAR_ARTIFACTS: usize = 256;
/// Bounded memory ceiling on server-recorded baseline deviations in one [`EvidenceLedger`].
pub const MAX_LEDGER_BASELINE_DEVIATIONS: usize = 512;
/// Bounded memory ceiling on server-recorded entity artifacts in one [`EvidenceLedger`].
pub const MAX_LEDGER_ENTITY_ARTIFACTS: usize = 2_048;
/// Maximum citations accepted in a single verdict verification call.
pub const MAX_VERIFIED_CITATIONS: usize = 200;
/// Maximum byte length of a canonicalized citation token stored in [`EvidenceLedger`].
const MAX_CITATION_TOKEN_BYTES: usize = 512;

/// Typed, machine-verifiable evidence citation emitted by autonomous investigators
/// and verified deterministically against the server-recorded [`EvidenceLedger`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EvidenceCitation {
    /// A SIEM event UID (`metadata.uid` / `event_id`) observed in a server query
    /// or alert `matched_events` payload, with optional OCSF `metadata.log_source`.
    EventId {
        event_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        log_source: Option<String>,
    },
    /// A cryptographic file/process hash (`md5` | `sha1` | `sha256` | `sha512`)
    /// observed in a server SIEM row, TI lookup, or SOAR read result.
    FileHash { algorithm: String, digest: String },
    /// A server-executed read-only SOAR run artifact identified by `(run_id, sha256)`
    /// and optional action identifier (`pack.action`).
    SoarArtifact {
        run_id: String,
        sha256: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        action_id: Option<String>,
    },
    /// A server-observed continuous baseline deviation or episode identifier.
    BaselineDeviation { deviation_uid: String },
    /// A server-observed entity artifact (`user`, `host`, `ip`, `domain`, `process`,
    /// `file`, `url`, `hash`, etc.) returned by a server query or enrichment.
    EntityArtifact { kind: String, value: String },
}

impl EvidenceCitation {
    /// `true` for primary empirical artifacts (`event_id`, `file_hash`,
    /// `soar_artifact`, `baseline_deviation`); `false` for `entity_artifact`,
    /// which may be seeded from the driving alert before investigation queries
    /// run and therefore cannot satisfy grounding alone (`Fable R1 P1-1`).
    pub const fn is_primary_empirical(&self) -> bool {
        matches!(
            self,
            Self::EventId { .. }
                | Self::FileHash { .. }
                | Self::SoarArtifact { .. }
                | Self::BaselineDeviation { .. }
        )
    }

    /// Compact diagnostic label for audit logs and verification error messages.
    pub fn label(&self) -> String {
        match self {
            Self::EventId { event_id, log_source } => match log_source {
                Some(src) => format!("event_id:{event_id} (log_source={src})"),
                None => format!("event_id:{event_id}"),
            },
            Self::FileHash { algorithm, digest } => format!("file_hash:{algorithm}:{digest}"),
            Self::SoarArtifact {
                run_id,
                sha256,
                action_id,
            } => match action_id {
                Some(aid) => format!("soar_artifact:{run_id}:{sha256} (action={aid})"),
                None => format!("soar_artifact:{run_id}:{sha256}"),
            },
            Self::BaselineDeviation { deviation_uid } => {
                format!("baseline_deviation:{deviation_uid}")
            }
            Self::EntityArtifact { kind, value } => format!("entity_artifact:{kind}:{value}"),
        }
    }
}

fn canonical_token(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_CITATION_TOKEN_BYTES {
        return None;
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

fn canonical_hash_algorithm(raw: &str) -> Option<String> {
    let norm = canonical_token(raw)?;
    let compact: String = norm.chars().filter(|c| *c != '-' && *c != '_').collect();
    match compact.as_str() {
        "md5" => Some("md5".to_string()),
        "sha1" => Some("sha1".to_string()),
        "sha256" => Some("sha256".to_string()),
        "sha512" => Some("sha512".to_string()),
        _ => None,
    }
}

fn expected_hex_len(algorithm: &str) -> Option<usize> {
    match algorithm {
        "md5" => Some(32),
        "sha1" => Some(40),
        "sha256" => Some(64),
        "sha512" => Some(128),
        _ => None,
    }
}

/// Infer canonical hash algorithm from hex digest length (`32`/`40`/`64`/`128`).
pub fn infer_hash_algorithm_from_hex(digest: &str) -> Option<&'static str> {
    let trimmed = digest.trim();
    if !trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    match trimmed.len() {
        32 => Some("md5"),
        40 => Some("sha1"),
        64 => Some("sha256"),
        128 => Some("sha512"),
        _ => None,
    }
}

fn canonical_file_hash(algorithm: &str, digest: &str) -> Option<(String, String)> {
    let algo = canonical_hash_algorithm(algorithm)?;
    let expected = expected_hex_len(&algo)?;
    let mut d = digest.trim().to_ascii_lowercase();
    if let Some((prefix, rest)) = d.split_once(':') {
        if canonical_hash_algorithm(prefix).as_deref() == Some(algo.as_str()) {
            d = rest.trim().to_string();
        }
    }
    if d.len() != expected || !d.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some((algo, d))
}

fn canonical_sha256_hex(digest: &str) -> Option<String> {
    canonical_file_hash("sha256", digest).map(|(_, d)| d)
}

/// Server-populated ledger of verified evidence observed during an investigation.
///
/// Only trusted server query executors, baseline clients, TI services, and SOAR
/// runners write to this ledger — NEVER model outputs. Deterministic verification
/// ([`verify_case_citations`]) checks every model-emitted [`EvidenceCitation`]
/// against this ledger fail-closed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct EvidenceLedger {
    /// Canonicalized `event_id` -> observed canonical `metadata.log_source` set.
    #[serde(default)]
    pub event_ids: BTreeMap<String, BTreeSet<String>>,
    /// Canonicalized `(algorithm, lowercase_hex_digest)` file/process hashes.
    #[serde(default)]
    pub file_hashes: BTreeSet<(String, String)>,
    /// Canonicalized `run_id -> lowercase_sha256 -> observed canonical action_id`s.
    /// Nested string-keyed maps ensure lossless `serde_json` and OpenAPI serialization.
    #[serde(default)]
    pub soar_artifacts: BTreeMap<String, BTreeMap<String, BTreeSet<String>>>,
    /// Canonicalized baseline deviation / episode identifiers.
    #[serde(default)]
    pub baseline_deviations: BTreeSet<String>,
    /// Canonicalized `(kind, value)` entity artifacts observed in server outputs.
    #[serde(default)]
    pub entity_artifacts: BTreeSet<(String, String)>,
}

impl EvidenceLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a server-observed SIEM event ID with optional OCSF `metadata.log_source`.
    /// Returns `true` if accepted (canonical and within capacity).
    pub fn record_event_id(&mut self, event_id: &str, log_source: Option<&str>) -> bool {
        let Some(id) = canonical_token(event_id) else {
            return false;
        };
        if !self.event_ids.contains_key(&id) && self.event_ids.len() >= MAX_LEDGER_EVENT_IDS {
            return false;
        }
        let sources = self.event_ids.entry(id).or_default();
        if let Some(src) = log_source.and_then(canonical_token) {
            sources.insert(src);
        }
        true
    }

    /// Record a server-observed cryptographic file/process hash.
    /// Returns `true` if valid and within capacity.
    pub fn record_file_hash(&mut self, algorithm: &str, digest: &str) -> bool {
        let Some(pair) = canonical_file_hash(algorithm, digest) else {
            return false;
        };
        if !self.file_hashes.contains(&pair) && self.file_hashes.len() >= MAX_LEDGER_FILE_HASHES {
            return false;
        }
        self.file_hashes.insert(pair);
        true
    }

    /// Number of distinct `(run_id, sha256)` SOAR artifacts currently recorded.
    pub fn soar_artifact_count(&self) -> usize {
        self.soar_artifacts.values().map(BTreeMap::len).sum()
    }

    /// Record a server-observed read-only SOAR artifact `(run_id, sha256, action_id)`.
    /// Returns `true` if `run_id` is non-empty, `sha256` is valid 64-hex, and within capacity.
    pub fn record_soar_artifact(
        &mut self,
        run_id: &str,
        sha256: &str,
        action_id: Option<&str>,
    ) -> bool {
        let Some(run) = canonical_token(run_id) else {
            return false;
        };
        let Some(hash) = canonical_sha256_hex(sha256) else {
            return false;
        };
        let already_present = self
            .soar_artifacts
            .get(&run)
            .is_some_and(|hashes| hashes.contains_key(&hash));
        if !already_present && self.soar_artifact_count() >= MAX_LEDGER_SOAR_ARTIFACTS {
            return false;
        }
        let actions = self
            .soar_artifacts
            .entry(run)
            .or_default()
            .entry(hash)
            .or_default();
        if let Some(aid) = action_id.and_then(canonical_token) {
            actions.insert(aid);
        }
        true
    }

    /// Record a server-observed continuous baseline deviation or episode UID.
    pub fn record_baseline_deviation(&mut self, deviation_uid: &str) -> bool {
        let Some(uid) = canonical_token(deviation_uid) else {
            return false;
        };
        if !self.baseline_deviations.contains(&uid)
            && self.baseline_deviations.len() >= MAX_LEDGER_BASELINE_DEVIATIONS
        {
            return false;
        }
        self.baseline_deviations.insert(uid);
        true
    }

    /// Record a server-observed entity artifact `(kind, value)`.
    pub fn record_entity_artifact(&mut self, kind: &str, value: &str) -> bool {
        let (Some(k), Some(v)) = (canonical_token(kind), canonical_token(value)) else {
            return false;
        };
        let pair = (k, v);
        if !self.entity_artifacts.contains(&pair)
            && self.entity_artifacts.len() >= MAX_LEDGER_ENTITY_ARTIFACTS
        {
            return false;
        }
        self.entity_artifacts.insert(pair);
        true
    }

    /// Merge another server-recorded ledger into `self`, respecting all caps.
    pub fn merge(&mut self, other: &EvidenceLedger) {
        for (id, sources) in &other.event_ids {
            if sources.is_empty() {
                self.record_event_id(id, None);
            } else {
                for src in sources {
                    self.record_event_id(id, Some(src));
                }
            }
        }
        for (algo, digest) in &other.file_hashes {
            self.record_file_hash(algo, digest);
        }
        for (run_id, by_hash) in &other.soar_artifacts {
            for (sha256, actions) in by_hash {
                if actions.is_empty() {
                    self.record_soar_artifact(run_id, sha256, None);
                } else {
                    for action in actions {
                        self.record_soar_artifact(run_id, sha256, Some(action));
                    }
                }
            }
        }
        for uid in &other.baseline_deviations {
            self.record_baseline_deviation(uid);
        }
        for (kind, value) in &other.entity_artifacts {
            self.record_entity_artifact(kind, value);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.event_ids.is_empty()
            && self.file_hashes.is_empty()
            && self.soar_artifacts.is_empty()
            && self.baseline_deviations.is_empty()
            && self.entity_artifacts.is_empty()
    }

    pub fn total_entries(&self) -> usize {
        self.event_ids.len()
            + self.file_hashes.len()
            + self.soar_artifact_count()
            + self.baseline_deviations.len()
            + self.entity_artifacts.len()
    }
}

/// One citation that failed deterministic verification against [`EvidenceLedger`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct UnverifiedCitation {
    pub citation: EvidenceCitation,
    pub reason: String,
}

/// Deterministic verification report produced by [`verify_case_citations`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CitationVerificationReport {
    /// `true` ONLY when at least one primary empirical citation was verified
    /// (`primary_verified_count >= 1`) AND every supplied citation matched an
    /// entry in the server-recorded [`EvidenceLedger`].
    pub passed: bool,
    /// Distinct verified citations across all citation variants (deduplicated
    /// by canonical identity).
    pub verified_count: usize,
    /// Distinct verified primary empirical citations (`event_id`, `file_hash`,
    /// `soar_artifact`, `baseline_deviation`). Must be `>= 1` for `passed == true`.
    #[serde(default)]
    pub primary_verified_count: usize,
    pub unverified: Vec<UnverifiedCitation>,
    pub empty_citations: bool,
    pub reasons: Vec<String>,
}

/// Deterministically verify model-emitted typed citations against the
/// server-recorded [`EvidenceLedger`].
///
/// **Fail-closed invariants:**
/// 1. Empty `citations` ALWAYS fails (`passed == false`, `empty_citations == true`).
/// 2. Exceeding [`MAX_VERIFIED_CITATIONS`] ALWAYS fails.
/// 3. EVERY cited `EventId`, `FileHash`, `SoarArtifact`, `BaselineDeviation`, and
///    `EntityArtifact` MUST canonicalize cleanly and match an exact server-recorded
///    entry in `ledger`. If ANY single citation is missing, malformed, or mismatched
///    (e.g. wrong `log_source`, wrong SOAR `sha256`, or wrong `action_id`), the
///    entire report fails closed (`passed == false`).
/// 4. Verified citations are deduplicated by canonical identity before counting
///    `verified_count` and `primary_verified_count`.
/// 5. At least one primary empirical citation (`event_id`, `file_hash`,
///    `soar_artifact`, or `baseline_deviation`) MUST verify (`primary_verified_count >= 1`).
///    Citing `entity_artifact` entries alone fails closed (`no_primary_empirical_citation`).
pub fn verify_case_citations(
    citations: &[EvidenceCitation],
    ledger: &EvidenceLedger,
) -> CitationVerificationReport {
    if citations.is_empty() {
        return CitationVerificationReport {
            passed: false,
            verified_count: 0,
            primary_verified_count: 0,
            unverified: Vec::new(),
            empty_citations: true,
            reasons: vec!["verdict supplied zero typed evidence citations".to_string()],
        };
    }

    if citations.len() > MAX_VERIFIED_CITATIONS {
        return CitationVerificationReport {
            passed: false,
            verified_count: 0,
            primary_verified_count: 0,
            unverified: Vec::new(),
            empty_citations: false,
            reasons: vec![format!(
                "verdict supplied {} citations, exceeding limit of {}",
                citations.len(),
                MAX_VERIFIED_CITATIONS
            )],
        };
    }

    let mut seen_verified: BTreeSet<String> = BTreeSet::new();
    let mut verified_count = 0usize;
    let mut primary_verified_count = 0usize;
    let mut unverified = Vec::new();
    let mut reasons = Vec::new();

    for citation in citations {
        let check: Result<String, String> = match citation {
            EvidenceCitation::EventId {
                event_id,
                log_source,
            } => match canonical_token(event_id) {
                None => Err("invalid or empty event_id citation".to_string()),
                Some(norm_id) => match ledger.event_ids.get(&norm_id) {
                    None => Err(format!(
                        "event_id '{}' was not observed in server query results",
                        norm_id
                    )),
                    Some(observed_sources) => {
                        if let Some(raw_src) = log_source.as_deref() {
                            match canonical_token(raw_src) {
                                None => Err(format!(
                                    "event_id '{}' specified invalid log_source",
                                    norm_id
                                )),
                                Some(norm_src) if observed_sources.contains(&norm_src) => {
                                    Ok(format!("event_id:{norm_id}"))
                                }
                                Some(norm_src) => Err(format!(
                                    "event_id '{}' log_source '{}' does not match observed source(s)",
                                    norm_id, norm_src
                                )),
                            }
                        } else {
                            Ok(format!("event_id:{norm_id}"))
                        }
                    }
                },
            },
            EvidenceCitation::FileHash { algorithm, digest } => {
                match canonical_file_hash(algorithm, digest) {
                    None => Err(format!(
                        "malformed file_hash citation (algorithm='{}')",
                        algorithm.trim()
                    )),
                    Some(pair) if ledger.file_hashes.contains(&pair) => {
                        Ok(format!("file_hash:{}:{}", pair.0, pair.1))
                    }
                    Some((algo, hex)) => Err(format!(
                        "file_hash {}:{} was not observed in server evidence",
                        algo, hex
                    )),
                }
            }
            EvidenceCitation::SoarArtifact {
                run_id,
                sha256,
                action_id,
            } => match (canonical_token(run_id), canonical_sha256_hex(sha256)) {
                (None, _) => Err("invalid or empty soar_artifact run_id".to_string()),
                (_, None) => Err(format!(
                    "soar_artifact '{}' carries invalid sha256 digest",
                    run_id.trim()
                )),
                (Some(norm_run), Some(norm_sha)) => {
                    match ledger
                        .soar_artifacts
                        .get(&norm_run)
                        .and_then(|by_hash| by_hash.get(&norm_sha))
                    {
                        None => Err(format!(
                            "soar_artifact run_id='{}' sha256='{}' was not recorded by server SOAR execution",
                            norm_run, norm_sha
                        )),
                        Some(observed_actions) => {
                            if let Some(raw_aid) = action_id.as_deref() {
                                match canonical_token(raw_aid) {
                                    None => Err(format!(
                                        "soar_artifact '{}' specified invalid action_id",
                                        norm_run
                                    )),
                                    Some(norm_aid) if observed_actions.contains(&norm_aid) => {
                                        Ok(format!("soar_artifact:{norm_run}:{norm_sha}"))
                                    }
                                    Some(norm_aid) => Err(format!(
                                        "soar_artifact '{}' action_id '{}' does not match recorded action",
                                        norm_run, norm_aid
                                    )),
                                }
                            } else {
                                Ok(format!("soar_artifact:{norm_run}:{norm_sha}"))
                            }
                        }
                    }
                }
            },
            EvidenceCitation::BaselineDeviation { deviation_uid } => {
                match canonical_token(deviation_uid) {
                    None => Err("invalid or empty baseline_deviation deviation_uid".to_string()),
                    Some(norm_uid) if ledger.baseline_deviations.contains(&norm_uid) => {
                        Ok(format!("baseline_deviation:{norm_uid}"))
                    }
                    Some(norm_uid) => Err(format!(
                        "baseline_deviation '{}' was not observed in server baseline ledger",
                        norm_uid
                    )),
                }
            }
            EvidenceCitation::EntityArtifact { kind, value } => {
                // NAN-6279: Accept exact `(kind, value)` in `ledger.entity_artifacts`.
                // If not found verbatim, allow splitting `value` on the FIRST `:` into
                // `(inner_kind, inner_value)` ONLY when:
                //   1. `kind` is a known generic/schema-confused wrapper kind (never an
                //      arbitrary/bogus prefix like `bogus_prefix:user:alice`), AND
                //   2. For concrete entity subtype wrappers (`process`, `user`, `host`,
                //      `ip`, `domain`, `file`, `url`, `hash`), `inner_kind` is a baseline
                //      relation kind (not another concrete subtype, preventing double-split
                //      bypasses like `process:user:alice`), AND
                //   3. The resulting `(inner_kind, inner_value)` is literally present in
                //      `ledger.entity_artifacts`.
                let is_pure_wrapper = |k: &str| matches!(k, "entity_artifact" | "baseline" | "relation");
                let is_concrete_subtype = |k: &str| {
                    matches!(
                        k,
                        "process" | "user" | "host" | "ip" | "domain" | "file" | "url" | "hash"
                    )
                };
                let split_verified = |outer_kind: &str| -> Option<String> {
                    let pure = is_pure_wrapper(outer_kind);
                    let concrete = is_concrete_subtype(outer_kind);
                    if !pure && !concrete {
                        return None;
                    }
                    let (raw_ik, raw_iv) = value.trim().split_once(':')?;
                    let ik = canonical_token(raw_ik)?;
                    let iv = canonical_token(raw_iv)?;
                    // Prevent cross-subtype / double-split spoofing (`process:user:alice`).
                    if concrete && (is_concrete_subtype(&ik) || is_pure_wrapper(&ik)) {
                        return None;
                    }
                    ledger
                        .entity_artifacts
                        .contains(&(ik.clone(), iv.clone()))
                        .then(|| format!("entity_artifact:{ik}:{iv}"))
                };

                match (canonical_token(kind), canonical_token(value)) {
                    (Some(k), Some(v)) if ledger.entity_artifacts.contains(&(k.clone(), v.clone())) => {
                        Ok(format!("entity_artifact:{k}:{v}"))
                    }
                    (Some(k), Some(v)) => match split_verified(&k) {
                        Some(canonical) => Ok(canonical),
                        None => Err(format!(
                            "entity_artifact {}:{} was not observed in server evidence",
                            k, v
                        )),
                    },
                    (Some(k), None) => match split_verified(&k) {
                        Some(canonical) => Ok(canonical),
                        None => Err("invalid or empty entity_artifact citation".to_string()),
                    },
                    _ => Err("invalid or empty entity_artifact citation".to_string()),
                }
            }
        };

        match check {
            Ok(canonical_key) => {
                if seen_verified.insert(canonical_key) {
                    verified_count += 1;
                    if citation.is_primary_empirical() {
                        primary_verified_count += 1;
                    }
                }
            }
            Err(reason) => {
                reasons.push(reason.clone());
                unverified.push(UnverifiedCitation {
                    citation: citation.clone(),
                    reason,
                });
            }
        }
    }

    if unverified.is_empty() && primary_verified_count == 0 {
        reasons.push(
            "no_primary_empirical_citation: verdict must cite at least one server-observed event_id, file_hash, soar_artifact, or baseline_deviation"
                .to_string(),
        );
    }

    let passed = unverified.is_empty() && verified_count > 0 && primary_verified_count >= 1;
    CitationVerificationReport {
        passed,
        verified_count,
        primary_verified_count,
        unverified,
        empty_citations: false,
        reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE_TS_MS: i64 = 1_760_000_000_000;
    const HOUR_MS: i64 = 3_600_000;
    const DAY_MS: i64 = 86_400_000;

    fn fine_key(tenant: &str, target: &str, source: &str, class_uid: u32) -> StratumKey {
        StratumKey::new(
            tenant,
            CalibrationTargetKind::CustomBaseline,
            target,
            source,
            class_uid,
            CadenceBand::Medium,
            EntityTier::Standard,
        )
    }

    #[test]
    fn decayed_trimmed_quantiles_and_age_out_stale_regime() {
        let mut cal = StratumCalibrator::new(CalibrationConfig {
            half_life_secs: 2.0 * 86_400.0, // 2-day half-life
            trimmed_fraction: DEFAULT_TRIMMED_FRACTION,
            min_samples_required: 20,
            min_effective_weight: 10.0,
            ..CalibrationConfig::default()
        });
        let key = fine_key("acme", "custom.aws_api", "aws_cloudtrail", 6003);

        // Old high-score regime 14 days ago (7 half-lives -> weight ~1/128).
        for i in 0..40 {
            cal.record_observation(&key, 50.0 + (i % 5) as f64, BASE_TS_MS + i * 60_000);
        }
        // New calm regime at day +14 around scores 2.0..6.0 (70 samples so recent 30% held-out
        // validation has >= 20 samples for reliable 5% exceedance verification).
        let now = BASE_TS_MS + 14 * DAY_MS;
        for i in 0..70 {
            let val = 2.0 + ((i % 20) as f64) * 0.2;
            cal.record_observation(&key, val, now + i * 60_000);
        }

        let eval_ts = now + 70 * 60_000;
        let readiness = cal.evaluate_readiness(&key, eval_ts, None);
        assert_eq!(readiness.fallback_level, StratumFallbackLevel::Fine);
        assert!(readiness.ready_for_promotion, "warnings: {:?}", readiness.warning_notes);
        assert!(
            readiness.quantiles.p50 >= 2.0 && readiness.quantiles.p50 <= 6.5,
            "stale 50+ regime should have decayed out of p50: {:?}",
            readiness.quantiles
        );
        assert!(
            readiness.quantiles.p99 < 10.0,
            "stale regime must not dominate p99 after 7 half-lives: {:?}",
            readiness.quantiles
        );

        // Evaluate 30 days later with no fresh observations -> effective weight drops below floor.
        let stale = cal.evaluate_readiness(&key, eval_ts + 30 * DAY_MS, None);
        assert!(!stale.ready_for_promotion);
        assert!(stale.effective_sample_weight < 1.0);
        assert!(
            stale
                .warning_notes
                .iter()
                .any(|w| w.contains("Effective decayed sample weight")),
            "expected decay warning note: {:?}",
            stale.warning_notes
        );
    }

    #[test]
    fn hierarchical_fallback_walks_fine_to_target_to_tenant_global() {
        let mut cal = StratumCalibrator::new(CalibrationConfig {
            min_samples_required: 20,
            min_effective_weight: 10.0,
            ..CalibrationConfig::default()
        });

        let populated_fine = StratumKey::new(
            "acme",
            CalibrationTargetKind::LiveRule,
            "rule_1",
            "aws_cloudtrail",
            6003,
            CadenceBand::Low,
            EntityTier::Standard,
        );
        for i in 0..40 {
            cal.record_observation(
                &populated_fine,
                1.0 + ((i % 10) as f64) * 0.2,
                BASE_TS_MS + i * 1000,
            );
        }
        let eval_ts = BASE_TS_MS + 60_000;

        // 1. Different cadence/tier on same (target, source, class) -> falls back to TargetSourceClass.
        let sparse_tier0 = StratumKey::new(
            "acme",
            CalibrationTargetKind::LiveRule,
            "rule_1",
            "aws_cloudtrail",
            6003,
            CadenceBand::High,
            EntityTier::Tier0,
        );
        cal.record_observation(&sparse_tier0, 2.2, eval_ts - 5_000);
        let r1 = cal.evaluate_readiness(&sparse_tier0, eval_ts, None);
        assert_eq!(r1.fallback_level, StratumFallbackLevel::TargetSourceClass);
        assert_eq!(r1.stratum_used.tenant_id, "acme");
        assert_eq!(r1.stratum_used.source_type, "aws_cloudtrail");
        assert_eq!(r1.stratum_used.cadence_band, CadenceBand::All);
        assert!(r1.ready_for_promotion);

        // 2. Different source_type on same target -> falls back to Target.
        let other_src = StratumKey::new(
            "acme",
            CalibrationTargetKind::LiveRule,
            "rule_1",
            "okta",
            3002,
            CadenceBand::Low,
            EntityTier::Standard,
        );
        let r2 = cal.evaluate_readiness(&other_src, eval_ts, None);
        assert_eq!(r2.fallback_level, StratumFallbackLevel::Target);
        assert_eq!(r2.stratum_used.source_type, "*");
        assert_eq!(r2.stratum_used.class_uid, 0);
        assert!(r2.ready_for_promotion);

        // 3. Brand new rule in same tenant -> falls back to TenantGlobal (NOT ready for promotion!).
        let new_rule = StratumKey::new(
            "acme",
            CalibrationTargetKind::LiveRule,
            "rule_new",
            "okta",
            3002,
            CadenceBand::Low,
            EntityTier::Standard,
        );
        let r3 = cal.evaluate_readiness(&new_rule, eval_ts, None);
        assert_eq!(r3.fallback_level, StratumFallbackLevel::TenantGlobal);
        assert_eq!(r3.stratum_used.tenant_id, "acme");
        assert_eq!(r3.stratum_used.target_id, "*");
        assert!(
            !r3.ready_for_promotion,
            "tenant-global fallback must NEVER auto-approve promotion for a zero-sample target"
        );
    }

    #[test]
    fn strict_cross_tenant_isolation_never_leaks_fallback() {
        let mut cal = StratumCalibrator::new(CalibrationConfig {
            min_samples_required: 10,
            min_effective_weight: 5.0,
            ..CalibrationConfig::default()
        });

        let tenant_a_key = fine_key("tenant-alpha", "custom.secret_read", "aws_cloudtrail", 6003);
        for i in 0..100 {
            cal.record_observation(&tenant_a_key, 5.0 + (i % 10) as f64, BASE_TS_MS + i * 1_000);
        }

        // Tenant B queries the EXACT SAME target_id, source_type, class_uid -> MUST get zero samples!
        let tenant_b_key = fine_key("tenant-beta", "custom.secret_read", "aws_cloudtrail", 6003);
        let rb = cal.evaluate_readiness(&tenant_b_key, BASE_TS_MS + 200_000, None);
        assert_eq!(rb.fallback_level, StratumFallbackLevel::Insufficient);
        assert_eq!(rb.sample_count, 0);
        assert_eq!(rb.effective_sample_weight, 0.0);
        assert!(!rb.ready_for_promotion);
        assert_eq!(rb.stratum_used.tenant_id, "tenant-beta");

        // Even if Tenant B has 2 observations (below min_samples_required), it must stay in
        // Tenant B and NEVER fall back into Tenant A's 100 samples.
        cal.record_observation(&tenant_b_key, 1.5, BASE_TS_MS + 100_000);
        cal.record_observation(&tenant_b_key, 2.5, BASE_TS_MS + 101_000);
        let rb2 = cal.evaluate_readiness(&tenant_b_key, BASE_TS_MS + 200_000, None);
        assert_eq!(rb2.stratum_used.tenant_id, "tenant-beta");
        assert_eq!(rb2.sample_count, 2);
        assert!(!rb2.ready_for_promotion);
    }

    #[test]
    fn high_cardinality_stratum_flood_enforces_strict_bounds_and_protects_coarse() {
        let cfg = CalibrationConfig {
            max_strata_per_tenant: 32,
            max_samples_per_stratum: 32,
            min_samples_required: 15,
            min_effective_weight: 10.0,
            ..CalibrationConfig::default()
        };
        let mut cal = StratumCalibrator::new(cfg.clone());

        // Warm an established rule first.
        let legit = fine_key("acme", "rule_legit", "aws_cloudtrail", 6003);
        for i in 0..40 {
            cal.record_observation(&legit, 3.0 + (i % 4) as f64, BASE_TS_MS + i * 1_000);
        }

        // Flood 5,000 unique high-cardinality fine strata inside the same tenant.
        for i in 0..5_000u32 {
            let flood_key = StratumKey::new(
                "acme",
                CalibrationTargetKind::CustomBaseline,
                &format!("flood_target_{i}"),
                &format!("noisy_src_{i}"),
                6003,
                CadenceBand::Burst,
                EntityTier::Standard,
            );
            cal.record_observation(&flood_key, 99.0, BASE_TS_MS + 50_000 + i64::from(i));
        }

        assert!(
            cal.stratum_count_for_tenant("acme") <= cfg.max_strata_per_tenant,
            "tenant strata exceeded cap: {}",
            cal.stratum_count_for_tenant("acme")
        );
        // Established high-frequency stratum AND coarse fallbacks must survive the 1-shot flood!
        let r = cal.evaluate_readiness(&legit, BASE_TS_MS + 60_000, None);
        assert_eq!(r.fallback_level, StratumFallbackLevel::Fine);
        assert!(r.ready_for_promotion);
        assert!(r.quantiles.p95 < 10.0);
        // Memory stays tiny (< 256 KiB for 32 strata x 32 samples).
        assert!(
            cal.estimated_memory_bytes() < 256 * 1024,
            "unexpected memory growth: {} bytes",
            cal.estimated_memory_bytes()
        );
    }

    #[test]
    fn adversarial_skewed_burst_poisoning_resisted_by_trimmed_quantiles() {
        let mut cal = StratumCalibrator::new(CalibrationConfig {
            trimmed_fraction: DEFAULT_TRIMMED_FRACTION, // 2% symmetric trim
            min_samples_required: 30,
            min_effective_weight: 20.0,
            target_fp_rate: 0.01,
            max_projected_fp_rate_for_promotion: 0.05,
            ..CalibrationConfig::default()
        });
        let key = fine_key("acme", "custom.iam_activity", "aws_cloudtrail", 6003);

        // 200 steady benign observations distributed in [1.0, 5.0].
        for i in 0..200 {
            let val = 1.0 + ((i % 40) as f64) * 0.1;
            cal.record_observation(&key, val, BASE_TS_MS + i * 30_000);
        }
        let baseline_eval_ts = BASE_TS_MS + 200 * 30_000;
        let before_burst = cal.evaluate_readiness(&key, baseline_eval_ts, None);

        // Adversarial skewed burst: 3 extreme outlier spikes at 500.0..1000.0 (~1.48% of total mass)
        // injected during the calibration window, followed by calm observations.
        // Untrimmed p99 would be poisoned to 500+, while trimmed quantile resists it cleanly
        // and untrimmed exceedance honestly reports the ~2-3% true tail mass.
        for j in 0..3 {
            cal.record_observation(
                &key,
                500.0 + (j as f64) * 250.0,
                BASE_TS_MS + (50 + j * 40) * 30_000 + 5_000,
            );
        }
        let after_burst = cal.evaluate_readiness(&key, baseline_eval_ts + 10_000, None);

        assert!(
            after_burst.recommended_threshold < 10.0,
            "trimmed quantile must reject extreme burst poisoning: before={:.4}, after={:.4}",
            before_burst.recommended_threshold,
            after_burst.recommended_threshold
        );
        assert!(
            (after_burst.recommended_threshold - before_burst.recommended_threshold).abs() < 1.0,
            "recommended threshold shifted excessively under burst: before={:.4}, after={:.4}",
            before_burst.recommended_threshold,
            after_burst.recommended_threshold
        );
        assert!(
            after_burst.empirical_exceedance_rate >= 0.014
                && after_burst.empirical_exceedance_rate <= 0.05,
            "untrimmed exceedance must honestly include the 1.48% burst spikes while staying <= 5%: {}",
            after_burst.empirical_exceedance_rate
        );
        assert!(after_burst.ready_for_promotion);
    }

    #[test]
    fn snapshot_roundtrip_and_oversized_reload_caps() {
        let mut cal = StratumCalibrator::new(CalibrationConfig {
            max_strata_per_tenant: 16,
            max_samples_per_stratum: 32,
            min_samples_required: 10,
            min_effective_weight: 5.0,
            ..CalibrationConfig::default()
        });
        let key = fine_key("acme", "custom.k8s_exec", "kubernetes", 6003);
        for i in 0..28 {
            cal.record_observation(&key, 2.0 + (i % 7) as f64, BASE_TS_MS + i * HOUR_MS / 10);
        }
        let eval_ts = BASE_TS_MS + 5 * HOUR_MS;
        let expected = cal.evaluate_readiness(&key, eval_ts, Some(6.0));

        let snap = cal.to_snapshot(eval_ts);
        let json = serde_json::to_string(&snap).expect("serialize snapshot");
        let decoded: StratumCalibrationSnapshot =
            serde_json::from_str(&json).expect("deserialize snapshot");
        let restored = StratumCalibrator::from_snapshot(decoded);
        let actual = restored.evaluate_readiness(&key, eval_ts, Some(6.0));
        assert_eq!(actual, expected);

        // Oversized corrupted snapshot must be strictly clamped on reload.
        let mut bloated = cal.to_snapshot(eval_ts);
        bloated.config.max_strata_per_tenant = 8;
        bloated.config.max_samples_per_stratum = 16;
        for i in 0..100 {
            bloated.strata.push(StratumSnapshotEntry {
                key: fine_key("acme", &format!("extra_{i}"), "aws_cloudtrail", 6003),
                total_observations: 1,
                last_event_time_ms: eval_ts,
                evicted_hour_max_ts: None,
                samples: (0..200)
                    .map(|j| WeightedSample {
                        value: j as f64,
                        weight: 1.0,
                        event_time_ms: eval_ts,
                        min_event_time_ms: eval_ts,
                        obs_count: 1,
                    })
                    .collect(),
            });
        }
        let clamped = StratumCalibrator::from_snapshot(bloated);
        assert!(clamped.stratum_count_for_tenant("acme") <= 8);
    }

    #[test]
    fn out_of_order_late_arrivals_and_nan_inputs_are_safe() {
        let mut cal = StratumCalibrator::default();
        let key = fine_key("acme", "custom.out_of_order", "aws_cloudtrail", 6003);

        // Non-finite inputs must be ignored without panicking or producing NaN.
        cal.record_observation(&key, f64::NAN, BASE_TS_MS);
        cal.record_observation(&key, f64::INFINITY, BASE_TS_MS);
        cal.record_observation(&key, f64::NEG_INFINITY, BASE_TS_MS);
        assert_eq!(cal.evaluate_readiness(&key, BASE_TS_MS, None).sample_count, 0);

        // Record recent samples then a late-arriving event 14 days old.
        let now = BASE_TS_MS + 14 * DAY_MS;
        for i in 0..35 {
            cal.record_observation(&key, 3.0 + (i % 3) as f64, now + i * 1_000);
        }
        cal.record_observation(&key, 999.0, BASE_TS_MS); // 14 days late -> decayed heavily.

        let r = cal.evaluate_readiness(&key, now + 40_000, None);
        assert!(r.quantiles.p99.is_finite());
        assert!(r.quantiles.p99 < 10.0, "late outlier must be decayed: {:?}", r.quantiles);
    }

    #[test]
    fn scoped_clone_preserves_exact_counts_and_enforces_source_deny() {
        let mut cal = StratumCalibrator::new(CalibrationConfig {
            min_samples_required: 10,
            min_effective_weight: 5.0,
            ..CalibrationConfig::default()
        });
        let ok_key = fine_key("acme", "custom.rule", "aws_cloudtrail", 6003);
        let denied_key = fine_key("acme", "custom.rule", "hr_restricted", 6003);
        for i in 0..25 {
            cal.record_observation(&ok_key, 2.0 + (i % 3) as f64, BASE_TS_MS + i * 1_000);
            cal.record_observation(&denied_key, 80.0, BASE_TS_MS + i * 1_000);
        }
        let eval_ts = BASE_TS_MS + 40_000;

        // Unrestricted clone preserves exact sample count (no double counting across hierarchy).
        let unres = cal.scoped_clone_for_target(
            "acme",
            CalibrationTargetKind::CustomBaseline,
            "custom.rule",
            &std::collections::BTreeSet::new(),
        );
        let r_unres = unres.evaluate_readiness(&ok_key, eval_ts, None);
        assert_eq!(r_unres.sample_count, 25);

        // Restricted clone excludes `hr_restricted` completely from Target rollup!
        let denied: std::collections::BTreeSet<String> =
            ["hr_restricted".to_string()].into_iter().collect();
        let res = cal.scoped_clone_for_target(
            "acme",
            CalibrationTargetKind::CustomBaseline,
            "custom.rule",
            &denied,
        );
        let r_target = res.evaluate_readiness(
            &StratumKey::for_target("acme", CalibrationTargetKind::CustomBaseline, "custom.rule"),
            eval_ts,
            None,
        );
        assert_eq!(r_target.sample_count, 25);
        assert!(r_target.quantiles.p99 < 10.0);
    }

    #[test]
    fn fable_r1_17_restricted_view_never_double_decays_and_rejects_unresolved_provenance() {
        // Fable #5 + #17:
        // 1. Two analysts seeing identical allowed observations (one unrestricted, one
        //    denied an unrelated source) must get IDENTICAL effective weights and readiness.
        // 2. Unresolved sources (`""`, `"unknown"`, UNRESOLVED_SOURCE_SENTINEL) are
        //    excluded for restricted viewers.
        let mut cal = StratumCalibrator::new(CalibrationConfig {
            half_life_secs: 86_400.0, // 1-day half-life
            min_samples_required: 10,
            min_effective_weight: 5.0,
            ..CalibrationConfig::default()
        });
        let ok_key = fine_key("acme", "custom.iam", "aws_cloudtrail", 6003);
        let unknown_key = fine_key("acme", "custom.iam", "unknown", 6003);
        let sentinel_key = fine_key(
            "acme",
            "custom.iam",
            nanosiem_core::auth::UNRESOLVED_SOURCE_SENTINEL,
            6003,
        );

        // Record observations spread over 2 days so weights are genuinely decayed inside the stratum.
        for i in 0..20 {
            cal.record_observation(&ok_key, 2.0 + (i % 5) as f64, BASE_TS_MS + i * 2 * HOUR_MS);
        }
        let eval_ts = BASE_TS_MS + 48 * HOUR_MS;
        let unrelated_deny: BTreeSet<String> = ["unrelated_hr_logs".to_string()].into_iter().collect();

        let unres = cal.scoped_clone_for_target(
            "acme",
            CalibrationTargetKind::CustomBaseline,
            "custom.iam",
            &BTreeSet::new(),
        );
        let restricted = cal.scoped_clone_for_target(
            "acme",
            CalibrationTargetKind::CustomBaseline,
            "custom.iam",
            &unrelated_deny,
        );
        let r_unres = unres.evaluate_readiness(&ok_key, eval_ts, None);
        let r_res = restricted.evaluate_readiness(&ok_key, eval_ts, None);
        assert!(
            (r_unres.effective_sample_weight - r_res.effective_sample_weight).abs() < 1e-3,
            "restricted view must NEVER double-decay: unres={}, res={}",
            r_unres.effective_sample_weight,
            r_res.effective_sample_weight
        );
        assert_eq!(r_unres.sample_count, r_res.sample_count);
        assert_eq!(r_unres.recommended_threshold, r_res.recommended_threshold);
        assert_eq!(r_unres.ready_for_promotion, r_res.ready_for_promotion);

        // Now add unresolved provenance observations with extreme values (99.0);
        // restricted viewer must reject both `unknown` and UNRESOLVED_SOURCE_SENTINEL.
        for i in 0..20 {
            cal.record_observation(&unknown_key, 99.0, BASE_TS_MS + i * HOUR_MS);
            cal.record_observation(&sentinel_key, 99.0, BASE_TS_MS + i * HOUR_MS);
        }
        let restricted2 = cal.scoped_clone_for_target(
            "acme",
            CalibrationTargetKind::CustomBaseline,
            "custom.iam",
            &unrelated_deny,
        );
        let r_target = restricted2.evaluate_readiness(
            &StratumKey::for_target("acme", CalibrationTargetKind::CustomBaseline, "custom.iam"),
            eval_ts,
            None,
        );
        assert_eq!(r_target.sample_count, 20);
        assert!(
            r_target.quantiles.p99 < 10.0,
            "unresolved provenance leaked into restricted target rollup: {:?}",
            r_target.quantiles
        );
    }

    #[test]
    fn fable_r1_15_rolling_window_cutoff_and_target_specific_availability() {
        let mut cal = StratumCalibrator::new(CalibrationConfig {
            half_life_secs: 30.0 * 86_400.0,
            min_samples_required: 10,
            min_effective_weight: 5.0,
            ..CalibrationConfig::default()
        });
        let target_a = fine_key("acme", "custom.old_vs_new", "aws_cloudtrail", 6003);
        // 30 old observations 20 days ago with score 50.0.
        for i in 0..30 {
            cal.record_observation(&target_a, 50.0, BASE_TS_MS + i * 60_000);
        }
        // 15 recent observations today (day +20) with score 3.0.
        let now = BASE_TS_MS + 20 * DAY_MS;
        for i in 0..15 {
            cal.record_observation(&target_a, 3.0, now - (15 - i) * 60_000);
        }

        let r_1d = cal.evaluate_readiness_in_window(&target_a, now, Some(DAY_MS), None);
        let r_30d = cal.evaluate_readiness_in_window(&target_a, now, Some(30 * DAY_MS), None);
        assert_eq!(r_1d.sample_count, 15, "1-day window must exclude 20-day-old samples");
        assert_eq!(r_30d.sample_count, 45, "30-day window must include all 45 samples");
        assert!(r_1d.quantiles.p99 < 10.0);
        assert!(r_30d.quantiles.p99 >= 40.0);

        // Tenant-global samples exist for `acme`, but target `custom.cold` has ZERO target-specific samples.
        assert!(cal.has_target_specific_samples_in_window(
            "acme",
            CalibrationTargetKind::CustomBaseline,
            "custom.old_vs_new",
            now,
            Some(DAY_MS),
        ));
        assert!(!cal.has_target_specific_samples_in_window(
            "acme",
            CalibrationTargetKind::CustomBaseline,
            "custom.cold",
            now,
            Some(30 * DAY_MS),
        ));
    }

    #[test]
    fn fable_r1_18_untrimmed_exceedance_never_masks_tails_and_validates_held_out() {
        // 1. Continuous U(0, 100) with 5% symmetric trim: trimmed p99 sits at ~94.1,
        //    so true untrimmed exceedance MUST be reported as ~5.9% (> 5% ceiling),
        //    NEVER masked as ~1%.
        let mut cal5 = StratumCalibrator::new(CalibrationConfig {
            trimmed_fraction: 0.05,
            target_fp_rate: 0.01,
            max_projected_fp_rate_for_promotion: 0.05,
            min_samples_required: 30,
            min_effective_weight: 20.0,
            max_samples_per_stratum: 256,
            ..CalibrationConfig::default()
        });
        let key = fine_key("acme", "rule.continuous", "aws_cloudtrail", 6003);
        for i in 1..=200 {
            cal5.record_observation(&key, (i as f64) * 0.5, BASE_TS_MS + i * 1_000);
        }
        let r5 = cal5.evaluate_readiness(&key, BASE_TS_MS + 250_000, None);
        assert!(
            r5.empirical_exceedance_rate > 0.05,
            "5% trimmed p99 on continuous U(0,100) must report true >5% untrimmed exceedance (got {})",
            r5.empirical_exceedance_rate
        );
        assert!(
            !r5.ready_for_promotion,
            "promotion must fail closed when untrimmed exceedance exceeds 5% ceiling"
        );

        // 2. Held-out chronological validation (70% train / 30% validation) with default 2% trim.
        let mut cal_train = StratumCalibrator::new(CalibrationConfig {
            trimmed_fraction: DEFAULT_TRIMMED_FRACTION,
            target_fp_rate: 0.01,
            max_projected_fp_rate_for_promotion: 0.05,
            min_samples_required: 30,
            min_effective_weight: 20.0,
            ..CalibrationConfig::default()
        });
        let mut held_out = Vec::new();
        for i in 0..300 {
            // Deterministic pseudo-continuous score distribution in [0.0, 100.0).
            let val = ((i * 73 + 17) % 100) as f64 + 0.5;
            if i < 210 {
                cal_train.record_observation(&key, val, BASE_TS_MS + (i as i64) * 1_000);
            } else {
                held_out.push(val);
            }
        }
        let r_train = cal_train.evaluate_readiness(&key, BASE_TS_MS + 220_000, None);
        let held_out_exceed = (held_out
            .iter()
            .filter(|&&v| v > r_train.recommended_threshold)
            .count() as f64)
            / (held_out.len() as f64);
        assert!(
            (r_train.empirical_exceedance_rate - held_out_exceed).abs() < 0.04,
            "reported untrimmed exceedance ({:.4}) must track held-out exceedance ({:.4})",
            r_train.empirical_exceedance_rate,
            held_out_exceed
        );
        assert!(r_train.ready_for_promotion);
    }

    #[test]
    fn fable_r1_24_and_14_overflow_safety_non_finite_fail_closed_and_mode_units() {
        // #24: huge finite values must not overflow weighted mean or round4 into Inf/NaN.
        let mut cal = StratumCalibrator::new(CalibrationConfig {
            max_samples_per_stratum: 8,
            min_samples_required: 10,
            min_effective_weight: 5.0,
            ..CalibrationConfig::default()
        });
        let key = fine_key("acme", "custom.huge", "aws_cloudtrail", 6003);
        for i in 0..40 {
            cal.record_observation(&key, 1e305 + (i as f64) * 1e300, BASE_TS_MS + i * 1_000);
        }
        let r_ok = cal.evaluate_readiness(&key, BASE_TS_MS + 50_000, None);
        assert!(r_ok.quantiles.p99.is_finite());
        assert!(r_ok.recommended_threshold.is_finite());
        assert!(r_ok.empirical_exceedance_rate.is_finite());

        // Non-finite supplied threshold MUST fail readiness closed (NEVER return 0% exceedance!).
        let r_nan = cal.evaluate_readiness(&key, BASE_TS_MS + 50_000, Some(f64::NAN));
        assert!(!r_nan.ready_for_promotion);
        assert_eq!(r_nan.empirical_exceedance_rate, 1.0);
        let r_inf = cal.evaluate_readiness(&key, BASE_TS_MS + 50_000, Some(f64::INFINITY));
        assert!(!r_inf.ready_for_promotion);

        // #14: Mode-consistent measurement selection.
        assert_eq!(
            calibration_measurement_for_mode(BaselineDefinitionMode::Categorical, 12.5, 99.0),
            Some(12.5)
        );
        assert_eq!(
            calibration_measurement_for_mode(BaselineDefinitionMode::Cardinality, 12.5, 99.0),
            Some(99.0)
        );
        assert_eq!(
            calibration_measurement_for_mode(BaselineDefinitionMode::RateBurst, 12.5, 42.0),
            Some(42.0)
        );
        assert_eq!(
            calibration_measurement_for_mode(BaselineDefinitionMode::Volume, 12.5, 1_048_576.0),
            Some(1_048_576.0)
        );
    }

    #[test]
    fn fable_r1_10_saturated_high_churn_stays_fast_and_bounded() {
        let mut cal = StratumCalibrator::new(CalibrationConfig {
            max_strata_per_tenant: 128,
            max_samples_per_stratum: 64,
            ..CalibrationConfig::default()
        });
        let start = std::time::Instant::now();
        for i in 0..10_000u32 {
            let k = fine_key(
                "acme",
                &format!("churn_{}", i % 400),
                &format!("src_{}", i % 50),
                6003,
            );
            cal.record_observation(&k, (i % 100) as f64, BASE_TS_MS + i64::from(i) * 100);
        }
        let elapsed = start.elapsed();
        assert!(cal.stratum_count_for_tenant("acme") <= 128);
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "saturated churn took too long: {elapsed:?}"
        );
    }

    #[test]
    fn fable_r2_14_unit_isolated_tenant_global_fallback() {
        let mut cal = StratumCalibrator::new(CalibrationConfig {
            min_samples_required: 15,
            min_effective_weight: 10.0,
            ..CalibrationConfig::default()
        });
        // Volume baseline in tenant "acme" records 100 MiB observations.
        let vol_key = StratumKey::new_with_unit(
            "acme",
            CalibrationTargetKind::CustomBaseline,
            CalibrationUnit::VolumeUnits,
            "custom.s3_egress_bytes",
            "aws_cloudtrail",
            6003,
            CadenceBand::Medium,
            EntityTier::Standard,
        );
        for i in 0..30 {
            cal.record_observation(&vol_key, 100_000_000.0 + (i % 5) as f64, BASE_TS_MS + i * 1_000);
        }
        // Categorical baseline (surprise_bits) in the SAME tenant with 0 observations MUST NOT
        // inherit the 100 MiB VolumeUnits distribution via TenantGlobal fallback!
        let cat_key = StratumKey::new_with_unit(
            "acme",
            CalibrationTargetKind::CustomBaseline,
            CalibrationUnit::SurpriseBits,
            "custom.new_iam_pair",
            "aws_cloudtrail",
            6003,
            CadenceBand::Medium,
            EntityTier::Standard,
        );
        let r_cat = cal.evaluate_readiness(&cat_key, BASE_TS_MS + 60_000, None);
        assert_eq!(r_cat.fallback_level, StratumFallbackLevel::Insufficient);
        assert_eq!(r_cat.sample_count, 0);
        assert_eq!(r_cat.stratum_used.unit, CalibrationUnit::SurpriseBits);

        // Another VolumeUnits baseline DOES fall back cleanly to VolumeUnits TenantGlobal.
        let other_vol = StratumKey::new_with_unit(
            "acme",
            CalibrationTargetKind::CustomBaseline,
            CalibrationUnit::VolumeUnits,
            "custom.gcs_egress_bytes",
            "gcp_audit",
            6003,
            CadenceBand::Medium,
            EntityTier::Standard,
        );
        let r_vol = cal.evaluate_readiness(&other_vol, BASE_TS_MS + 60_000, None);
        assert_eq!(r_vol.fallback_level, StratumFallbackLevel::TenantGlobal);
        assert_eq!(r_vol.stratum_used.unit, CalibrationUnit::VolumeUnits);
        assert!(!r_vol.ready_for_promotion);
    }

    #[test]
    fn fable_r2_15_per_day_compression_and_upper_bound_rejects_future_samples() {
        let mut cal = StratumCalibrator::new(CalibrationConfig {
            max_samples_per_stratum: 16,
            half_life_secs: 30.0 * 86_400.0,
            min_samples_required: 10,
            min_effective_weight: 5.0,
            ..CalibrationConfig::default()
        });
        let key = fine_key("acme", "custom.window_exact", "aws_cloudtrail", 6003);
        // Align to a clean UTC day start.
        let day0_start = (BASE_TS_MS / DAY_MS) * DAY_MS + HOUR_MS;
        // 200 samples on Day 0 with score 80.0 (heavily compressed within Day 0).
        for i in 0..200 {
            cal.record_observation(&key, 80.0 + (i % 4) as f64, day0_start + i * 10_000);
        }
        // 60 samples on Day 2 with score 2.5 (compressed independently inside Day 2).
        let day2_start = day0_start + 2 * DAY_MS;
        for i in 0..60 {
            cal.record_observation(&key, 2.0 + (i % 5) as f64 * 0.2, day2_start + i * 10_000);
        }
        // 50 future-dated samples on Day 5 with extreme score 999.0.
        let day5_start = day0_start + 5 * DAY_MS;
        for i in 0..50 {
            cal.record_observation(&key, 999.0, day5_start + i * 10_000);
        }

        // Evaluate at end of Day 2 with a 1-day window: MUST include ONLY the 60 Day-2 samples
        // (neither compressed Day-0 80.0 samples nor future Day-5 999.0 samples!).
        let eval_day2 = day2_start + 2 * HOUR_MS;
        let r = cal.evaluate_readiness_in_window(&key, eval_day2, Some(DAY_MS), None);
        assert_eq!(r.sample_count, 60, "window must contain exact 60 Day-2 observations");
        assert!(
            r.quantiles.p99 < 10.0,
            "expired Day-0 (80) or future Day-5 (999) leaked into Day-2 window: {:?}",
            r.quantiles
        );
        assert!(
            r.effective_sample_weight > 50.0,
            "future samples must not destroy effective weight of Day-2 samples: {}",
            r.effective_sample_weight
        );
    }

    #[test]
    fn fable_r2_18_production_chronological_held_out_catches_regime_drift() {
        let mut cal = StratumCalibrator::new(CalibrationConfig {
            trimmed_fraction: DEFAULT_TRIMMED_FRACTION,
            min_samples_required: 30,
            min_effective_weight: 20.0,
            target_fp_rate: 0.01,
            max_projected_fp_rate_for_promotion: 0.05,
            ..CalibrationConfig::default()
        });
        let key = fine_key("acme", "rule.drifting_regime", "aws_cloudtrail", 6003);
        // Earlier 70% (70 samples): calm regime around [1.0..3.0].
        for i in 0..70 {
            cal.record_observation(&key, 1.0 + (i % 5) as f64 * 0.5, BASE_TS_MS + i * 60_000);
        }
        // Recent 30% (30 samples): shifted regime around [12.0..15.0] -> 100% exceeds earlier p99!
        for i in 70..100 {
            cal.record_observation(&key, 12.0 + (i % 4) as f64, BASE_TS_MS + i * 60_000);
        }

        let r = cal.evaluate_readiness(&key, BASE_TS_MS + 110 * 60_000, None);
        let ho = r
            .held_out_exceedance_rate
            .expect("chronological held-out validation must run in production");
        assert!(
            ho > 0.50,
            "drifting recent 30% regime must trigger high held-out exceedance, got {ho}"
        );
        assert!(
            !r.ready_for_promotion,
            "production chronological held-out validation must block promotion on upward regime drift"
        );
        assert!(
            r.warning_notes
                .iter()
                .any(|w| w.contains("Chronological held-out exceedance")),
            "expected chronological drift warning: {:?}",
            r.warning_notes
        );
    }

    #[test]
    fn fable_r2_21_and_25_cow_target_clone_and_log_source_wire_field() {
        let mut cal = StratumCalibrator::default();
        let k1 = fine_key("acme", "target_a", "aws_cloudtrail", 6003);
        let k2 = fine_key("acme", "target_b", "okta", 3002);
        for i in 0..10 {
            cal.record_observation(&k1, 2.0 + (i % 3) as f64, BASE_TS_MS + i * 1_000);
            cal.record_observation(&k2, 9.0 + (i % 3) as f64, BASE_TS_MS + i * 1_000);
        }
        // P2-21: target-only COW snapshot includes ONLY requested target + tenant global, NOT target_b.
        let wanted: BTreeSet<String> = ["target_a".to_string()].into_iter().collect();
        let snap = cal.clone_target_strata_only("acme", CalibrationTargetKind::CustomBaseline, &wanted);
        assert!(snap.has_target_specific_samples_in_window(
            "acme",
            CalibrationTargetKind::CustomBaseline,
            "target_a",
            BASE_TS_MS + 20_000,
            None,
        ));
        assert!(!snap.has_target_specific_samples_in_window(
            "acme",
            CalibrationTargetKind::CustomBaseline,
            "target_b",
            BASE_TS_MS + 20_000,
            None,
        ));

        // P2-25: wire JSON uses canonical `logSource` and still accepts legacy `sourceType` alias.
        let json = serde_json::to_string(&k1).expect("serialize StratumKey");
        assert!(json.contains("\"logSource\":\"aws_cloudtrail\""), "got: {json}");
        assert!(!json.contains("\"sourceType\""), "legacy UDM field must not serialize: {json}");
        let legacy = json.replace("\"logSource\"", "\"sourceType\"");
        let parsed: StratumKey = serde_json::from_str(&legacy).expect("legacy sourceType alias");
        assert_eq!(parsed, k1);
    }

    #[test]
    fn fable_r3_15_same_day_cutoff_boundary_and_distant_future_non_destructive() {
        let mut cal = StratumCalibrator::new(CalibrationConfig {
            max_samples_per_stratum: 16,
            half_life_secs: 2.0 * 86_400.0,
            min_samples_required: 10,
            min_effective_weight: 5.0,
            ..CalibrationConfig::default()
        });
        let key = fine_key("acme", "custom.same_day_boundary", "aws_cloudtrail", 6003);
        let day0 = (BASE_TS_MS / DAY_MS) * DAY_MS;

        // 1. Record 40 samples in hour 02 (score 80.0) and 40 samples in hour 14 (score 3.0)
        //    on the SAME UTC day (exceeding max_samples_per_stratum=16 to force compression).
        for i in 0..40 {
            cal.record_observation(&key, 80.0, day0 + 2 * HOUR_MS + i * 30_000);
            cal.record_observation(&key, 3.0, day0 + 14 * HOUR_MS + i * 30_000);
        }
        // 2. Inject a distant future timestamp (+500 days -> 250 half-lives ahead!) directly.
        //    Must NEVER destructively clear or decay the valid day0 history!
        cal.record_observation(&key, 999.0, day0 + 500 * DAY_MS);
        // 3. `record_observation_at` rejects future skew > 5 minutes up front.
        let eval_ts = day0 + 16 * HOUR_MS;
        cal.record_observation_at(&key, 777.0, eval_ts + 10 * 60_000, eval_ts);

        // Evaluate 6-hour rolling window `[10:00, 16:00]` on the SAME day:
        // Must preserve ALL 40 hour-14 observations (ZERO boundary undercounting!) and exclude
        // BOTH hour-02 (80.0) AND distant-future +500d (999.0) observations!
        let r = cal.evaluate_readiness_in_window(&key, eval_ts, Some(6 * HOUR_MS), None);
        assert_eq!(r.sample_count, 40, "all 40 same-day in-window samples must survive");
        assert!(
            r.effective_sample_weight > 35.0,
            "distant +500d future timestamp must NOT destroy historical weights: {}",
            r.effective_sample_weight
        );
        assert!(
            r.quantiles.p99 < 10.0,
            "expired same-day hour-02 or +500d future sample leaked: {:?}",
            r.quantiles
        );
    }

    #[test]
    fn fable_r3_18_auto_promotion_requires_chronological_held_out_validation() {
        let mut cal = StratumCalibrator::new(CalibrationConfig {
            min_samples_required: 30,
            min_effective_weight: 15.0,
            ..CalibrationConfig::default()
        });
        let key = fine_key("acme", "rule.same_ts_batch", "aws_cloudtrail", 6003);
        // 50 observations all sharing the exact same timestamp -> no chronological held-out split!
        for i in 0..50 {
            cal.record_observation(&key, 2.0 + (i % 5) as f64 * 0.5, BASE_TS_MS);
        }
        let r = cal.evaluate_readiness(&key, BASE_TS_MS + 1_000, None);
        assert_eq!(r.held_out_exceedance_rate, None);
        assert!(
            !r.ready_for_promotion,
            "auto-derived promotion MUST fail closed when chronological held-out validation cannot run"
        );
        assert!(
            r.warning_notes
                .iter()
                .any(|w| w.contains("Insufficient chronological split")),
            "expected explicit insufficient-chronological-split warning: {:?}",
            r.warning_notes
        );
    }

    #[test]
    fn fable_r4_p1_15_compressed_straddling_centroid_never_leaks_expired_score() {
        // Force compression INSIDE hour 14 (max_samples_per_stratum = 8 across 8 hours ->
        // 1 slot per hour!) so expired `500.0` samples at 14:05 merge with valid `3.0`
        // samples at 14:25 into a SINGLE centroid straddling the 14:15 cutoff, PLUS 7 clean
        // in-window hours (`hour 15..21`) with score `3.0`.
        // Assert:
        // 1. ZERO expired `500.0` score contaminates quantiles/threshold!
        // 2. Promotion fails closed with explicit boundary-exclusion warning!
        let mut cal = StratumCalibrator::new(CalibrationConfig {
            max_samples_per_stratum: 8,
            min_samples_required: 10,
            min_effective_weight: 5.0,
            ..CalibrationConfig::default()
        });
        let key = fine_key("acme", "custom.intra_hour_cutoff", "aws_cloudtrail", 6003);
        let hour14 = (BASE_TS_MS / HOUR_MS) * HOUR_MS;
        for i in 0..10 {
            cal.record_observation(&key, 500.0, hour14 + 5 * 60_000 + i * 1_000);
            cal.record_observation(&key, 3.0, hour14 + 25 * 60_000 + i * 1_000);
        }
        for h in 1..=7i64 {
            for i in 0..10 {
                cal.record_observation(&key, 3.0, hour14 + h * HOUR_MS + i * 10_000);
            }
        }
        let eval_ts = hour14 + 8 * HOUR_MS;
        // Cutoff = 14:15 (7h 45m before 22:00).
        let r = cal.evaluate_readiness_in_window(&key, eval_ts, Some(7 * HOUR_MS + 45 * 60_000), None);
        assert!(
            r.quantiles.p99 < 10.0,
            "compressed centroid straddling 14:15 cutoff leaked expired 500.0 score: {:?}",
            r.quantiles
        );
        assert!(
            !r.ready_for_promotion,
            "straddling compressed boundary must fail promotion closed: {r:?}"
        );
        assert!(
            r.warning_notes
                .iter()
                .any(|w| w.contains("Excluded compressed boundary")),
            "expected explicit boundary-exclusion warning: {:?}",
            r.warning_notes
        );
    }

    #[test]
    fn fable_r4_p1_18_chronological_validation_enforces_strict_non_overlapping_intervals() {
        // (a) Single-hour heavy compression: 12 distinct value clusters where EVERY value
        //     occurs BOTH early (00:05) AND late (00:50) in the hour -> value-based compression
        //     to 8 centroids merges early+late of each value into overlapping `[00:05, 00:50]`
        //     centroids -> MUST return `held_out_exceedance_rate == None` and fail promotion
        //     closed (ZERO temporal overlap allowed between train and validation!).
        let mut cal_overlap = StratumCalibrator::new(CalibrationConfig {
            max_samples_per_stratum: 8,
            min_samples_required: 30,
            min_effective_weight: 15.0,
            ..CalibrationConfig::default()
        });
        let k_ov = fine_key("acme", "rule.overlap_hour", "aws_cloudtrail", 6003);
        let h0 = (BASE_TS_MS / HOUR_MS) * HOUR_MS;
        for c in 0..12i64 {
            let base_v = (c as f64 + 1.0) * 10.0;
            for rep in 0..2i64 {
                cal_overlap.record_observation(&k_ov, base_v, h0 + 5 * 60_000 + rep * 1_000);
                cal_overlap.record_observation(&k_ov, base_v + 0.001, h0 + 50 * 60_000 + rep * 1_000);
            }
        }
        let r_ov = cal_overlap.evaluate_readiness(&k_ov, h0 + HOUR_MS, None);
        assert_eq!(
            r_ov.held_out_exceedance_rate, None,
            "overlapping compressed intervals inside one hour MUST NOT pass held-out validation: {r_ov:?}"
        );
        assert!(!r_ov.ready_for_promotion);

        // (b) Multi-hour heavy compression: samples spanning 10 distinct UTC hours compress
        //     strictly WITHIN each hour (`max_train_ts < min_val_ts` across hour boundaries!) ->
        //     independent held-out validation succeeds cleanly!
        let mut cal_disjoint = StratumCalibrator::new(CalibrationConfig {
            max_samples_per_stratum: 20,
            min_samples_required: 30,
            min_effective_weight: 15.0,
            ..CalibrationConfig::default()
        });
        let k_dj = fine_key("acme", "rule.disjoint_hours", "aws_cloudtrail", 6003);
        for hour in 0..10i64 {
            for j in 0..10i64 {
                cal_disjoint.record_observation(
                    &k_dj,
                    4.0 + ((hour + j) % 3) as f64 * 0.1,
                    h0 + hour * HOUR_MS + j * 30_000,
                );
            }
        }
        let r_dj = cal_disjoint.evaluate_readiness(&k_dj, h0 + 11 * HOUR_MS, None);
        assert!(
            r_dj.held_out_exceedance_rate.is_some(),
            "disjoint compressed UTC hours MUST support independent held-out validation: {r_dj:?}"
        );
        assert!(r_dj.ready_for_promotion, "expected disjoint compressed hours to be ready: {r_dj:?}");
    }

    #[test]
    fn fable_r4_p2_32_snapshot_v1_rejected_and_v2_roundtrips() {
        let mut cal = StratumCalibrator::default();
        let key = fine_key("acme", "rule.snap_v2", "aws_cloudtrail", 6003);
        for i in 0..40 {
            cal.record_observation(&key, 3.0 + (i % 4) as f64 * 0.5, BASE_TS_MS + i * HOUR_MS);
        }
        let mut snap = cal.to_snapshot(BASE_TS_MS + 41 * HOUR_MS);
        assert_eq!(snap.version, CALIBRATION_SNAPSHOT_VERSION);
        assert_eq!(snap.version, 2);

        // v2 round-trips cleanly with exact weights (no double-decay!).
        let restored_v2 = StratumCalibrator::from_snapshot(snap.clone());
        let r_orig = cal.evaluate_readiness(&key, BASE_TS_MS + 42 * HOUR_MS, None);
        let r_v2 = restored_v2.evaluate_readiness(&key, BASE_TS_MS + 42 * HOUR_MS, None);
        assert_eq!(r_v2.sample_count, r_orig.sample_count);
        assert!((r_v2.effective_sample_weight - r_orig.effective_sample_weight).abs() < 1e-3);

        // Legacy v1 snapshot MUST be rejected fail-closed (never double-decay!).
        snap.version = 1;
        let restored_v1 = StratumCalibrator::from_snapshot(snap);
        assert_eq!(restored_v1.stratum_count_for_tenant("acme"), 0);
    }

    #[test]
    fn fable_r5_p1_35_full_30d_and_90d_hourly_coverage_and_small_cap_eviction_blocks_promotion() {
        let h0 = (BASE_TS_MS / HOUR_MS) * HOUR_MS;

        // (a) 30-day span = 720 distinct hourly buckets with materially higher
        //     early regime (hours 0..240 at 50.0) vs later regime (hours 240..720 at 3.0).
        //     Use long half-life so early regime visibly impacts quantiles and proves
        //     zero in-window hours were evicted under default capacity (2,160).
        let mut cal_30d = StratumCalibrator::new(CalibrationConfig {
            half_life_secs: 90.0 * 86_400.0,
            ..CalibrationConfig::default()
        });
        let k_30d = fine_key("acme", "rule.30d_coverage", "aws_cloudtrail", 6003);
        for h in 0..720i64 {
            let v = if h < 240 { 50.0 } else { 3.0 };
            cal_30d.record_observation(&k_30d, v, h0 + h * HOUR_MS + 60_000);
        }
        let eval_30d = h0 + 720 * HOUR_MS;
        let r_30d = cal_30d.evaluate_readiness_in_window(
            &k_30d,
            eval_30d,
            Some(30 * DAY_MS),
            Some(60.0),
        );
        assert_eq!(
            r_30d.sample_count, 720,
            "all 720 distinct hourly buckets in 30d window must be retained: {r_30d:?}"
        );
        assert!(
            r_30d.quantiles.p90 >= 49.0,
            "earlier 10-day high regime must remain in 30d quantiles (no silent eviction): {r_30d:?}"
        );
        assert!(
            r_30d.ready_for_promotion,
            "full 30d hourly retention should not trigger eviction blocker: {r_30d:?}"
        );

        // (b) 90-day span = 2,160 distinct hourly buckets with materially different
        //     earlier regime (hours 0..720 at 40.0) vs later regime (hours 720..2160 at 3.0).
        let mut cal_90d = StratumCalibrator::new(CalibrationConfig {
            half_life_secs: 180.0 * 86_400.0,
            ..CalibrationConfig::default()
        });
        let k_90d = fine_key("acme", "rule.90d_coverage", "aws_cloudtrail", 6003);
        for h in 0..2_160i64 {
            let v = if h < 720 { 40.0 } else { 3.0 };
            cal_90d.record_observation(&k_90d, v, h0 + h * HOUR_MS + 60_000);
        }
        let eval_90d = h0 + 2_160 * HOUR_MS;
        let r_90d = cal_90d.evaluate_readiness_in_window(
            &k_90d,
            eval_90d,
            Some(90 * DAY_MS),
            Some(50.0),
        );
        assert_eq!(
            r_90d.sample_count, 2_160,
            "all 2,160 distinct hourly buckets in 90d window must be retained: {r_90d:?}"
        );
        assert!(
            r_90d.quantiles.p90 >= 39.0,
            "earlier 30-day high regime must remain in 90d quantiles (no silent eviction): {r_90d:?}"
        );
        assert!(
            r_90d.ready_for_promotion,
            "full 90d hourly retention should not trigger eviction blocker: {r_90d:?}"
        );

        // (c) Small custom cap (32 buckets) fed 70 distinct hourly buckets (hours 0..70):
        //     capacity eviction drops earliest hours, blocks promotion fail-closed for BOTH
        //     windowed (spanning evicted hours) and unwindowed reads, AND unwindowed
        //     sample_count reflects ONLY retained observations (NOT stale 70), while a
        //     shorter window starting strictly after the evicted hours remains ready!
        let mut cal_small = StratumCalibrator::new(CalibrationConfig {
            max_samples_per_stratum: 32,
            min_samples_required: 20,
            min_effective_weight: 10.0,
            half_life_secs: 30.0 * 86_400.0,
            ..CalibrationConfig::default()
        });
        let k_small = fine_key("acme", "rule.small_cap_evict", "aws_cloudtrail", 6003);
        for h in 0..70i64 {
            let v = if h < 32 { 80.0 } else { 3.0 };
            cal_small.record_observation(&k_small, v, h0 + h * HOUR_MS + 60_000);
        }
        let eval_small = h0 + 70 * HOUR_MS;

        let r_win_evicted = cal_small.evaluate_readiness_in_window(
            &k_small,
            eval_small,
            Some(7 * DAY_MS),
            Some(10.0),
        );
        assert!(
            !r_win_evicted.ready_for_promotion,
            "capacity eviction of in-window hours MUST block promotion fail-closed: {r_win_evicted:?}"
        );
        assert!(
            r_win_evicted
                .warning_notes
                .iter()
                .any(|w| w.contains("evicted due to per-stratum capacity")),
            "expected explicit capacity-eviction warning: {:?}",
            r_win_evicted.warning_notes
        );

        let r_unwindowed = cal_small.evaluate_readiness(&k_small, eval_small, Some(10.0));
        assert!(
            !r_unwindowed.ready_for_promotion,
            "unwindowed evaluation after capacity eviction MUST block promotion fail-closed: {r_unwindowed:?}"
        );
        assert!(
            r_unwindowed.sample_count < 70,
            "unwindowed sample_count must reflect retained distribution, not stale total_observations=70: {r_unwindowed:?}"
        );

        // Snapshot round-trip MUST preserve `evicted_hour_max_ts` so reload stays fail-closed!
        let snap = cal_small.to_snapshot(eval_small);
        let restored = StratumCalibrator::from_snapshot(snap);
        let r_restored = restored.evaluate_readiness_in_window(
            &k_small,
            eval_small,
            Some(7 * DAY_MS),
            Some(10.0),
        );
        assert!(
            !r_restored.ready_for_promotion,
            "restored snapshot MUST preserve capacity-eviction promotion blocker: {r_restored:?}"
        );

        // Shorter window (24h) covering ONLY retained hours (evicted hours are expired) IS unaffected!
        let r_short = cal_small.evaluate_readiness_in_window(
            &k_small,
            eval_small,
            Some(24 * HOUR_MS),
            Some(10.0),
        );
        assert!(
            r_short.ready_for_promotion,
            "window strictly after evicted hours must remain promotable: {r_short:?}"
        );
    }

    // =========================================================================
    // NAN-6215: Shared Wilson 95% lower bound, ConfidenceBand, ReliabilityBucket,
    // EvidenceLedger, and deterministic verify_case_citations tests
    // =========================================================================

    #[test]
    fn wilson_lower_bound_boundary_values_and_clamping() {
        // 0/0 fails closed to 0.0 (and None for the optional variant).
        assert_eq!(wilson_lower_bound(0, 0), 0.0);
        assert_eq!(wilson_lower_bound_opt(0, 0), None);

        // 0/10 is 0.0 (clamped non-negative, finite).
        let lb_zero = wilson_lower_bound(0, 10);
        assert!(lb_zero >= 0.0 && lb_zero < 1e-9, "0/10 -> {lb_zero}");

        // 18/20 (~0.699), 19/20 (~0.764), 20/20 (~0.839).
        let lb_18_20 = wilson_lower_bound(18, 20);
        assert!((lb_18_20 - 0.699).abs() < 0.005, "18/20 -> {lb_18_20}");

        let lb_19_20 = wilson_lower_bound(19, 20);
        assert!(lb_19_20 > 0.75 && lb_19_20 < 0.78, "19/20 -> {lb_19_20}");
        assert!(lb_19_20 > lb_18_20);

        let lb_20_20 = wilson_lower_bound(20, 20);
        assert!(lb_20_20 > 0.83 && lb_20_20 < 0.85, "20/20 -> {lb_20_20}");
        assert!(lb_20_20 > lb_19_20);

        // 99/100 clears 0.945 (specifically ~0.9455).
        let lb_99_100 = wilson_lower_bound(99, 100);
        assert!(lb_99_100 > 0.94 && lb_99_100 < 0.955, "99/100 -> {lb_99_100}");

        // 100/100 clears 0.95 (specifically ~0.9630).
        let lb_100_100 = wilson_lower_bound(100, 100);
        assert!(lb_100_100 >= 0.95 && lb_100_100 < 0.97, "100/100 -> {lb_100_100}");

        // Clamping: successes > total clamps safely to total/total.
        assert_eq!(wilson_lower_bound(50, 20), wilson_lower_bound(20, 20));
        assert_eq!(wilson_lower_bound_opt(19, 20), Some(lb_19_20));
    }

    #[test]
    fn confidence_band_and_reliability_buckets_match_canonical_bounds() {
        assert_eq!(confidence_band(0.0), ConfidenceBand::Low);
        assert_eq!(confidence_band(0.4999), ConfidenceBand::Low);
        assert_eq!(confidence_band(0.5), ConfidenceBand::Medium);
        assert_eq!(confidence_band(0.7999), ConfidenceBand::Medium);
        assert_eq!(confidence_band(0.8), ConfidenceBand::High);
        assert_eq!(confidence_band(1.0), ConfidenceBand::High);
        assert_eq!(confidence_band(f64::NAN), ConfidenceBand::Low);

        let buckets = build_reliability_buckets(&[
            (0.92, Some(true)),
            (0.88, Some(false)),
            (0.65, Some(true)),
            (0.60, None),
            (0.20, Some(false)),
        ]);
        assert_eq!(buckets.len(), 3);
        assert_eq!(buckets[0].band, "low");
        assert_eq!((buckets[0].verdicts, buckets[0].resolved, buckets[0].correct), (1, 1, 0));
        assert_eq!(buckets[1].band, "medium");
        assert_eq!((buckets[1].verdicts, buckets[1].resolved, buckets[1].correct), (2, 1, 1));
        assert_eq!(buckets[2].band, "high");
        assert_eq!((buckets[2].verdicts, buckets[2].resolved, buckets[2].correct), (2, 2, 1));
        assert!((buckets[2].accuracy.unwrap() - 0.5).abs() < 1e-9);
        assert!((buckets[2].mean_confidence.unwrap() - 0.90).abs() < 1e-9);
    }

    #[test]
    fn verify_case_citations_accepts_valid_canonicalized_citations() {
        let sha = "A".repeat(64);
        let soar_sha = "B".repeat(64);

        let mut ledger = EvidenceLedger::new();
        assert!(ledger.record_event_id("EVT-1234-ABCD", Some("Windows_Sysmon")));
        assert!(ledger.record_file_hash("SHA-256", &sha));
        assert!(ledger.record_soar_artifact("RUN-99", &soar_sha, Some("crowdstrike.rtr_ps")));
        assert!(ledger.record_baseline_deviation("EPISODE-UUID-01"));
        assert!(ledger.record_entity_artifact("Host", "WS-FIN-01.CORP"));

        let citations = vec![
            EvidenceCitation::EventId {
                event_id: "  evt-1234-abcd ".to_string(),
                log_source: Some("windows_sysmon".to_string()),
            },
            EvidenceCitation::EventId {
                event_id: "EVT-1234-ABCD".to_string(),
                log_source: None,
            },
            EvidenceCitation::FileHash {
                algorithm: "sha256".to_string(),
                digest: format!("sha256:{}", sha.to_lowercase()),
            },
            EvidenceCitation::SoarArtifact {
                run_id: "run-99".to_string(),
                sha256: soar_sha.to_lowercase(),
                action_id: Some("CROWDSTRIKE.RTR_PS".to_string()),
            },
            EvidenceCitation::BaselineDeviation {
                deviation_uid: "episode-uuid-01".to_string(),
            },
            EvidenceCitation::EntityArtifact {
                kind: "host".to_string(),
                value: "ws-fin-01.corp".to_string(),
            },
        ];

        let report = verify_case_citations(&citations, &ledger);
        assert!(report.passed, "expected verified citations to pass: {report:?}");
        // Two EventId citations reference the same canonical evt-1234-abcd -> deduplicated to 5 distinct (4 primary + 1 entity).
        assert_eq!(report.verified_count, 5);
        assert_eq!(report.primary_verified_count, 4);
        assert!(report.unverified.is_empty());
        assert!(!report.empty_citations);
        assert!(report.reasons.is_empty());
    }

    #[test]
    fn verify_case_citations_fails_closed_on_empty_hallucinated_or_mismatched_artifacts() {
        let sha_good = "c".repeat(64);
        let sha_bad = "d".repeat(64);

        let mut ledger = EvidenceLedger::new();
        ledger.record_event_id("evt-real-1", Some("sysmon"));
        ledger.record_file_hash("sha256", &sha_good);
        ledger.record_soar_artifact("run-1", &sha_good, Some("okta.get_user"));
        ledger.record_baseline_deviation("dev-1");

        // 1. Empty citations ALWAYS fail closed.
        let empty = verify_case_citations(&[], &ledger);
        assert!(!empty.passed);
        assert!(empty.empty_citations);
        assert!(!empty.reasons.is_empty());

        // 2. Hallucinated event ID mixed with a valid citation fails the whole report.
        let hallucinated_evt = verify_case_citations(
            &[
                EvidenceCitation::EventId {
                    event_id: "evt-real-1".to_string(),
                    log_source: Some("sysmon".to_string()),
                },
                EvidenceCitation::EventId {
                    event_id: "evt-hallucinated-999".to_string(),
                    log_source: None,
                },
            ],
            &ledger,
        );
        assert!(!hallucinated_evt.passed);
        assert_eq!(hallucinated_evt.verified_count, 1);
        assert_eq!(hallucinated_evt.unverified.len(), 1);

        // 3. Mismatched log_source on a real event ID fails closed.
        let wrong_source = verify_case_citations(
            &[EvidenceCitation::EventId {
                event_id: "evt-real-1".to_string(),
                log_source: Some("okta".to_string()),
            }],
            &ledger,
        );
        assert!(!wrong_source.passed);
        assert_eq!(wrong_source.unverified.len(), 1);

        // 4. Mismatched SOAR artifact SHA-256 fails closed.
        let wrong_soar_sha = verify_case_citations(
            &[EvidenceCitation::SoarArtifact {
                run_id: "run-1".to_string(),
                sha256: sha_bad.clone(),
                action_id: Some("okta.get_user".to_string()),
            }],
            &ledger,
        );
        assert!(!wrong_soar_sha.passed);
        assert_eq!(wrong_soar_sha.unverified.len(), 1);

        // 5. Mismatched SOAR action_id fails closed.
        let wrong_soar_action = verify_case_citations(
            &[EvidenceCitation::SoarArtifact {
                run_id: "run-1".to_string(),
                sha256: sha_good.clone(),
                action_id: Some("crowdstrike.rtr_ps".to_string()),
            }],
            &ledger,
        );
        assert!(!wrong_soar_action.passed);

        // 6. Hallucinated file hash or malformed hex fails closed.
        let wrong_hash = verify_case_citations(
            &[EvidenceCitation::FileHash {
                algorithm: "sha256".to_string(),
                digest: sha_bad,
            }],
            &ledger,
        );
        assert!(!wrong_hash.passed);
        let malformed_hash = verify_case_citations(
            &[EvidenceCitation::FileHash {
                algorithm: "sha256".to_string(),
                digest: "not-a-sha256".to_string(),
            }],
            &ledger,
        );
        assert!(!malformed_hash.passed);

        // 7. Hallucinated baseline deviation fails closed.
        let wrong_dev = verify_case_citations(
            &[EvidenceCitation::BaselineDeviation {
                deviation_uid: "dev-hallucinated".to_string(),
            }],
            &ledger,
        );
        assert!(!wrong_dev.passed);
    }

    #[test]
    fn evidence_ledger_and_citations_round_trip_through_json() {
        let sha = "e".repeat(64);
        let soar_sha = "f".repeat(64);

        let mut ledger = EvidenceLedger::new();
        assert!(ledger.record_event_id("EVT-900", Some("windows_sysmon")));
        assert!(ledger.record_file_hash("sha256", &sha));
        assert!(ledger.record_soar_artifact("run-42", &soar_sha, Some("okta.get_user")));
        assert!(ledger.record_baseline_deviation("dev-900"));
        assert!(ledger.record_entity_artifact("user", "alice@corp.local"));

        let ledger_json = serde_json::to_value(&ledger).expect("ledger must serialize cleanly to JSON");
        let restored: EvidenceLedger =
            serde_json::from_value(ledger_json).expect("ledger must deserialize cleanly from JSON");
        assert_eq!(restored, ledger);
        assert_eq!(restored.soar_artifact_count(), 1);

        let citation = EvidenceCitation::EntityArtifact {
            kind: "user".to_string(),
            value: "alice@corp.local".to_string(),
        };
        let citation_json = serde_json::to_value(&citation).expect("citation serializes");
        assert_eq!(citation_json["type"], "entity_artifact");
        assert_eq!(citation_json["kind"], "user");
        assert_eq!(citation_json["value"], "alice@corp.local");
        let parsed: EvidenceCitation = serde_json::from_value(citation_json).expect("citation parses");
        assert_eq!(parsed, citation);

        // EntityArtifact alone fails closed (no primary empirical citation).
        let entity_only = verify_case_citations(&[parsed.clone()], &restored);
        assert!(!entity_only.passed, "entity_artifact alone must fail closed: {entity_only:?}");
        assert_eq!(entity_only.verified_count, 1);
        assert_eq!(entity_only.primary_verified_count, 0);
        assert!(
            entity_only
                .reasons
                .iter()
                .any(|r| r.contains("no_primary_empirical_citation")),
            "expected no_primary_empirical_citation reason: {:?}",
            entity_only.reasons
        );

        // Pairing with a primary EventId passes cleanly.
        let with_primary = verify_case_citations(
            &[
                EvidenceCitation::EventId {
                    event_id: "evt-900".to_string(),
                    log_source: Some("windows_sysmon".to_string()),
                },
                parsed,
            ],
            &restored,
        );
        assert!(with_primary.passed);
        assert_eq!(with_primary.verified_count, 2);
        assert_eq!(with_primary.primary_verified_count, 1);
    }

    #[test]
    fn verify_case_citations_rejects_entity_artifact_only_and_deduplicates_counts() {
        let mut ledger = EvidenceLedger::new();
        ledger.record_event_id("evt-777", Some("okta"));
        ledger.record_entity_artifact("user", "alice@corp.local");
        ledger.record_entity_artifact("host", "wks-01");

        // 1. EntityArtifact-only stuffing MUST fail closed even with multiple seeded entities.
        let entity_only = verify_case_citations(
            &[
                EvidenceCitation::EntityArtifact {
                    kind: "user".to_string(),
                    value: "alice@corp.local".to_string(),
                },
                EvidenceCitation::EntityArtifact {
                    kind: "host".to_string(),
                    value: "wks-01".to_string(),
                },
            ],
            &ledger,
        );
        assert!(!entity_only.passed);
        assert_eq!(entity_only.verified_count, 2);
        assert_eq!(entity_only.primary_verified_count, 0);
        assert!(entity_only
            .reasons
            .iter()
            .any(|r| r.contains("no_primary_empirical_citation")));

        // 2. Duplicate EventId citations collapse to 1 verified / 1 primary verified.
        let dup_events = verify_case_citations(
            &[
                EvidenceCitation::EventId {
                    event_id: "evt-777".to_string(),
                    log_source: Some("okta".to_string()),
                },
                EvidenceCitation::EventId {
                    event_id: "EVT-777".to_string(),
                    log_source: None,
                },
                EvidenceCitation::EventId {
                    event_id: " evt-777 ".to_string(),
                    log_source: Some("OKTA".to_string()),
                },
            ],
            &ledger,
        );
        assert!(dup_events.passed);
        assert_eq!(dup_events.verified_count, 1);
        assert_eq!(dup_events.primary_verified_count, 1);
    }

    #[test]
    fn verify_case_citations_handles_baseline_edge_entity_artifacts_fail_closed() {
        let mut ledger = EvidenceLedger::new();
        ledger.record_event_id("evt-cf-843", Some("cf_audit"));
        ledger.record_entity_artifact(
            "cloud.privileged_op",
            "iamcredentials:generateaccesstoken|nano-rs|projects/-/serviceaccounts/sa@nano.iam",
        );

        let edge_val =
            "iamcredentials:generateaccesstoken|nano-rs|projects/-/serviceaccounts/sa@nano.iam";
        let prefixed = format!("cloud.privileged_op:{edge_val}");

        // 1. Exact baseline relation kind + value verifies.
        // 2. Case #843 shape: `kind="process"`, `value="cloud.privileged_op:..."` verifies because
        //    the split `(inner_kind, inner_value)` is literally in `ledger.entity_artifacts`.
        // 3. Case #844 shape: `kind="entity_artifact"`, `value="cloud.privileged_op:..."` verifies
        //    and deduplicates to the exact same canonical entity_artifact key!
        let report = verify_case_citations(
            &[
                EvidenceCitation::EventId {
                    event_id: "evt-cf-843".to_string(),
                    log_source: Some("cf_audit".to_string()),
                },
                EvidenceCitation::EntityArtifact {
                    kind: "cloud.privileged_op".to_string(),
                    value: edge_val.to_string(),
                },
                EvidenceCitation::EntityArtifact {
                    kind: "process".to_string(),
                    value: prefixed.clone(),
                },
                EvidenceCitation::EntityArtifact {
                    kind: "entity_artifact".to_string(),
                    value: prefixed.clone(),
                },
            ],
            &ledger,
        );
        assert!(report.passed, "expected baseline edge citations to verify: {report:?}");
        assert_eq!(report.primary_verified_count, 1);
        // All 3 entity_artifact citations point to the exact same canonical pair -> deduplicated to 2 total.
        assert_eq!(report.verified_count, 2);

        // 4. Fail-closed: hallucinated inner value with valid relation prefix MUST still fail!
        let hallucinated = verify_case_citations(
            &[
                EvidenceCitation::EventId {
                    event_id: "evt-cf-843".to_string(),
                    log_source: Some("cf_audit".to_string()),
                },
                EvidenceCitation::EntityArtifact {
                    kind: "process".to_string(),
                    value: "cloud.privileged_op:iamcredentials:hallucinated".to_string(),
                },
            ],
            &ledger,
        );
        assert!(!hallucinated.passed, "hallucinated baseline edge must fail closed");
        assert_eq!(hallucinated.unverified.len(), 1);

        // 5. Fail-closed: wrong kind WITHOUT `inner_kind:` prefix MUST fail!
        let wrong_kind = verify_case_citations(
            &[
                EvidenceCitation::EventId {
                    event_id: "evt-cf-843".to_string(),
                    log_source: Some("cf_audit".to_string()),
                },
                EvidenceCitation::EntityArtifact {
                    kind: "process".to_string(),
                    value: edge_val.to_string(),
                },
            ],
            &ledger,
        );
        assert!(!wrong_kind.passed, "wrong kind without verbatim inner prefix must fail closed");

        // 6. Fail-closed: empty kind fails even when value has a valid prefix.
        let empty_kind = verify_case_citations(
            &[
                EvidenceCitation::EventId {
                    event_id: "evt-cf-843".to_string(),
                    log_source: Some("cf_audit".to_string()),
                },
                EvidenceCitation::EntityArtifact {
                    kind: "   ".to_string(),
                    value: prefixed.clone(),
                },
            ],
            &ledger,
        );
        assert!(!empty_kind.passed, "empty kind must fail closed");

        // 7. Fail-closed (Fable P2 #7): arbitrary/bogus wrapper kind MUST NOT trigger split,
        //    and concrete subtype wrapper (`process`) MUST NOT split another concrete subtype (`user:alice`).
        ledger.record_entity_artifact("user", "alice");
        for (bad_kind, bad_val) in [
            ("bogus_prefix", "user:alice"),
            ("arbitrary_wrapper", prefixed.as_str()),
            ("process", "user:alice"),
            ("host", "user:alice"),
        ] {
            let rep = verify_case_citations(
                &[
                    EvidenceCitation::EventId {
                        event_id: "evt-cf-843".to_string(),
                        log_source: Some("cf_audit".to_string()),
                    },
                    EvidenceCitation::EntityArtifact {
                        kind: bad_kind.to_string(),
                        value: bad_val.to_string(),
                    },
                ],
                &ledger,
            );
            assert!(
                !rep.passed,
                "unrestricted/double-split ({bad_kind}, {bad_val}) must fail closed: {rep:?}"
            );
        }
    }
}
