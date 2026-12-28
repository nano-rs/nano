// SPDX-License-Identifier: AGPL-3.0-or-later

//! Dynamic Baselines Runtime Compiler, Validator & Single-Pass Evaluator for `nano-spool`.
//!
//! Compiles control-plane [`SpoolBaselineDefinitionsPayload`] snapshots into an immutable
//! [`CompiledBaselineDefinitions`] shared lock-free via `Arc<ArcSwap<CompiledBaselineDefinitions>>`
//! across ingest (`BehaviorDeltaAccumulator`), reduction (`BehaviorLedgerReducer`), live queries
//! (`BehaviorLedgerHandle`), and HTTP/PG control-plane sync.
//!
//! Hot-path guarantees:
//! - **Bounded predicates & regex**: `match.where` / `match.any_of` supports linear `O(n)`
//!   string/numeric/field predicates (`eq | neq | in | not_in | prefix | suffix | suffix_any |
//!   contains | contains_any | gt | gte | lt | lte | eq_field | neq_field | exists | not_exists |
//!   or`) plus pre-compiled bounded-cost `regex` (Rust linear-time Thompson NFA/DFA with strict
//!   64 KiB NFA/DFA limits, max 256 B pattern, max 4 regex clauses/definition) — zero ReDoS.
//! - **Zero wasted traversal**: active custom definitions are pre-indexed per `(tenant, class_uid)`;
//!   records whose `class_uid` matches zero custom definitions pay ONE hash lookup (~5 ns) and ZERO
//!   JSON tree walks.
//! - **Anti-feedback loop**: `class_uid = 2004` (Detection Finding) and `class_uid = 2099`
//!   (Behavioral Deviation) are rejected at compile time.
//! - **Bounded caps**: per-tenant active cap (`128`), `class_uids` (`1..=16`), `source_types`
//!   (`<= 32`), total `where`/`any_of` leaf clauses (`<= 16`, depth `<= 2`), `in`/`not_in` values
//!   (`<= 64`), field paths (`1..=8` segments), extracted string cap (`512` bytes), configurable
//!   array fan-out cap (`1..=64`, default `16`), and clamped thresholds / edge budgets.

use crate::storage::behavior_ledger::{
    canonical_subject, canonicalize_route_template, skeletonize_cmdline, BehaviorRelation,
    DEVIATION_CLASS_UID,
};
use crate::storage::writer::PREVALENCE_EXCLUDED_FINDING_CLASS_UID;
use crate::types::{
    canonical_public_ip, extract_registered_domain, normalize_prevalence_domain,
    normalize_process_basename,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use thiserror::Error;

/// Global monotonic counter of custom baseline `fan_out: true` extractions truncated at
/// [`MAX_OBJECT_FAN_OUT_VALUES`] (after deterministic deduplication & lexicographical sort).
static FAN_OUT_TRUNCATED_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Return the cumulative count of `fan_out` extractions truncated at [`MAX_OBJECT_FAN_OUT_VALUES`].
pub fn fan_out_truncated_total() -> u64 {
    FAN_OUT_TRUNCATED_TOTAL.load(Ordering::Relaxed)
}

/// Maximum active (`enabled == true`) custom baseline definitions allowed per tenant.
pub const MAX_ACTIVE_DEFINITIONS_PER_TENANT: usize = 128;
/// Maximum total definitions (enabled + disabled) accepted per tenant in one payload.
pub const MAX_TOTAL_DEFINITIONS_PER_TENANT: usize = 512;
/// Maximum `slug` length in bytes.
pub const MAX_DEFINITION_SLUG_BYTES: usize = 64;
/// Maximum `class_uids` per definition.
pub const MAX_MATCH_CLASS_UIDS: usize = 16;
/// Maximum `source_types` per definition.
pub const MAX_MATCH_SOURCE_TYPES: usize = 32;
/// Maximum `where` clauses per definition (total leaf clauses across `where` + `any_of`).
pub const MAX_WHERE_CLAUSES: usize = 16;
/// Maximum `any_of` nesting depth.
pub const MAX_WHERE_DEPTH: usize = 2;
/// Maximum values in an `in` / `not_in` / `contains_any` / `suffix_any` clause.
pub const MAX_WHERE_IN_VALUES: usize = 64;
/// Maximum regex pattern length in bytes.
pub const MAX_REGEX_PATTERN_LEN: usize = 256;
/// Maximum regex clauses per baseline definition.
pub const MAX_REGEX_CLAUSES_PER_DEFINITION: usize = 4;
/// Maximum compiled NFA size per regex (64 KiB).
pub const MAX_REGEX_COMPILED_SIZE_BYTES: usize = 64 * 1024;
/// Maximum DFA cache size per regex (64 KiB).
pub const MAX_REGEX_DFA_SIZE_BYTES: usize = 64 * 1024;
/// Maximum regex AST nesting depth.
pub const MAX_REGEX_NEST_LIMIT: u32 = 32;
/// Maximum segments in a dot-path (`1..=8`).
pub const MAX_FIELD_PATH_SEGMENTS: usize = 8;
/// Maximum permitted explicit numeric array index in a dot-path (`P2-20`), matching
/// `nanosiem_core::schema::ocsf_registry::MAX_OCSF_ARRAY_INDEX`.
pub const MAX_OCSF_ARRAY_INDEX: usize = 10_000;
/// Maximum entries in `subject.fields` or `object.fields`.
pub const MAX_EXTRACTOR_FIELDS: usize = 6;
/// Maximum `|` fallback alternatives within a single field specification string.
pub const MAX_FALLBACK_ALTERNATIVES_PER_FIELD: usize = 6;
/// Maximum byte length of any extracted/normalized string or `where` literal value.
pub const MAX_EXTRACTED_VALUE_BYTES: usize = 512;
/// Default array elements fanned out per event when `object.fan_out == true` and `max_fan_out` is omitted.
pub const MAX_OBJECT_FAN_OUT_VALUES: usize = 16;
/// Hard ceiling on configurable `object.max_fan_out` (`1..=64`) so one event cannot overload ingest.
pub const MAX_OBJECT_FAN_OUT_CAP: usize = 64;
/// Supported schema versions (`1` = v2.7.3 v1 packs, `2` = v2.7.4 Engine v2 packs).
pub const BASELINE_SPEC_SCHEMA_VERSION_V1: u32 = 1;
pub const BASELINE_SPEC_SCHEMA_VERSION_V2: u32 = 2;
pub const MAX_SUPPORTED_BASELINE_SCHEMA_VERSION: u32 = BASELINE_SPEC_SCHEMA_VERSION_V2;
/// Current baseline engine semver (`2.7.4`) enforced against `engine_min_version`.
pub const BASELINE_ENGINE_VERSION: (u32, u32, u32) = (2, 7, 4);
pub const BASELINE_ENGINE_VERSION_STR: &str = "2.7.4";
/// Maximum Tier-0 throttle-exempt subjects stored per tenant.
pub const MAX_TIER0_SUBJECTS_PER_TENANT: usize = 4_096;
/// Maximum array elements scanned when a non-numeric dot-path segment traverses a JSON array.
const MAX_ARRAY_SCAN_ELEMENTS: usize = 64;

/// Default `thresholds.min_active_days`.
pub const DEFAULT_CUSTOM_MIN_ACTIVE_DAYS: u32 = 3;
/// Default `thresholds.surprise_floor_bits`.
pub const DEFAULT_CUSTOM_SURPRISE_FLOOR_BITS: f64 = 4.0;
/// Default `thresholds.fanout_threshold`.
pub const DEFAULT_CUSTOM_FANOUT_THRESHOLD: u32 = 8;
/// Default `thresholds.burst_multiplier`.
pub const DEFAULT_CUSTOM_BURST_MULTIPLIER: f64 = 4.0;
/// Default `thresholds.burst_floor`.
pub const DEFAULT_CUSTOM_BURST_FLOOR: f64 = 10.0;
/// Default `limits.max_edges_per_tenant`.
pub const DEFAULT_CUSTOM_MAX_EDGES_PER_TENANT: usize = 50_000;

fn default_true() -> bool {
    true
}

fn default_version_one() -> u32 {
    1
}

fn default_custom_family() -> String {
    "custom".to_string()
}

fn default_min_active_days() -> u32 {
    DEFAULT_CUSTOM_MIN_ACTIVE_DAYS
}

fn default_surprise_floor_bits() -> f64 {
    DEFAULT_CUSTOM_SURPRISE_FLOOR_BITS
}

fn default_fanout_threshold() -> u32 {
    DEFAULT_CUSTOM_FANOUT_THRESHOLD
}

fn default_burst_multiplier() -> f64 {
    DEFAULT_CUSTOM_BURST_MULTIPLIER
}

fn default_burst_floor() -> f64 {
    DEFAULT_CUSTOM_BURST_FLOOR
}

fn default_max_edges_per_tenant() -> usize {
    DEFAULT_CUSTOM_MAX_EDGES_PER_TENANT
}

// =============================================================================
// 1. Wire Contract Types (`PUT/GET /internal/baseline/definitions` & PG sync)
// =============================================================================

/// Top-level control-plane payload pushed to `PUT /internal/baseline/definitions` and persisted
/// in `<control_state_dir>/baseline_definitions.json` + `nanostore_control_state.baseline_definitions`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SpoolBaselineDefinitionsPayload {
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub tenants: Vec<TenantBaselineDefinitionsPayload>,
}

/// Per-tenant built-in overrides + custom dynamic baseline definitions.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TenantBaselineDefinitionsPayload {
    #[serde(default)]
    pub tenant_id: String,
    #[serde(default)]
    pub builtin_overrides: Vec<BuiltinRelationOverride>,
    #[serde(default)]
    pub definitions: Vec<CustomBaselineDefinitionWire>,
    /// Optional Tier-0 crown-jewel subjects (domain controllers, break-glass accounts, prod KMS
    /// roles) that are NEVER throttled by the adaptive built-in noisy-entity throttle.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tier0_subjects: Vec<String>,
}

/// Enable/disable + shadow override for a built-in [`BehaviorRelation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuiltinRelationOverride {
    pub relation: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub shadow: Option<bool>,
}

/// Runtime scoring mode for a custom dynamic baseline definition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustomBaselineMode {
    Categorical,
    RateBurst,
    Volume,
    Cardinality,
    Ratio,
}

impl CustomBaselineMode {
    pub const fn relation(self) -> BehaviorRelation {
        match self {
            Self::Categorical => BehaviorRelation::CustomCategorical,
            Self::RateBurst => BehaviorRelation::CustomRateBurst,
            Self::Volume => BehaviorRelation::CustomVolume,
            Self::Cardinality => BehaviorRelation::CustomCardinality,
            Self::Ratio => BehaviorRelation::CustomRatio,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Categorical => "categorical",
            Self::RateBurst => "rate_burst",
            Self::Volume => "volume",
            Self::Cardinality => "cardinality",
            Self::Ratio => "ratio",
        }
    }
}

/// Wire definition of one custom dynamic baseline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CustomBaselineDefinitionWire {
    pub slug: String,
    #[serde(default = "default_version_one")]
    pub version: u32,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_custom_family")]
    pub family: String,
    pub mode: CustomBaselineMode,
    #[serde(default)]
    pub privileged: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub shadow: bool,
    pub spec: CustomBaselineSpecWire,
}

fn default_schema_version_v1() -> u32 {
    BASELINE_SPEC_SCHEMA_VERSION_V1
}

fn is_schema_version_v1(v: &u32) -> bool {
    *v == BASELINE_SPEC_SCHEMA_VERSION_V1
}

/// Declarative extraction, filtering, threshold, and resource-limit specification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomBaselineSpecWire {
    #[serde(
        default = "default_schema_version_v1",
        skip_serializing_if = "is_schema_version_v1"
    )]
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_min_version: Option<String>,
    #[serde(rename = "match")]
    pub r#match: CustomBaselineMatchWire,
    pub subject: CustomBaselineSubjectWire,
    #[serde(default)]
    pub object: Option<CustomBaselineObjectWire>,
    #[serde(default)]
    pub metric: Option<CustomBaselineMetricWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ratio: Option<CustomBaselineRatioWire>,
    #[serde(default)]
    pub thresholds: CustomBaselineThresholdsWire,
    #[serde(default)]
    pub limits: CustomBaselineLimitsWire,
}

impl Default for CustomBaselineSpecWire {
    fn default() -> Self {
        Self {
            schema_version: BASELINE_SPEC_SCHEMA_VERSION_V1,
            engine_min_version: None,
            r#match: CustomBaselineMatchWire::default(),
            subject: CustomBaselineSubjectWire::default(),
            object: None,
            metric: None,
            ratio: None,
            thresholds: CustomBaselineThresholdsWire::default(),
            limits: CustomBaselineLimitsWire::default(),
        }
    }
}

/// Record selection filter (`class_uids`, optional `source_types`, optional `where` / `any_of` predicates).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomBaselineMatchWire {
    #[serde(default)]
    pub class_uids: Vec<u32>,
    #[serde(default)]
    pub source_types: Vec<String>,
    #[serde(default, rename = "where")]
    pub r#where: Vec<CustomBaselineWhereClauseWire>,
    #[serde(default, skip_serializing_if = "Vec::is_empty", alias = "or")]
    pub any_of: Vec<CustomBaselineWhereClauseWire>,
}

/// One bounded-cost predicate (or `any_of` disjunction group) inside `spec.match.where`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomBaselineWhereClauseWire {
    #[serde(default)]
    pub field: String,
    #[serde(default)]
    pub op: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
    #[serde(default)]
    pub values: Vec<Value>,
    #[serde(default)]
    pub case_sensitive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normalizer: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty", alias = "or")]
    pub any_of: Vec<CustomBaselineWhereClauseWire>,
}

/// Subject extractor specification (`1..=6` dot-paths, optional `kind`, optional `normalizer`,
/// optional Engine v2 composite `join` + per-field `normalizers`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomBaselineSubjectWire {
    #[serde(default)]
    pub fields: Vec<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub normalizer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub normalizers: Vec<String>,
}

/// Object extractor specification (`fields`, optional `join` separator, optional `normalizer`,
/// optional `fan_out` + Engine v2 `max_fan_out` ceiling `1..=64` for array-valued fields).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomBaselineObjectWire {
    #[serde(default)]
    pub fields: Vec<String>,
    #[serde(default)]
    pub join: Option<String>,
    #[serde(default)]
    pub normalizer: Option<String>,
    #[serde(default)]
    pub fan_out: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_fan_out: Option<u32>,
}

/// Numeric metric extractor specification (required for `volume` mode).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomBaselineMetricWire {
    pub field: String,
}

fn default_ratio_min_denominator() -> f64 {
    20.0
}
fn default_ratio_laplace_alpha() -> f64 {
    1.0
}
fn default_ratio_min_multiplier() -> f64 {
    3.0
}
fn default_ratio_window_secs() -> u32 {
    3600
}

/// Paired numerator/denominator specification for Engine v2 `ratio` mode baselines.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomBaselineRatioWire {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub numerator_where: Vec<CustomBaselineWhereClauseWire>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denominator_where: Vec<CustomBaselineWhereClauseWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub numerator_field: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denominator_field: Option<String>,
    #[serde(default = "default_ratio_min_denominator")]
    pub min_denominator: f64,
    #[serde(default = "default_ratio_laplace_alpha")]
    pub laplace_alpha: f64,
    #[serde(default = "default_ratio_min_multiplier")]
    pub min_ratio_multiplier: f64,
    #[serde(default = "default_ratio_window_secs")]
    pub window_secs: u32,
}

/// Compact runtime parameters carried in `CustomDefScoringMeta` for `ratio` mode.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CustomRatioScoringMeta {
    pub min_denominator: f64,
    pub laplace_alpha: f64,
    pub min_ratio_multiplier: f64,
    pub window_secs: u32,
}

/// Clamped scoring thresholds for a custom baseline definition.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomBaselineThresholdsWire {
    #[serde(default = "default_min_active_days")]
    pub min_active_days: u32,
    #[serde(default = "default_surprise_floor_bits")]
    pub surprise_floor_bits: f64,
    #[serde(default = "default_fanout_threshold")]
    pub fanout_threshold: u32,
    #[serde(default = "default_burst_multiplier")]
    pub burst_multiplier: f64,
    #[serde(default = "default_burst_floor")]
    pub burst_floor: f64,
    #[serde(default = "default_true")]
    pub fleet_common_damping: bool,
    /// `"definition"` (default) or `"global_subject"` (`max(custom_active_days, global_subject_active_days)`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenure_scope: Option<String>,
    /// Optional Engine v2 rolling cumulative window (`7` or `30` days) for `volume` mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rolling_window_days: Option<u32>,
}

impl CustomBaselineThresholdsWire {
    /// True when this definition uses `max(definition_active_days, global_subject_active_days)`
    /// to satisfy `min_active_days`.
    #[inline]
    pub fn uses_global_subject_tenure(&self) -> bool {
        self.tenure_scope
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("global_subject"))
    }
}

impl Default for CustomBaselineThresholdsWire {
    fn default() -> Self {
        Self {
            min_active_days: default_min_active_days(),
            surprise_floor_bits: default_surprise_floor_bits(),
            fanout_threshold: default_fanout_threshold(),
            burst_multiplier: default_burst_multiplier(),
            burst_floor: default_burst_floor(),
            fleet_common_damping: default_true(),
            tenure_scope: None,
            rolling_window_days: None,
        }
    }
}

/// Per-tenant edge budget limit for a custom baseline definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomBaselineLimitsWire {
    #[serde(default = "default_max_edges_per_tenant")]
    pub max_edges_per_tenant: usize,
}

impl Default for CustomBaselineLimitsWire {
    fn default() -> Self {
        Self {
            max_edges_per_tenant: default_max_edges_per_tenant(),
        }
    }
}

/// Details about a rejected baseline definition or override.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectedBaselineDefinition {
    pub tenant_id: String,
    pub slug: String,
    pub reason: String,
}

/// HTTP `200 OK` response from `PUT /internal/baseline/definitions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineDefinitionsSyncResponse {
    pub revision: u64,
    pub tenants: usize,
    pub builtin_overrides: usize,
    pub active_definitions: usize,
    pub rejected_definitions: Vec<RejectedBaselineDefinition>,
    #[serde(default)]
    pub stale_ignored: bool,
}

/// Validation failure returned by [`CompiledBaselineDefinitions::compile`] (maps to HTTP `400`).
#[derive(Debug, Clone, Error)]
#[error("invalid baseline definitions payload: {message}")]
pub struct BaselineDefinitionsValidationError {
    pub message: String,
    pub rejected: Vec<RejectedBaselineDefinition>,
}

/// Compact scoring metadata embedded in `BHD1EXT1` so standalone compactors can score custom
/// deltas even if live control-plane definitions haven't been pushed directly to the compactor.
/// Live `CompiledBaselineDefinitions` on the reducer always takes precedence when present.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CustomDefScoringMeta {
    pub slug: String,
    pub version: u32,
    pub family: String,
    pub mode: CustomBaselineMode,
    pub privileged: bool,
    pub shadow: bool,
    pub thresholds: CustomBaselineThresholdsWire,
    pub max_edges_per_tenant: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ratio: Option<CustomRatioScoringMeta>,
}

// =============================================================================
// 2. Allow-Listed Normalizers, Dot-Path Extractor & Where Predicates
// =============================================================================

/// Strictly allow-listed value normalizers for custom baseline subjects and objects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NormalizerKind {
    Lower,
    Trim,
    Basename,
    RegisteredDomain,
    CmdlineSkeleton,
    RouteTemplate,
    PublicIp,
    CloudPrincipal,
    IpSubnet,
    EmailDomain,
    FilePath,
    None,
}

impl NormalizerKind {
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(Self::Lower);
        };
        match s.to_ascii_lowercase().as_str() {
            "lower" => Ok(Self::Lower),
            "trim" => Ok(Self::Trim),
            "basename" => Ok(Self::Basename),
            "registered_domain" => Ok(Self::RegisteredDomain),
            "cmdline_skeleton" => Ok(Self::CmdlineSkeleton),
            "route_template" => Ok(Self::RouteTemplate),
            "public_ip" => Ok(Self::PublicIp),
            "cloud_principal" => Ok(Self::CloudPrincipal),
            "ip_subnet" => Ok(Self::IpSubnet),
            "email_domain" => Ok(Self::EmailDomain),
            "file_path" => Ok(Self::FilePath),
            "none" => Ok(Self::None),
            other => Err(format!(
                "unsupported normalizer {other:?}; allowed: lower, trim, basename, registered_domain, cmdline_skeleton, route_template, public_ip, cloud_principal, ip_subnet, email_domain, file_path, none"
            )),
        }
    }

    pub fn apply(self, raw: &str) -> Option<String> {
        self.apply_with_cap(raw, MAX_EXTRACTED_VALUE_BYTES)
    }

    /// Normalize `raw` and cap UTF-8 byte length to `max_bytes`.
    pub fn apply_with_cap(self, raw: &str, max_bytes: usize) -> Option<String> {
        let norm = self.normalize_untruncated(raw)?;
        let capped = truncate_utf8_bytes(&norm, max_bytes);
        if capped.is_empty() {
            None
        } else {
            Some(capped.to_string())
        }
    }

    /// Strictly normalize a composite-subject component up to `max_bytes` WITHOUT silent truncation:
    /// inputs exceeding `max_bytes` are explicitly rejected (`None`) rather than colliding on prefix (`P2-18`).
    fn apply_strict_composite(self, raw: &str, max_bytes: usize) -> Option<String> {
        if raw.len() > max_bytes {
            return None;
        }
        let norm = self.normalize_untruncated(raw)?;
        if norm.is_empty() || norm.len() > max_bytes {
            return None;
        }
        Some(norm)
    }

    fn normalize_untruncated(self, raw: &str) -> Option<String> {
        let norm = match self {
            Self::Lower => {
                let t = raw.trim();
                if t.is_empty() {
                    return None;
                }
                t.to_ascii_lowercase()
            }
            Self::Trim => {
                let t = raw.trim();
                if t.is_empty() {
                    return None;
                }
                t.to_string()
            }
            Self::Basename => normalize_process_basename(raw)?,
            Self::RegisteredDomain => {
                extract_registered_domain(raw).or_else(|| normalize_prevalence_domain(raw))?
            }
            Self::CmdlineSkeleton => {
                let t = raw.trim();
                if t.is_empty() {
                    return None;
                }
                let skel = skeletonize_cmdline(t);
                if skel.is_empty() {
                    return None;
                }
                skel
            }
            Self::RouteTemplate => {
                let t = raw.trim();
                if t.is_empty() {
                    return None;
                }
                let r = canonicalize_route_template(t);
                if r.template.is_empty() {
                    return None;
                }
                r.template
            }
            Self::PublicIp => canonical_public_ip(raw).map(|(_, canon)| canon)?,
            Self::CloudPrincipal => normalize_cloud_principal(raw)?,
            Self::IpSubnet => normalize_ip_subnet(raw)?,
            Self::EmailDomain => normalize_email_domain(raw)?,
            Self::FilePath => normalize_file_path(raw)?,
            Self::None => {
                if raw.is_empty() {
                    return None;
                }
                raw.to_string()
            }
        };
        (!norm.is_empty()).then_some(norm)
    }
}

/// Hard cap on raw composite subject component bytes before collision-free identity framing
/// (`P2-18`). Components up to this bound participate in full (un-truncated) length-prefixed
/// digest computation; inputs exceeding this cap are rejected explicitly rather than truncated.
pub const MAX_RAW_COMPOSITE_COMPONENT_BYTES: usize = 4_096;

/// Shared embedded OCSF 1.9.0 / 1.10.0 schema registry loaded from the canonical generated
/// contract artifacts (`nanosiem-core/src/schema/ocsf_contracts/*`) so `nano-spool` enforces the
/// EXACT SAME OCSF-only path validation as `nanosiem-core` (`P2-20`).
mod spool_ocsf_registry {
    use flate2::read::GzDecoder;
    use serde::Deserialize;
    use std::collections::{BTreeMap, HashMap};
    use std::io::Read;
    use std::sync::OnceLock;

    const CONTRACTS: &[&[u8]] = &[
        include_bytes!("../../../nanosiem-query/src/schema/ocsf_contracts/ocsf-1.9.0-contract.json.gz"),
        include_bytes!("../../../nanosiem-query/src/schema/ocsf_contracts/ocsf-1.10.0-contract.json.gz"),
    ];
    const ALIASES_JSON: &str =
        include_str!("../../../nanosiem-query/src/schema/ocsf_contracts/aliases.json");

    #[derive(Deserialize)]
    struct Contract {
        classes: BTreeMap<String, Item>,
        objects: BTreeMap<String, Item>,
    }

    #[derive(Deserialize)]
    struct Item {
        #[serde(default)]
        attributes: BTreeMap<String, Attr>,
    }

    #[derive(Clone, Deserialize)]
    struct Attr {
        #[serde(rename = "type")]
        type_name: String,
        #[serde(default)]
        object_type: Option<String>,
        #[serde(default)]
        is_array: bool,
    }

    #[derive(Deserialize)]
    struct AliasFile {
        aliases: Vec<AliasEntry>,
    }

    #[derive(Deserialize)]
    struct AliasEntry {
        from: String,
        to: String,
    }

    struct Version {
        top: HashMap<String, Attr>,
        objects: HashMap<String, HashMap<String, Attr>>,
    }

    struct Registry {
        versions: Vec<Version>,
        aliases: Vec<AliasEntry>,
    }

    fn registry() -> &'static Registry {
        static REG: OnceLock<Registry> = OnceLock::new();
        REG.get_or_init(|| {
            let versions = CONTRACTS
                .iter()
                .map(|gz| {
                    let mut json = String::new();
                    GzDecoder::new(*gz)
                        .read_to_string(&mut json)
                        .expect("embedded OCSF contract gzip");
                    let c: Contract =
                        serde_json::from_str(&json).expect("embedded OCSF contract JSON");
                    let mut top: HashMap<String, Attr> = HashMap::new();
                    for class in c.classes.values() {
                        for (attr, def) in &class.attributes {
                            top.entry(attr.clone())
                                .and_modify(|existing| {
                                    existing.is_array |= def.is_array;
                                })
                                .or_insert_with(|| def.clone());
                        }
                    }
                    let objects = c
                        .objects
                        .into_iter()
                        .map(|(name, item)| (name, item.attributes.into_iter().collect()))
                        .collect();
                    Version { top, objects }
                })
                .collect();
            let aliases: AliasFile =
                serde_json::from_str(ALIASES_JSON).expect("embedded OCSF aliases.json");
            Registry {
                versions,
                aliases: aliases.aliases,
            }
        })
    }

    /// Array-index-aware OCSF path walk in strict 1:1 parity with
    /// `nanosiem_core::schema::ocsf_registry::is_known_with_array_indices` (`P2-20`):
    /// numeric index segments (e.g. `resources.0.name`, `email.to.0`) are accepted ONLY
    /// immediately following an attribute whose OCSF schema declares `is_array: true`.
    fn resolve_in_version(ver: &Version, path: &str) -> bool {
        let mut level = &ver.top;
        let mut iter = path.split('.').peekable();
        let mut depth = 0usize;
        while let Some(seg) = iter.next() {
            depth += 1;
            if seg.is_empty() || depth > 8 || seg.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            let Some(attr) = level.get(seg) else {
                return false;
            };
            if let Some(&next_seg) = iter.peek() {
                if !next_seg.is_empty() && next_seg.bytes().all(|b| b.is_ascii_digit()) {
                    if !attr.is_array
                        || next_seg
                            .parse::<usize>()
                            .map_or(true, |idx| idx > super::MAX_OCSF_ARRAY_INDEX)
                    {
                        return false;
                    }
                    depth += 1;
                    if depth > 8 {
                        return false;
                    }
                    iter.next();
                }
            }
            let last = iter.peek().is_none();
            if attr.type_name == "json_t" {
                for rem in iter {
                    depth += 1;
                    if rem.is_empty() || depth > 8 {
                        return false;
                    }
                }
                return true;
            }
            if attr.type_name == "object_t" {
                let Some(ref obj_name) = attr.object_type else {
                    return false;
                };
                let Some(obj_attrs) = ver.objects.get(obj_name) else {
                    return false;
                };
                if last {
                    return true;
                }
                level = obj_attrs;
                continue;
            }
            return last;
        }
        false
    }

    /// True if `path` is defined in any embedded OCSF 1.9/1.10 contract or official cross-version
    /// alias, permitting numeric indices strictly at array-valued attributes (`P2-20`).
    pub fn is_known(path: &str) -> bool {
        if path.is_empty() {
            return false;
        }
        let reg = registry();
        if reg.versions.iter().rev().any(|v| resolve_in_version(v, path)) {
            return true;
        }
        for alias in &reg.aliases {
            if alias.from == path
                && reg
                    .versions
                    .iter()
                    .rev()
                    .any(|v| resolve_in_version(v, &alias.to))
            {
                return true;
            }
        }
        false
    }
}

fn is_placeholder_value(lower: &str) -> bool {
    matches!(
        lower,
        "" | "-"
            | "--"
            | "unknown"
            | "<unknown>"
            | "(unknown)"
            | "none"
            | "(none)"
            | "null"
            | "(null)"
            | "nil"
            | "n/a"
            | "na"
            | "undefined"
            | "anonymous"
            | "unassigned"
            | "system:anonymous"
            | "empty"
    ) || lower
        .chars()
        .all(|c| c.is_control() || c.is_whitespace() || c == '-')
}

/// Canonicalize cloud IAM principals consistently across AWS, GCP, and Azure/Entra ID
/// (100% parity with `nanosiem_behavior::canon::normalize_cloud_principal`).
pub fn normalize_cloud_principal(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '<' | '>'))
        .trim();
    if trimmed.is_empty() {
        return None;
    }
    let cleaned: String = trimmed.chars().filter(|c| !c.is_control()).collect();
    let lower = cleaned.trim().to_ascii_lowercase();
    if is_placeholder_value(&lower) {
        return None;
    }

    // 1. AWS root ARN (`arn:aws*:iam::<acct>:root`) + AWS STS/IAM ARNs via `canonical_subject`.
    if lower.starts_with("arn:aws") {
        let mut parts = lower.splitn(6, ':');
        let arn = parts.next();
        let partition = parts.next();
        let service = parts.next();
        let _region = parts.next();
        let account = parts.next();
        let resource = parts.next();
        if arn == Some("arn")
            && partition.is_some_and(|p| p.starts_with("aws"))
            && service == Some("iam")
            && resource == Some("root")
        {
            let acct = account.unwrap_or("").trim();
            let out = if !acct.is_empty() && acct.bytes().all(|b| b.is_ascii_digit()) {
                format!("root:{acct}")
            } else {
                "root".to_string()
            };
            return Some(truncate_utf8_bytes(&out, 256).to_string());
        }
        return canonical_subject(&lower);
    }

    // 2. GCP Workload Identity Federation (`principal://` / `principalset://`).
    if let Some(wif_rest) = lower
        .strip_prefix("principal://")
        .or_else(|| lower.strip_prefix("principalset://"))
    {
        if let Some(pool_idx) = wif_rest.find("/workloadidentitypools/") {
            let after_pool = &wif_rest[pool_idx + "/workloadidentitypools/".len()..];
            let mut segs = after_pool.split('/');
            let pool = segs.next().unwrap_or("").trim();
            let tail: Vec<&str> = segs.filter(|s| !s.is_empty()).collect();
            if !pool.is_empty() {
                let subject_part = match tail.as_slice() {
                    ["subject", rest @ ..] if !rest.is_empty() => rest.join("/"),
                    [kind, rest @ ..] if !rest.is_empty() => format!("{kind}:{}", rest.join("/")),
                    [single] => (*single).to_string(),
                    _ => String::new(),
                };
                let canon = if subject_part.is_empty() {
                    format!("gcp-wif:{pool}")
                } else {
                    format!("gcp-wif:{pool}/{subject_part}")
                };
                return Some(truncate_utf8_bytes(&canon, 256).to_string());
            }
        }
    }

    // 3. Strip common GCP and Azure/Entra principal type prefixes.
    let mut stripped = lower.as_str();
    for prefix in [
        "deleted:serviceaccount:",
        "deleted:user:",
        "deleted:group:",
        "serviceaccount:",
        "service_account:",
        "azuread:",
        "entra:",
        "aad:",
        "upn:",
        "oid:",
        "spn:",
        "app:",
        "user:",
        "group:",
    ] {
        if let Some(rest) = stripped.strip_prefix(prefix) {
            stripped = rest.trim();
            break;
        }
    }
    if let Some((before_q, after_q)) = stripped.split_once('?') {
        if after_q.starts_with("uid=") && before_q.contains('@') {
            stripped = before_q.trim();
        }
    }
    if stripped.len() == 38 && stripped.starts_with('{') && stripped.ends_with('}') {
        let inner = &stripped[1..37];
        if is_uuid_segment(inner) {
            stripped = inner;
        }
    }
    if stripped.is_empty() || is_placeholder_value(stripped) {
        return None;
    }
    let looks_email = stripped
        .split_once('@')
        .is_some_and(|(l, d)| !l.is_empty() && !d.is_empty() && !d.contains('@') && !stripped.bytes().any(|b| b.is_ascii_whitespace()));
    if stripped.ends_with(".gserviceaccount.com") || is_uuid_segment(stripped) || looks_email {
        return Some(truncate_utf8_bytes(stripped, 256).to_string());
    }
    canonical_subject(stripped)
}

/// Normalize an IPv4 address to `/24` or an IPv6 address to `/48`
/// (supports CIDR, `ip:port`, `[ipv6]:port`, and IPv4-mapped IPv6).
pub fn normalize_ip_subnet(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '<' | '>'))
        .trim();
    if trimmed.is_empty() {
        return None;
    }
    let host_part = match trimmed.split_once('/') {
        Some((addr, prefix_len))
            if !prefix_len.is_empty()
                && prefix_len.len() <= 3
                && prefix_len.bytes().all(|b| b.is_ascii_digit()) =>
        {
            addr.trim()
        }
        Some(_) => return None,
        None => trimmed,
    };
    let unwrapped = host_part
        .trim_matches(|c| c == '[' || c == ']')
        .trim();
    let ip: IpAddr = unwrapped
        .parse::<IpAddr>()
        .ok()
        .or_else(|| host_part.parse::<SocketAddr>().ok().map(|sa| sa.ip()))?;
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            Some(format!("{a}.{b}.{c}.0/24"))
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                let [a, b, c, _] = v4.octets();
                return Some(format!("{a}.{b}.{c}.0/24"));
            }
            let segs = v6.segments();
            let masked = Ipv6Addr::new(segs[0], segs[1], segs[2], 0, 0, 0, 0, 0);
            Some(format!("{masked}/48"))
        }
    }
}

/// Extract the lowercased domain part after `@` from an email address (supports RFC 5322 display names).
pub fn normalize_email_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let addr_candidate = if let (Some(lt), Some(gt)) = (trimmed.rfind('<'), trimmed.rfind('>')) {
        if lt < gt {
            &trimmed[lt + 1..gt]
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    let cleaned = addr_candidate
        .trim()
        .trim_matches(|c| matches!(c, '<' | '>' | '"' | '\''))
        .trim();
    let (local, domain_raw) = cleaned.split_once('@')?;
    let local = local.trim();
    let domain = domain_raw
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if local.is_empty()
        || domain.is_empty()
        || domain.len() > 253
        || domain.contains('@')
        || domain.starts_with('.')
        || domain.contains("..")
        || !domain
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return None;
    }
    Some(domain)
}

fn is_windows_sid_segment(seg: &str) -> bool {
    let Some(rest) = seg.strip_prefix("s-1-") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('-').collect();
    parts.len() >= 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

fn is_uuid_segment(s: &str) -> bool {
    let b = s.as_bytes();
    let b = if b.len() == 38 && b[0] == b'{' && b[37] == b'}' {
        &b[1..37]
    } else {
        b
    };
    if b.len() != 36 {
        return false;
    }
    for (i, &ch) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// Lowercase a file path, normalize `\` -> `/`, and collapse volatile GUID, SID, PID, temp,
/// and user-profile directory tokens so identical modules/drivers group across hosts.
pub fn normalize_file_path(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut normalized = String::with_capacity(trimmed.len().min(MAX_EXTRACTED_VALUE_BYTES));
    let mut prev_slash = false;
    for ch in trimmed.chars() {
        if ch.is_control() {
            continue;
        }
        let c = if ch == '\\' {
            '/'
        } else {
            ch.to_ascii_lowercase()
        };
        if c == '/' {
            if !prev_slash {
                normalized.push('/');
                prev_slash = true;
            }
        } else {
            normalized.push(c);
            prev_slash = false;
        }
    }
    let trimmed_norm = normalized.trim();
    if trimmed_norm.is_empty() {
        return None;
    }
    let leading_slash = trimmed_norm.starts_with('/');
    let raw_segs: Vec<&str> = trimmed_norm.split('/').filter(|s| !s.is_empty()).collect();
    if raw_segs.is_empty() {
        return None;
    }
    let mut out_segs: Vec<String> = Vec::with_capacity(raw_segs.len());
    for (idx, &seg) in raw_segs.iter().enumerate() {
        let prev = if idx > 0 { Some(raw_segs[idx - 1]) } else { None };
        let prev2 = if idx > 1 { Some(raw_segs[idx - 2]) } else { None };

        // 1. User-profile directory normalization:
        //    `c:/users/<alice>/...`, `/users/<alice>/...`, `/home/<alice>/...`
        let is_windows_or_mac_user = prev == Some("users")
            && (idx == 1 || (idx == 2 && prev2.is_some_and(|p| p.ends_with(':'))))
            && !matches!(seg, "public" | "default" | "default user" | "all users" | "shared");
        let is_linux_home_user = leading_slash && prev == Some("home") && idx == 1;
        if is_windows_or_mac_user || is_linux_home_user {
            out_segs.push("<user>".to_string());
            continue;
        }

        // 1b. Windows SID segments (`s-1-5-21-...`).
        if is_windows_sid_segment(seg) {
            out_segs.push("<sid>".to_string());
            continue;
        }

        // 1c. Linux `/proc/<pid>/...` numeric PID segments.
        if leading_slash
            && prev == Some("proc")
            && idx == 1
            && !seg.is_empty()
            && seg.bytes().all(|b| b.is_ascii_digit())
        {
            out_segs.push("<pid>".to_string());
            continue;
        }

        // Split stem/extension for GUID and volatile temp token collapsing.
        let (stem, ext) = match seg.rsplit_once('.') {
            Some((st, ex))
                if !st.is_empty()
                    && !ex.is_empty()
                    && ex.len() <= 8
                    && ex.bytes().all(|b| b.is_ascii_alphanumeric()) =>
            {
                (st, Some(ex))
            }
            _ => (seg, None),
        };

        // 2. GUID / UUID segments (`{8-4-4-4-12}` or `8-4-4-4-12`, optionally with extension).
        if is_uuid_segment(seg) {
            out_segs.push("<guid>".to_string());
            continue;
        }
        if is_uuid_segment(stem) {
            if let Some(ex) = ext {
                out_segs.push(format!("<guid>.{ex}"));
            } else {
                out_segs.push("<guid>".to_string());
            }
            continue;
        }

        // 3. Volatile temp segments directly under `/tmp/...` or `.../temp/...`.
        if matches!(prev, Some("tmp" | "temp")) {
            let looks_volatile = stem.bytes().any(|b| b.is_ascii_digit())
                || stem.starts_with("tmp")
                || stem.starts_with("temp")
                || stem.starts_with("_mei")
                || stem.starts_with("scoped_dir")
                || (stem.len() >= 8 && stem.bytes().all(|b| b.is_ascii_hexdigit()));
            if looks_volatile {
                if let Some(ex) = ext {
                    out_segs.push(format!("<tmp>.{ex}"));
                } else {
                    out_segs.push("<tmp>".to_string());
                }
                continue;
            }
        }

        out_segs.push(seg.to_string());
    }
    let joined = out_segs.join("/");
    if leading_slash {
        Some(format!("/{joined}"))
    } else {
        Some(joined)
    }
}

#[inline]
pub(crate) fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Pre-split dot-path segment supporting both object keys and numeric array indices.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PathSegment {
    key: String,
    array_index: Option<usize>,
}

/// Pre-compiled OCSF JSON dot-path (`1..=8` segments, `[a-zA-Z0-9_]+`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledFieldPath {
    segments: Vec<PathSegment>,
}

/// Legacy UDM root segments forbidden in OCSF baseline definitions (`CLAUDE.md` OCSF-only rule).
const FORBIDDEN_LEGACY_UDM_ROOTS: &[&str] = &[
    "principal",
    "target",
    "security_result",
    "udm",
    "additional",
    "intermediary",
    "about",
    "extracted",
    "read_only_udm",
];

impl CompiledFieldPath {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("field path must not be empty".to_string());
        }
        let mut segments = Vec::new();
        for seg in trimmed.split('.') {
            if seg.is_empty() {
                return Err(format!("field path {trimmed:?} contains an empty segment"));
            }
            if seg.len() > 64 {
                return Err(format!(
                    "field path segment {seg:?} exceeds maximum length of 64 bytes"
                ));
            }
            if !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                return Err(format!(
                    "field path segment {seg:?} must contain only [a-zA-Z0-9_]"
                ));
            }
            let array_index = if seg.bytes().all(|b| b.is_ascii_digit()) {
                match seg.parse::<usize>() {
                    Ok(idx) if idx <= MAX_OCSF_ARRAY_INDEX => Some(idx),
                    _ => {
                        return Err(format!(
                            "field path array index {seg:?} is out of valid range (0..={MAX_OCSF_ARRAY_INDEX})"
                        ));
                    }
                }
            } else {
                None
            };
            segments.push(PathSegment {
                key: seg.to_string(),
                array_index,
            });
        }
        if segments.is_empty() || segments.len() > MAX_FIELD_PATH_SEGMENTS {
            return Err(format!(
                "field path {trimmed:?} must have 1..={MAX_FIELD_PATH_SEGMENTS} segments (got {})",
                segments.len()
            ));
        }
        let root = segments[0].key.as_str();
        if FORBIDDEN_LEGACY_UDM_ROOTS
            .iter()
            .any(|u| root.eq_ignore_ascii_case(u))
        {
            return Err(format!(
                "field path {trimmed:?} uses legacy UDM root {root:?}; use canonical OCSF paths only"
            ));
        }
        if root.eq_ignore_ascii_case("unmapped") {
            if segments.len() < 2 {
                return Err(format!(
                    "field path {trimmed:?} must specify a nested attribute under 'unmapped.*'"
                ));
            }
            return Ok(Self { segments });
        }
        if !spool_ocsf_registry::is_known(trimmed) {
            return Err(format!(
                "field path {trimmed:?} is not a recognized OCSF 1.9/1.10 attribute (use canonical OCSF paths or 'unmapped.*')"
            ));
        }
        Ok(Self { segments })
    }

    /// Walk `root` along pre-split segments. Supports numeric array indices (`resources.0.name`)
    /// AND when a non-numeric segment encounters a JSON array, scans the first element (up to 64)
    /// that yields a matching non-null field (`resources.name`).
    pub fn extract_value<'a>(&self, root: &'a Map<String, Value>) -> Option<&'a Value> {
        let first = self.segments.first()?;
        let next = root.get(&first.key)?;
        walk_segments(next, &self.segments[1..])
    }

    /// Extract a scalar JSON leaf (`string | number | bool`, or first non-empty scalar element of
    /// a leaf array) formatted as a UTF-8 string capped at `MAX_EXTRACTED_VALUE_BYTES` (512 bytes).
    pub fn extract_string(&self, root: &Map<String, Value>) -> Option<String> {
        let val = self.extract_value(root)?;
        json_scalar_or_first_array_string(val)
    }

    /// Extract a scalar JSON leaf WITHOUT premature 512-byte truncation for composite identity
    /// framing (`P2-18`), explicitly rejecting strings exceeding `max_bytes`.
    pub fn extract_string_strict(&self, root: &Map<String, Value>, max_bytes: usize) -> Option<String> {
        let val = self.extract_value(root)?;
        json_scalar_or_first_array_string_strict(val, max_bytes)
    }

    /// Extract up to `max_items` non-empty scalar strings along this path, traversing both
    /// mid-path arrays of objects and leaf arrays of scalars (e.g. `email.to[]`).
    pub fn extract_all_strings(
        &self,
        root: &Map<String, Value>,
        max_items: usize,
    ) -> Vec<String> {
        if max_items == 0 {
            return Vec::new();
        }
        let Some(first) = self.segments.first() else {
            return Vec::new();
        };
        let Some(next) = root.get(&first.key) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        collect_all_strings(next, &self.segments[1..], max_items, &mut out);
        out
    }

    /// Extract a finite numeric value (`f64`/`i64`/`u64` or numeric JSON string) for `gt/gte/lt/lte`.
    pub fn extract_finite_f64(&self, root: &Map<String, Value>) -> Option<f64> {
        let val = self.extract_value(root)?;
        let n = match val {
            Value::Number(num) => num.as_f64()?,
            Value::String(s) => s.trim().parse::<f64>().ok()?,
            _ => return None,
        };
        n.is_finite().then_some(n)
    }

    /// Extract a positive finite numeric value (`f64`/`i64`/`u64` or numeric JSON string)
    /// for `volume` mode metrics.
    pub fn extract_positive_f64(&self, root: &Map<String, Value>) -> Option<f64> {
        self.extract_finite_f64(root).filter(|&n| n > 0.0)
    }

    /// Check `exists` semantics: returns `true` when the path resolves to a non-null, non-empty value.
    pub fn exists(&self, root: &Map<String, Value>) -> bool {
        let Some(val) = self.extract_value(root) else {
            return false;
        };
        match val {
            Value::Null => false,
            Value::String(s) => !s.trim().is_empty(),
            Value::Array(a) => !a.is_empty(),
            Value::Object(m) => !m.is_empty(),
            Value::Bool(_) | Value::Number(_) => true,
        }
    }
}

fn walk_segments<'a>(cur: &'a Value, rest: &[PathSegment]) -> Option<&'a Value> {
    if rest.is_empty() {
        return (!cur.is_null()).then_some(cur);
    }
    let seg = &rest[0];
    let tail = &rest[1..];
    match cur {
        Value::Object(map) => {
            let next = map.get(&seg.key)?;
            walk_segments(next, tail)
        }
        Value::Array(arr) => {
            if let Some(idx) = seg.array_index {
                let elem = arr.get(idx)?;
                walk_segments(elem, tail)
            } else {
                for elem in arr.iter().take(MAX_ARRAY_SCAN_ELEMENTS) {
                    if let Some(found) = walk_segments(elem, rest) {
                        if !is_empty_leaf(found) {
                            return Some(found);
                        }
                    }
                }
                None
            }
        }
        _ => None,
    }
}

#[inline]
fn is_empty_leaf(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::String(s) => s.trim().is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(m) => m.is_empty(),
        Value::Bool(_) | Value::Number(_) => false,
    }
}

fn collect_all_strings(
    cur: &Value,
    rest: &[PathSegment],
    max_items: usize,
    out: &mut Vec<String>,
) {
    if out.len() >= max_items {
        return;
    }
    if rest.is_empty() {
        match cur {
            Value::Array(arr) => {
                for elem in arr.iter().take(MAX_ARRAY_SCAN_ELEMENTS) {
                    if out.len() >= max_items {
                        break;
                    }
                    if let Some(s) = json_scalar_to_string(elem) {
                        out.push(s);
                    }
                }
            }
            _ => {
                if let Some(s) = json_scalar_to_string(cur) {
                    out.push(s);
                }
            }
        }
        return;
    }
    let seg = &rest[0];
    let tail = &rest[1..];
    match cur {
        Value::Object(map) => {
            if let Some(next) = map.get(&seg.key) {
                collect_all_strings(next, tail, max_items, out);
            }
        }
        Value::Array(arr) => {
            if let Some(idx) = seg.array_index {
                if let Some(elem) = arr.get(idx) {
                    collect_all_strings(elem, tail, max_items, out);
                }
            } else {
                for elem in arr.iter().take(MAX_ARRAY_SCAN_ELEMENTS) {
                    if out.len() >= max_items {
                        break;
                    }
                    collect_all_strings(elem, rest, max_items, out);
                }
            }
        }
        _ => {}
    }
}

fn json_scalar_or_first_array_string(v: &Value) -> Option<String> {
    if let Value::Array(arr) = v {
        for elem in arr.iter().take(MAX_ARRAY_SCAN_ELEMENTS) {
            if let Some(s) = json_scalar_to_string(elem) {
                return Some(s);
            }
        }
        return None;
    }
    json_scalar_to_string(v)
}

fn json_scalar_or_first_array_string_strict(v: &Value, max_bytes: usize) -> Option<String> {
    if let Value::Array(arr) = v {
        for elem in arr.iter().take(MAX_ARRAY_SCAN_ELEMENTS) {
            if let Some(s) = json_scalar_to_string_strict(elem, max_bytes) {
                return Some(s);
            }
        }
        return None;
    }
    json_scalar_to_string_strict(v, max_bytes)
}

fn json_scalar_to_string_strict(v: &Value, max_bytes: usize) -> Option<String> {
    match v {
        Value::String(s) => {
            if s.trim().is_empty() || s.len() > max_bytes {
                None
            } else {
                Some(s.clone())
            }
        }
        Value::Number(n) => {
            let s = n.to_string();
            (s.len() <= max_bytes).then_some(s)
        }
        Value::Bool(b) => Some(if *b { "true" } else { "false" }.to_string()),
        Value::Null | Value::Array(_) | Value::Object(_) => None,
    }
}

fn json_scalar_to_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => {
            if s.trim().is_empty() {
                None
            } else {
                Some(truncate_utf8_bytes(s, MAX_EXTRACTED_VALUE_BYTES).to_string())
            }
        }
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(if *b { "true" } else { "false" }.to_string()),
        Value::Null | Value::Array(_) | Value::Object(_) => None,
    }
}

/// One entry in `subject.fields` or `object.fields`, supporting `|` fallback chains
/// (e.g. `"resources.0.name|database.name"`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct CompiledFallbackChain {
    paths: Vec<CompiledFieldPath>,
}

impl CompiledFallbackChain {
    fn parse(raw: &str) -> Result<Self, String> {
        let mut paths = Vec::new();
        for alt in raw.split('|') {
            let t = alt.trim();
            if t.is_empty() {
                return Err(format!(
                    "field fallback chain {raw:?} contains an empty alternative"
                ));
            }
            paths.push(CompiledFieldPath::parse(t)?);
        }
        if paths.is_empty() || paths.len() > MAX_FALLBACK_ALTERNATIVES_PER_FIELD {
            return Err(format!(
                "field fallback chain {raw:?} must have 1..={MAX_FALLBACK_ALTERNATIVES_PER_FIELD} alternatives"
            ));
        }
        Ok(Self { paths })
    }

    fn extract_normalized_strict_composite(
        &self,
        root: &Map<String, Value>,
        normalizer: NormalizerKind,
    ) -> Option<String> {
        for p in &self.paths {
            if let Some(raw) = p.extract_string_strict(root, MAX_RAW_COMPOSITE_COMPONENT_BYTES) {
                if let Some(norm) =
                    normalizer.apply_strict_composite(&raw, MAX_RAW_COMPOSITE_COMPONENT_BYTES)
                {
                    return Some(norm);
                }
            }
        }
        None
    }

    fn extract_normalized(
        &self,
        root: &Map<String, Value>,
        normalizer: NormalizerKind,
    ) -> Option<String> {
        for p in &self.paths {
            if let Some(raw) = p.extract_string(root) {
                if let Some(norm) = normalizer.apply(&raw) {
                    return Some(norm);
                }
            }
        }
        None
    }

    /// Extract up to `max_items` normalized, deduplicated, deterministically sorted values
    /// (scanning up to [`MAX_ARRAY_SCAN_ELEMENTS`] raw candidates before truncating so order
    /// permutations and duplicate entries never alter which objects survive). Returns
    /// `(values, was_truncated)`.
    fn extract_all_normalized(
        &self,
        root: &Map<String, Value>,
        normalizer: NormalizerKind,
        max_items: usize,
    ) -> (Vec<String>, bool) {
        let scan_cap = MAX_ARRAY_SCAN_ELEMENTS.max(max_items);
        for p in &self.paths {
            let raws = p.extract_all_strings(root, scan_cap);
            if raws.is_empty() {
                continue;
            }
            let mut deduped: BTreeSet<String> = BTreeSet::new();
            for raw in raws {
                if let Some(norm) = normalizer.apply(&raw) {
                    deduped.insert(norm);
                }
            }
            if !deduped.is_empty() {
                let truncated = deduped.len() > max_items;
                let out: Vec<String> = deduped.into_iter().take(max_items).collect();
                return (out, truncated);
            }
        }
        (Vec::new(), false)
    }

    fn extract_positive_f64(&self, root: &Map<String, Value>) -> Option<f64> {
        for p in &self.paths {
            if let Some(val) = p.extract_positive_f64(root) {
                return Some(val);
            }
        }
        None
    }
}

/// Pre-compiled bounded-cost regular expression for `match.where` (`op: regex`).
#[derive(Debug, Clone)]
struct CompiledBoundedRegex {
    pattern: String,
    regex: Arc<regex::Regex>,
}

impl PartialEq for CompiledBoundedRegex {
    fn eq(&self, other: &Self) -> bool {
        self.pattern == other.pattern
    }
}

/// Compile a bounded-cost regular expression enforcing pattern length (`<= 256` B),
/// NFA compiled size (`<= 64 KiB`), DFA cache (`<= 64 KiB`), and AST nest limit (`<= 32`).
pub fn compile_bounded_baseline_regex(
    pattern: &str,
    case_sensitive: bool,
) -> Result<regex::Regex, String> {
    if pattern.is_empty() || pattern.len() > MAX_REGEX_PATTERN_LEN {
        return Err(format!(
            "regex pattern must be 1..={MAX_REGEX_PATTERN_LEN} bytes (got {})",
            pattern.len()
        ));
    }
    regex::RegexBuilder::new(pattern)
        .size_limit(MAX_REGEX_COMPILED_SIZE_BYTES)
        .dfa_size_limit(MAX_REGEX_DFA_SIZE_BYTES)
        .nest_limit(MAX_REGEX_NEST_LIMIT)
        .case_insensitive(!case_sensitive)
        .build()
        .map_err(|e| format!("invalid or over-budget regex pattern {pattern:?}: {e}"))
}

/// Parse a strict `MAJOR.MINOR.PATCH` engine version string.
pub fn parse_engine_version(raw: &str) -> Result<(u32, u32, u32), String> {
    let trimmed = raw.trim();
    let mut parts = trimmed.split('.');
    let major_s = parts.next().unwrap_or("");
    let minor_s = parts.next().unwrap_or("");
    let patch_s = parts.next().unwrap_or("");
    if parts.next().is_some()
        || major_s.is_empty()
        || minor_s.is_empty()
        || patch_s.is_empty()
        || !major_s.bytes().all(|b| b.is_ascii_digit())
        || !minor_s.bytes().all(|b| b.is_ascii_digit())
        || !patch_s.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(format!(
            "invalid engine_min_version {raw:?}: expected 'MAJOR.MINOR.PATCH' (e.g. {BASELINE_ENGINE_VERSION_STR:?})"
        ));
    }
    let major = major_s
        .parse::<u32>()
        .map_err(|_| format!("invalid major version in engine_min_version {raw:?}"))?;
    let minor = minor_s
        .parse::<u32>()
        .map_err(|_| format!("invalid minor version in engine_min_version {raw:?}"))?;
    let patch = patch_s
        .parse::<u32>()
        .map_err(|_| format!("invalid patch version in engine_min_version {raw:?}"))?;
    Ok((major, minor, patch))
}

/// Bounded linear-time `where` predicate operator (including pre-compiled bounded regex & `OR`).
#[derive(Debug, Clone, PartialEq)]
enum CompiledWhereOp {
    Eq(String),
    Neq(String),
    In(HashSet<String>),
    NotIn(HashSet<String>),
    Prefix(String),
    Suffix(String),
    SuffixAny(Vec<String>),
    Contains(String),
    ContainsAny(Vec<String>),
    Regex(CompiledBoundedRegex),
    Gt(f64),
    Gte(f64),
    Lt(f64),
    Lte(f64),
    EqField(CompiledFieldPath),
    NeqField(CompiledFieldPath),
    Exists,
    NotExists,
    Or(Vec<CompiledWhereClause>),
}

#[derive(Debug, Clone, PartialEq)]
struct CompiledWhereClause {
    path: Option<CompiledFieldPath>,
    op: CompiledWhereOp,
    case_sensitive: bool,
    normalizer: Option<NormalizerKind>,
}

impl CompiledWhereClause {
    fn compile(
        wire: &CustomBaselineWhereClauseWire,
        depth: usize,
        total_leaf_clauses: &mut usize,
        total_regex_clauses: &mut usize,
        v2_features: &mut Vec<&'static str>,
    ) -> Result<Self, String> {
        if depth > MAX_WHERE_DEPTH {
            return Err(format!(
                "match.where/any_of exceeds maximum nesting depth of {MAX_WHERE_DEPTH}"
            ));
        }
        let op_str = wire.op.trim().to_ascii_lowercase();
        let is_or = matches!(op_str.as_str(), "or" | "any_of")
            || (op_str.is_empty() && !wire.any_of.is_empty());

        if is_or {
            if wire.any_of.is_empty() {
                return Err("where op 'or'/'any_of' requires a non-empty 'any_of' list".to_string());
            }
            if !wire.field.trim().is_empty()
                || wire.value.is_some()
                || !wire.values.is_empty()
                || wire.normalizer.is_some()
            {
                return Err(
                    "where op 'or'/'any_of' must not specify 'field', 'value', 'values', or 'normalizer'"
                        .to_string(),
                );
            }
            if !v2_features.contains(&"match.where.any_of") {
                v2_features.push("match.where.any_of");
            }
            let mut children = Vec::with_capacity(wire.any_of.len());
            for child in &wire.any_of {
                children.push(Self::compile(
                    child,
                    depth + 1,
                    total_leaf_clauses,
                    total_regex_clauses,
                    v2_features,
                )?);
            }
            return Ok(Self {
                path: None,
                op: CompiledWhereOp::Or(children),
                case_sensitive: false,
                normalizer: None,
            });
        }

        if !wire.any_of.is_empty() {
            return Err(format!(
                "where op {op_str:?} cannot combine leaf predicate with 'any_of'"
            ));
        }
        *total_leaf_clauses += 1;
        if *total_leaf_clauses > MAX_WHERE_CLAUSES {
            return Err(format!(
                "match.where/any_of exceeds maximum total of {MAX_WHERE_CLAUSES} leaf clauses"
            ));
        }

        let path = CompiledFieldPath::parse(&wire.field)?;
        let cs = wire.case_sensitive;
        let normalizer = match wire.normalizer.as_deref() {
            Some(raw_norm) => {
                if !v2_features.contains(&"match.where.normalizer") {
                    v2_features.push("match.where.normalizer");
                }
                Some(NormalizerKind::parse(Some(raw_norm))?)
            }
            None => None,
        };

        let fmt_raw_val = |v: &Value| -> Result<String, String> {
            let raw = match v {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
                _ => {
                    return Err(format!(
                        "where clause on {:?} requires scalar string/number/bool values",
                        wire.field
                    ));
                }
            };
            if raw.len() > MAX_EXTRACTED_VALUE_BYTES {
                return Err(format!(
                    "where clause value on {:?} exceeds {MAX_EXTRACTED_VALUE_BYTES} bytes",
                    wire.field
                ));
            }
            Ok(raw)
        };

        let fmt_val = |v: &Value| -> Result<String, String> {
            let raw = fmt_raw_val(v)?;
            Ok(if cs { raw } else { raw.to_ascii_lowercase() })
        };

        let single_raw_target = || -> Result<String, String> {
            match (&wire.value, wire.values.as_slice()) {
                (Some(v), []) => fmt_raw_val(v),
                (None, [v]) => fmt_raw_val(v),
                _ => Err(format!(
                    "where op {op_str:?} on {:?} requires exactly 1 scalar value",
                    wire.field
                )),
            }
        };

        let single_target = || -> Result<String, String> {
            match (&wire.value, wire.values.as_slice()) {
                (Some(v), []) => fmt_val(v),
                (None, [v]) => fmt_val(v),
                _ => Err(format!(
                    "where op {op_str:?} on {:?} requires exactly 1 scalar value",
                    wire.field
                )),
            }
        };

        let single_f64_target = || -> Result<f64, String> {
            if normalizer.is_some() {
                return Err(format!(
                    "where op {op_str:?} on {:?} does not accept 'normalizer'",
                    wire.field
                ));
            }
            let v = match (&wire.value, wire.values.as_slice()) {
                (Some(v), []) => v,
                (None, [v]) => v,
                _ => {
                    return Err(format!(
                        "where op {op_str:?} on {:?} requires exactly 1 numeric value",
                        wire.field
                    ));
                }
            };
            let parsed = match v {
                Value::Number(n) => n.as_f64(),
                Value::String(s) => s.trim().parse::<f64>().ok(),
                _ => None,
            };
            match parsed {
                Some(n) if n.is_finite() => Ok(n),
                _ => Err(format!(
                    "where op {op_str:?} on {:?} requires a finite numeric value",
                    wire.field
                )),
            }
        };

        let single_field_target = || -> Result<CompiledFieldPath, String> {
            let v = match (&wire.value, wire.values.as_slice()) {
                (Some(Value::String(s)), []) => s.as_str(),
                (None, [Value::String(s)]) => s.as_str(),
                _ => {
                    return Err(format!(
                        "where op {op_str:?} on {:?} requires a target OCSF field path string",
                        wire.field
                    ));
                }
            };
            CompiledFieldPath::parse(v)
        };

        let multi_targets_vec = || -> Result<Vec<String>, String> {
            let raw_slice: Vec<&Value> = if !wire.values.is_empty() {
                wire.values.iter().collect()
            } else if let Some(ref v) = wire.value {
                vec![v]
            } else {
                Vec::new()
            };
            if raw_slice.is_empty() || raw_slice.len() > MAX_WHERE_IN_VALUES {
                return Err(format!(
                    "where op {op_str:?} on {:?} requires 1..={MAX_WHERE_IN_VALUES} values (got {})",
                    wire.field,
                    raw_slice.len()
                ));
            }
            let mut out = Vec::with_capacity(raw_slice.len());
            for v in raw_slice {
                let s = fmt_val(v)?;
                if !s.is_empty() {
                    out.push(s);
                }
            }
            if out.is_empty() {
                return Err(format!(
                    "where op {op_str:?} on {:?} requires at least 1 non-empty value",
                    wire.field
                ));
            }
            Ok(out)
        };

        let multi_targets = || -> Result<HashSet<String>, String> {
            Ok(multi_targets_vec()?.into_iter().collect())
        };

        let op = match op_str.as_str() {
            "eq" => CompiledWhereOp::Eq(single_target()?),
            "neq" => CompiledWhereOp::Neq(single_target()?),
            "in" => CompiledWhereOp::In(multi_targets()?),
            "not_in" => CompiledWhereOp::NotIn(multi_targets()?),
            "prefix" => CompiledWhereOp::Prefix(single_target()?),
            "suffix" | "ends_with" => CompiledWhereOp::Suffix(single_target()?),
            "suffix_any" => {
                if !v2_features.contains(&"match.where.suffix_any") {
                    v2_features.push("match.where.suffix_any");
                }
                CompiledWhereOp::SuffixAny(multi_targets_vec()?)
            }
            "contains" => CompiledWhereOp::Contains(single_target()?),
            "contains_any" => CompiledWhereOp::ContainsAny(multi_targets_vec()?),
            "regex" => {
                if !v2_features.contains(&"match.where.regex") {
                    v2_features.push("match.where.regex");
                }
                *total_regex_clauses += 1;
                if *total_regex_clauses > MAX_REGEX_CLAUSES_PER_DEFINITION {
                    return Err(format!(
                        "where clause on {:?} exceeds maximum of {MAX_REGEX_CLAUSES_PER_DEFINITION} regex clauses per definition",
                        wire.field
                    ));
                }
                let pattern = single_raw_target()?;
                let compiled = compile_bounded_baseline_regex(&pattern, cs)?;
                CompiledWhereOp::Regex(CompiledBoundedRegex {
                    pattern,
                    regex: Arc::new(compiled),
                })
            }
            "gt" => CompiledWhereOp::Gt(single_f64_target()?),
            "gte" => CompiledWhereOp::Gte(single_f64_target()?),
            "lt" => CompiledWhereOp::Lt(single_f64_target()?),
            "lte" => CompiledWhereOp::Lte(single_f64_target()?),
            "eq_field" | "field_eq" => CompiledWhereOp::EqField(single_field_target()?),
            "neq_field" | "field_ne" => CompiledWhereOp::NeqField(single_field_target()?),
            "exists" => {
                if normalizer.is_some() {
                    return Err(format!(
                        "where op 'exists' on {:?} does not accept 'normalizer'",
                        wire.field
                    ));
                }
                CompiledWhereOp::Exists
            }
            "not_exists" => {
                if normalizer.is_some() {
                    return Err(format!(
                        "where op 'not_exists' on {:?} does not accept 'normalizer'",
                        wire.field
                    ));
                }
                CompiledWhereOp::NotExists
            }
            other => {
                return Err(format!(
                    "unsupported where op {other:?}; allowed: eq, neq, in, not_in, prefix, suffix, suffix_any, contains, contains_any, regex, gt, gte, lt, lte, eq_field, neq_field, exists, not_exists, or"
                ));
            }
        };

        Ok(Self {
            path: Some(path),
            op,
            case_sensitive: cs,
            normalizer,
        })
    }

    #[inline]
    fn matches(&self, root: &Map<String, Value>) -> bool {
        if let CompiledWhereOp::Or(ref children) = self.op {
            return children.iter().any(|c| c.matches(root));
        }
        let Some(ref path) = self.path else {
            return false;
        };
        match &self.op {
            CompiledWhereOp::Or(_) => unreachable!(),
            CompiledWhereOp::Exists => path.exists(root),
            CompiledWhereOp::NotExists => !path.exists(root),
            CompiledWhereOp::Eq(target) => self
                .extract_cmp(path, root)
                .is_some_and(|actual| actual == *target),
            CompiledWhereOp::Neq(target) => self
                .extract_cmp(path, root)
                .map_or(true, |actual| actual != *target),
            CompiledWhereOp::In(set) => self
                .extract_cmp(path, root)
                .is_some_and(|actual| set.contains(&actual)),
            CompiledWhereOp::NotIn(set) => self
                .extract_cmp(path, root)
                .map_or(true, |actual| !set.contains(&actual)),
            CompiledWhereOp::Prefix(pfx) => self
                .extract_cmp(path, root)
                .is_some_and(|actual| actual.starts_with(pfx.as_str())),
            CompiledWhereOp::Suffix(sfx) => self
                .extract_cmp(path, root)
                .is_some_and(|actual| actual.ends_with(sfx.as_str())),
            CompiledWhereOp::SuffixAny(sfxs) => self
                .extract_cmp(path, root)
                .is_some_and(|actual| sfxs.iter().any(|s| actual.ends_with(s.as_str()))),
            CompiledWhereOp::Contains(needle) => self
                .extract_cmp(path, root)
                .is_some_and(|actual| actual.contains(needle.as_str())),
            CompiledWhereOp::ContainsAny(needles) => self
                .extract_cmp(path, root)
                .is_some_and(|actual| needles.iter().any(|n| actual.contains(n.as_str()))),
            CompiledWhereOp::Regex(rx) => self
                .extract_regex_input(path, root)
                .is_some_and(|actual| rx.regex.is_match(&actual)),
            CompiledWhereOp::Gt(rhs) => path
                .extract_finite_f64(root)
                .is_some_and(|lhs| lhs > *rhs),
            CompiledWhereOp::Gte(rhs) => path
                .extract_finite_f64(root)
                .is_some_and(|lhs| lhs >= *rhs),
            CompiledWhereOp::Lt(rhs) => path
                .extract_finite_f64(root)
                .is_some_and(|lhs| lhs < *rhs),
            CompiledWhereOp::Lte(rhs) => path
                .extract_finite_f64(root)
                .is_some_and(|lhs| lhs <= *rhs),
            CompiledWhereOp::EqField(rhs_path) => {
                let lhs = self.extract_cmp_many(path, root);
                let rhs = self.extract_cmp_many(rhs_path, root);
                !lhs.is_empty()
                    && !rhs.is_empty()
                    && lhs.iter().any(|l| rhs.iter().any(|r| l == r))
            }
            CompiledWhereOp::NeqField(rhs_path) => {
                let lhs = self.extract_cmp_many(path, root);
                let rhs = self.extract_cmp_many(rhs_path, root);
                !lhs.is_empty()
                    && !rhs.is_empty()
                    && lhs.iter().any(|l| rhs.iter().any(|r| l != r))
            }
        }
    }

    #[inline]
    fn extract_regex_input(
        &self,
        path: &CompiledFieldPath,
        root: &Map<String, Value>,
    ) -> Option<String> {
        let raw = path.extract_string(root)?;
        match self.normalizer {
            Some(norm) => norm.apply(&raw),
            None => Some(raw),
        }
    }

    #[inline]
    fn extract_cmp(&self, path: &CompiledFieldPath, root: &Map<String, Value>) -> Option<String> {
        let raw = path.extract_string(root)?;
        let s = match self.normalizer {
            Some(norm) => norm.apply(&raw)?,
            None => raw,
        };
        if self.case_sensitive {
            Some(s)
        } else {
            Some(s.to_ascii_lowercase())
        }
    }

    #[inline]
    fn extract_cmp_many(&self, path: &CompiledFieldPath, root: &Map<String, Value>) -> Vec<String> {
        let raw = path.extract_all_strings(root, MAX_OBJECT_FAN_OUT_CAP);
        raw.into_iter()
            .filter_map(|s| {
                let normalized = match self.normalizer {
                    Some(norm) => norm.apply(&s)?,
                    None => s,
                };
                Some(if self.case_sensitive {
                    normalized
                } else {
                    normalized.to_ascii_lowercase()
                })
            })
            .collect()
    }
}

/// Compiled subject extraction strategy (v1 fallback list OR Engine v2 composite key).
#[derive(Debug, Clone, PartialEq, Eq)]
enum CompiledSubjectExtractor {
    Fallback {
        chains: Vec<CompiledFallbackChain>,
        normalizer: NormalizerKind,
        display_label: String,
    },
    Composite {
        chains: Vec<CompiledFallbackChain>,
        normalizers: Vec<NormalizerKind>,
        separator: String,
        display_label: String,
    },
}

/// Encode a composite subject tuple into a collision-free, canonical length-prefixed identity
/// representation (`c<N>:<len0>:<part0>|<len1>:<part1>...`), capped at [`MAX_EXTRACTED_VALUE_BYTES`].
///
/// - Distinct tuples containing any separator characters (e.g. `("a+b", "c")` vs `("a", "b+c")`,
///   or `("a|b", "c")` vs `("a", "b|c")`) NEVER collapse to the same identity.
/// - When the lossless length-prefixed framing exceeds 512 bytes (e.g. a 500-byte first component),
///   a full 128-bit xxh3 digest over the complete un-truncated length-prefixed tuple is prepended
///   (`c<N>h:<32-hex-digest>:<truncated-preview>`) so later components can NEVER be truncated away!
pub fn encode_composite_subject_identity(parts: &[String]) -> String {
    let mut framed = format!("c{}:", parts.len());
    for (idx, part) in parts.iter().enumerate() {
        if idx > 0 {
            framed.push('|');
        }
        framed.push_str(&format!("{}:{part}", part.len()));
    }
    if framed.len() <= MAX_EXTRACTED_VALUE_BYTES {
        return framed;
    }
    let lo = xxhash_rust::xxh3::xxh3_64_with_seed(framed.as_bytes(), 0x6147_c05b_0001_u64);
    let hi = xxhash_rust::xxh3::xxh3_64_with_seed(framed.as_bytes(), 0x6147_c05b_0002_u64);
    let prefix = format!("c{}h:{hi:016x}{lo:016x}:", parts.len());
    let rem = MAX_EXTRACTED_VALUE_BYTES.saturating_sub(prefix.len());
    let preview = truncate_utf8_bytes(&framed, rem);
    format!("{prefix}{preview}")
}

/// Format a human-readable display label for a composite subject tuple (truncated independently of
/// the collision-free canonical identity key).
pub fn format_composite_subject_display(parts: &[String], separator: &str) -> String {
    let joined = parts.join(separator);
    truncate_utf8_bytes(&joined, MAX_EXTRACTED_VALUE_BYTES).to_string()
}

impl CompiledSubjectExtractor {
    fn display_label(&self) -> &str {
        match self {
            Self::Fallback { display_label, .. } | Self::Composite { display_label, .. } => {
                display_label
            }
        }
    }

    /// Returns `(canonical_identity, optional_display_label)`.
    fn extract(&self, root: &Map<String, Value>) -> Option<(String, Option<String>)> {
        match self {
            Self::Fallback {
                chains, normalizer, ..
            } => {
                for chain in chains {
                    if let Some(s) = chain.extract_normalized(root, *normalizer) {
                        return Some((s, None));
                    }
                }
                None
            }
            Self::Composite {
                chains,
                normalizers,
                separator,
                ..
            } => {
                let mut parts = Vec::with_capacity(chains.len());
                for (chain, &norm) in chains.iter().zip(normalizers.iter()) {
                    let val = chain.extract_normalized_strict_composite(root, norm)?;
                    let trimmed = val.trim();
                    if trimmed.is_empty() || is_placeholder_value(&trimmed.to_ascii_lowercase()) {
                        return None;
                    }
                    parts.push(val);
                }
                let identity = encode_composite_subject_identity(&parts);
                let display = format_composite_subject_display(&parts, separator);
                (!identity.is_empty()).then_some((identity, Some(display)))
            }
        }
    }
}

/// Compiled object extraction strategy.
#[derive(Debug, Clone, PartialEq, Eq)]
enum CompiledObjectExtractor {
    Constant(String),
    Fallback {
        chains: Vec<CompiledFallbackChain>,
        normalizer: NormalizerKind,
        fan_out: bool,
        max_fan_out: usize,
    },
    Join {
        chains: Vec<CompiledFallbackChain>,
        separator: String,
        normalizer: NormalizerKind,
        fan_out: bool,
        max_fan_out: usize,
    },
}

impl CompiledObjectExtractor {
    fn extract(&self, root: &Map<String, Value>) -> Option<String> {
        match self {
            Self::Constant(s) => Some(s.clone()),
            Self::Fallback {
                chains, normalizer, ..
            } => {
                for chain in chains {
                    if let Some(val) = chain.extract_normalized(root, *normalizer) {
                        return Some(val);
                    }
                }
                None
            }
            Self::Join {
                chains,
                separator,
                normalizer,
                ..
            } => {
                let mut parts = Vec::with_capacity(chains.len());
                for chain in chains {
                    let val = chain.extract_normalized(root, *normalizer)?;
                    if val.is_empty() {
                        return None;
                    }
                    parts.push(val);
                }
                let joined = parts.join(separator);
                let capped = truncate_utf8_bytes(&joined, MAX_EXTRACTED_VALUE_BYTES);
                if capped.is_empty() {
                    None
                } else {
                    Some(capped.to_string())
                }
            }
        }
    }

    /// Extract one or more object values (supporting `fan_out: true`), returning
    /// `(values, fan_out_was_truncated)` where fanned-out values are deduplicated and
    /// sorted deterministically BEFORE truncating to `max_fan_out` (default 16, ceiling 64).
    fn extract_many(&self, root: &Map<String, Value>) -> (Vec<String>, bool) {
        match self {
            Self::Constant(s) => (vec![s.clone()], false),
            Self::Fallback {
                chains,
                normalizer,
                fan_out,
                max_fan_out,
            } => {
                if !*fan_out {
                    return (self.extract(root).into_iter().collect(), false);
                }
                for chain in chains {
                    let (vals, truncated) =
                        chain.extract_all_normalized(root, *normalizer, *max_fan_out);
                    if !vals.is_empty() {
                        return (vals, truncated);
                    }
                }
                (Vec::new(), false)
            }
            Self::Join {
                chains,
                separator,
                normalizer,
                fan_out,
                max_fan_out,
            } => {
                if !*fan_out {
                    return (self.extract(root).into_iter().collect(), false);
                }
                let mut per_chain: Vec<Vec<String>> = Vec::with_capacity(chains.len());
                let mut any_chain_truncated = false;
                for chain in chains {
                    let (vals, chain_trunc) = chain.extract_all_normalized(
                        root,
                        *normalizer,
                        MAX_ARRAY_SCAN_ELEMENTS,
                    );
                    if vals.is_empty() {
                        return (Vec::new(), false);
                    }
                    any_chain_truncated |= chain_trunc;
                    per_chain.push(vals);
                }
                let max_len = per_chain
                    .iter()
                    .map(Vec::len)
                    .max()
                    .unwrap_or(0)
                    .min(MAX_ARRAY_SCAN_ELEMENTS);
                let mut deduped: BTreeSet<String> = BTreeSet::new();
                for i in 0..max_len {
                    let mut parts = Vec::with_capacity(per_chain.len());
                    for vals in &per_chain {
                        let pick = vals.get(i).unwrap_or(&vals[0]);
                        parts.push(pick.as_str());
                    }
                    let joined = parts.join(separator);
                    let capped = truncate_utf8_bytes(&joined, MAX_EXTRACTED_VALUE_BYTES);
                    if !capped.is_empty() {
                        deduped.insert(capped.to_string());
                    }
                }
                let truncated = any_chain_truncated || deduped.len() > *max_fan_out;
                let out: Vec<String> = deduped.into_iter().take(*max_fan_out).collect();
                (out, truncated)
            }
        }
    }
}

// =============================================================================
// 3. Compiled Immutable Definitions Snapshot (`ArcSwap` Ready)
// =============================================================================

/// Resolved built-in relation override for one `(tenant, relation)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuiltinRelationOverrideState {
    pub enabled: bool,
    pub shadow: Option<bool>,
}

/// Extracted observation emitted by a single matching custom baseline definition.
#[derive(Debug, Clone, PartialEq)]
pub struct CustomExtractedObservation {
    pub subject: String,
    /// Human-readable composite subject display label (separate from the collision-free
    /// length-prefixed canonical identity in `subject`).
    pub subject_display: Option<String>,
    pub object: String,
    pub metric_value: Option<f64>,
    pub ratio_delta: Option<(f64, f64)>,
}

#[derive(Debug, Clone)]
enum CompiledRatioExtractor {
    PredicateCounters {
        numerator_where: Vec<CompiledWhereClause>,
        denominator_where: Vec<CompiledWhereClause>,
    },
    NumericFields {
        numerator_chain: CompiledFallbackChain,
        denominator_chain: CompiledFallbackChain,
    },
}

impl CompiledRatioExtractor {
    fn extract(&self, root: &Map<String, Value>) -> Option<(f64, f64)> {
        match self {
            Self::PredicateCounters {
                numerator_where,
                denominator_where,
            } => {
                let num = if numerator_where.iter().all(|c| c.matches(root)) {
                    1.0
                } else {
                    0.0
                };
                let den = if denominator_where.is_empty() {
                    1.0
                } else if denominator_where.iter().all(|c| c.matches(root)) {
                    1.0
                } else {
                    0.0
                };
                if num > 0.0 || den > 0.0 {
                    Some((num, den))
                } else {
                    None
                }
            }
            Self::NumericFields {
                numerator_chain,
                denominator_chain,
            } => {
                let num = numerator_chain.extract_positive_f64(root).unwrap_or(0.0);
                let den = denominator_chain.extract_positive_f64(root).unwrap_or(0.0);
                if num > 0.0 || den > 0.0 {
                    Some((num, den))
                } else {
                    None
                }
            }
        }
    }
}

/// Immutable compiled custom dynamic baseline definition.
#[derive(Debug, Clone)]
pub struct CompiledCustomBaselineDef {
    pub slug: String,
    pub version: u32,
    pub schema_version: u32,
    pub name: String,
    pub family: String,
    pub mode: CustomBaselineMode,
    pub privileged: bool,
    pub enabled: bool,
    pub shadow: bool,
    pub class_uids: Vec<u32>,
    source_types: Option<HashSet<String>>,
    where_clauses: Vec<CompiledWhereClause>,
    any_of_clauses: Vec<CompiledWhereClause>,
    subject_extractor: CompiledSubjectExtractor,
    object_extractor: CompiledObjectExtractor,
    metric_chain: Option<CompiledFallbackChain>,
    ratio_extractor: Option<CompiledRatioExtractor>,
    pub ratio_meta: Option<CustomRatioScoringMeta>,
    pub thresholds: CustomBaselineThresholdsWire,
    pub max_edges_per_tenant: usize,
    fan_out_truncated: Arc<AtomicU64>,
}

impl CompiledCustomBaselineDef {
    /// Human-readable display label for the subject extractor (e.g. `"actor.user.name + app.name"`).
    pub fn subject_display_label(&self) -> &str {
        self.subject_extractor.display_label()
    }

    /// Number of events evaluated by this definition whose `fan_out` object list exceeded
    /// its configured fan-out cap and was deterministically sorted & truncated.
    pub fn fan_out_truncated_count(&self) -> u64 {
        self.fan_out_truncated.load(Ordering::Relaxed)
    }
    /// Evaluate `source_types`, `where`/`any_of` clauses, `subject`, `object`, and (for `volume`) `metric`
    /// in one linear pass over `root`, returning the first extracted observation.
    pub fn evaluate(
        &self,
        source_name_lower: &str,
        root: &Map<String, Value>,
    ) -> Option<CustomExtractedObservation> {
        self.evaluate_many(source_name_lower, root)
            .into_iter()
            .next()
    }

    /// Evaluate `source_types`, `where`/`any_of` clauses, `subject`, `object` (supporting `fan_out: true`
    /// capped at `max_fan_out`, ceiling [`MAX_OBJECT_FAN_OUT_CAP`]), and (for `volume`) `metric`.
    pub fn evaluate_many(
        &self,
        source_name_lower: &str,
        root: &Map<String, Value>,
    ) -> Vec<CustomExtractedObservation> {
        if !self.enabled {
            return Vec::new();
        }
        if let Some(ref allowed_sources) = self.source_types {
            if !allowed_sources.contains(source_name_lower) {
                return Vec::new();
            }
        }
        for clause in &self.where_clauses {
            if !clause.matches(root) {
                return Vec::new();
            }
        }
        if !self.any_of_clauses.is_empty() && !self.any_of_clauses.iter().any(|c| c.matches(root)) {
            return Vec::new();
        }
        let Some((subject, subject_display)) = self.subject_extractor.extract(root) else {
            return Vec::new();
        };
        // P1-9: Ratio mode is strictly subject-scoped and ALWAYS aggregates at most ONCE per event
        // (never multiplied across fanned-out object arrays).
        if self.mode == CustomBaselineMode::Ratio {
            let Some(ext) = self.ratio_extractor.as_ref() else {
                return Vec::new();
            };
            let Some(pair) = ext.extract(root) else {
                return Vec::new();
            };
            let object = self
                .object_extractor
                .extract(root)
                .unwrap_or_else(|| "*".to_string());
            return vec![CustomExtractedObservation {
                subject,
                subject_display,
                object,
                metric_value: None,
                ratio_delta: Some(pair),
            }];
        }
        let (objects, fan_out_truncated) = self.object_extractor.extract_many(root);
        if objects.is_empty() {
            return Vec::new();
        }
        if fan_out_truncated {
            self.fan_out_truncated.fetch_add(1, Ordering::Relaxed);
            FAN_OUT_TRUNCATED_TOTAL.fetch_add(1, Ordering::Relaxed);
        }
        let metric_value = match self.mode {
            CustomBaselineMode::Volume => {
                let Some(chain) = self.metric_chain.as_ref() else {
                    return Vec::new();
                };
                let Some(v) = chain.extract_positive_f64(root) else {
                    return Vec::new();
                };
                Some(v)
            }
            _ => None,
        };
        objects
            .into_iter()
            .map(|object| CustomExtractedObservation {
                subject: subject.clone(),
                subject_display: subject_display.clone(),
                object,
                metric_value,
                ratio_delta: None,
            })
            .collect()
    }

    pub fn scoring_meta(&self) -> CustomDefScoringMeta {
        CustomDefScoringMeta {
            slug: self.slug.clone(),
            version: self.version,
            family: self.family.clone(),
            mode: self.mode,
            privileged: self.privileged,
            shadow: self.shadow,
            thresholds: self.thresholds.clone(),
            max_edges_per_tenant: self.max_edges_per_tenant,
            ratio: self.ratio_meta,
        }
    }
}

/// Pre-indexed custom definitions for a single tenant.
#[derive(Debug, Clone, Default)]
pub struct CompiledTenantDefinitions {
    definitions: Vec<CompiledCustomBaselineDef>,
    /// Active (`enabled == true`) definition indices keyed by `class_uid` for ~5 ns hot-path dispatch.
    by_class_uid: HashMap<u32, Vec<usize>>,
    /// All definitions (enabled + disabled) keyed by `(slug, version)` for reducer lookup.
    by_slug_ver: HashMap<(String, u32), usize>,
    /// Lowercased / canonicalized Tier-0 crown-jewel subjects exempt from adaptive throttling.
    tier0_subjects: HashSet<String>,
}

impl CompiledTenantDefinitions {
    #[inline]
    pub fn defs_for_class(&self, class_uid: u32) -> Option<&[usize]> {
        self.by_class_uid.get(&class_uid).map(Vec::as_slice)
    }

    #[inline]
    pub fn get(&self, idx: usize) -> Option<&CompiledCustomBaselineDef> {
        self.definitions.get(idx)
    }

    #[inline]
    pub fn lookup(&self, slug: &str, version: u32) -> Option<&CompiledCustomBaselineDef> {
        self.by_slug_ver
            .get(&(slug.to_string(), version))
            .and_then(|&idx| self.definitions.get(idx))
    }
}

/// Immutable compiled baseline definitions snapshot shared via `Arc<ArcSwap<CompiledBaselineDefinitions>>`.
#[derive(Debug, Clone, Default)]
pub struct CompiledBaselineDefinitions {
    payload: SpoolBaselineDefinitionsPayload,
    revision: u64,
    loaded: bool,
    builtin_overrides: HashMap<(String, u8), BuiltinRelationOverrideState>,
    tenants: HashMap<String, CompiledTenantDefinitions>,
    active_definition_count: usize,
}

impl CompiledBaselineDefinitions {
    pub fn empty() -> Self {
        Self::default()
    }

    /// Strictly validate and compile a [`SpoolBaselineDefinitionsPayload`].
    /// Returns `Err(BaselineDefinitionsValidationError)` (HTTP 400) if ANY override or definition
    /// violates validation rules, leaving existing live state untouched.
    pub fn compile(
        payload: SpoolBaselineDefinitionsPayload,
    ) -> Result<(Self, BaselineDefinitionsSyncResponse), BaselineDefinitionsValidationError> {
        Self::compile_inner(payload, false)
    }

    /// Leniently validate and compile a [`SpoolBaselineDefinitionsPayload`] (used by PostgreSQL
    /// control-plane hydration and rolling-upgrade disk reload): invalid or unknown-future
    /// individual overrides/definitions are skipped with `tracing::warn!` and reported in
    /// `response.rejected_definitions`, while all remaining valid overrides/definitions compile
    /// and install cleanly.
    pub fn compile_lenient(
        payload: SpoolBaselineDefinitionsPayload,
    ) -> (Self, BaselineDefinitionsSyncResponse) {
        Self::compile_inner(payload, true)
            .expect("lenient baseline definitions compile never fails")
    }

    /// Leniently parse and compile a raw JSON snapshot from `nanostore_control_state`, isolating
    /// per-definition JSON schema mismatches (such as an unknown future `CustomBaselineMode` during
    /// a rolling upgrade) instead of failing the entire tenant/cluster snapshot.
    pub fn compile_lenient_from_json_value(
        value: Value,
    ) -> Result<(Self, BaselineDefinitionsSyncResponse), String> {
        let Some(root) = value.as_object() else {
            return Err("baseline_definitions payload must be a JSON object".to_string());
        };
        let revision = root.get("revision").and_then(Value::as_u64).unwrap_or(0);
        let mut pre_rejected: Vec<RejectedBaselineDefinition> = Vec::new();
        let mut parsed_tenants: Vec<TenantBaselineDefinitionsPayload> = Vec::new();
        if let Some(tenants_val) = root.get("tenants") {
            let Some(tenants_arr) = tenants_val.as_array() else {
                return Err("baseline_definitions.tenants must be a JSON array".to_string());
            };
            for t_val in tenants_arr {
                let Some(t_obj) = t_val.as_object() else {
                    pre_rejected.push(RejectedBaselineDefinition {
                        tenant_id: String::new(),
                        slug: String::new(),
                        reason: "tenant entry is not a JSON object".to_string(),
                    });
                    continue;
                };
                let tenant_id = t_obj
                    .get("tenant_id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let mut builtin_overrides = Vec::new();
                if let Some(ov_arr) = t_obj.get("builtin_overrides").and_then(Value::as_array) {
                    for ov_val in ov_arr {
                        match serde_json::from_value::<BuiltinRelationOverride>(ov_val.clone()) {
                            Ok(ov) => builtin_overrides.push(ov),
                            Err(err) => {
                                let rel = ov_val
                                    .get("relation")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_string();
                                tracing::warn!(
                                    tenant_id = %tenant_id,
                                    relation = %rel,
                                    error = %err,
                                    "skipping incompatible builtin_override during lenient baseline hydration"
                                );
                                pre_rejected.push(RejectedBaselineDefinition {
                                    tenant_id: normalize_tenant_id(&tenant_id),
                                    slug: rel,
                                    reason: format!("incompatible builtin_override JSON: {err}"),
                                });
                            }
                        }
                    }
                }
                let mut definitions = Vec::new();
                if let Some(defs_arr) = t_obj.get("definitions").and_then(Value::as_array) {
                    for def_val in defs_arr {
                        match serde_json::from_value::<CustomBaselineDefinitionWire>(def_val.clone())
                        {
                            Ok(def) => definitions.push(def),
                            Err(err) => {
                                let slug = def_val
                                    .get("slug")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_string();
                                tracing::warn!(
                                    tenant_id = %tenant_id,
                                    slug = %slug,
                                    error = %err,
                                    "skipping incompatible/future baseline definition during lenient hydration"
                                );
                                pre_rejected.push(RejectedBaselineDefinition {
                                    tenant_id: normalize_tenant_id(&tenant_id),
                                    slug,
                                    reason: format!("incompatible definition JSON: {err}"),
                                });
                            }
                        }
                    }
                }
                let mut tier0_subjects = Vec::new();
                if let Some(t0_arr) = t_obj.get("tier0_subjects").and_then(Value::as_array) {
                    for s_val in t0_arr.iter().take(MAX_TIER0_SUBJECTS_PER_TENANT) {
                        if let Some(s) = s_val.as_str() {
                            let trimmed = s.trim();
                            if !trimmed.is_empty() {
                                tier0_subjects.push(trimmed.to_string());
                            }
                        }
                    }
                }
                parsed_tenants.push(TenantBaselineDefinitionsPayload {
                    tenant_id,
                    builtin_overrides,
                    definitions,
                    tier0_subjects,
                });
            }
        }
        let (compiled, mut report) = Self::compile_lenient(SpoolBaselineDefinitionsPayload {
            revision,
            tenants: parsed_tenants,
        });
        if !pre_rejected.is_empty() {
            pre_rejected.append(&mut report.rejected_definitions);
            report.rejected_definitions = pre_rejected;
        }
        Ok((compiled, report))
    }

    fn compile_inner(
        payload: SpoolBaselineDefinitionsPayload,
        lenient: bool,
    ) -> Result<(Self, BaselineDefinitionsSyncResponse), BaselineDefinitionsValidationError> {
        let mut builtin_overrides: HashMap<(String, u8), BuiltinRelationOverrideState> =
            HashMap::new();
        let mut tenants: HashMap<String, CompiledTenantDefinitions> = HashMap::new();
        let mut seen_slugs_per_tenant: HashMap<String, HashSet<String>> = HashMap::new();
        let mut active_per_tenant: HashMap<String, usize> = HashMap::new();
        let mut total_per_tenant: HashMap<String, usize> = HashMap::new();
        let mut rejected: Vec<RejectedBaselineDefinition> = Vec::new();
        let mut total_active_defs = 0usize;

        for t_payload in &payload.tenants {
            let norm_tenant = normalize_tenant_id(&t_payload.tenant_id);
            if norm_tenant.len() > 128
                || norm_tenant.bytes().any(|b| b.is_ascii_control())
            {
                rejected.push(RejectedBaselineDefinition {
                    tenant_id: t_payload.tenant_id.clone(),
                    slug: String::new(),
                    reason: "invalid tenant_id (must be <= 128 non-control chars)".to_string(),
                });
                continue;
            }

            // 1. Validate & compile built-in overrides.
            for ov in &t_payload.builtin_overrides {
                match resolve_builtin_relation(&ov.relation) {
                    Some(rel) => {
                        builtin_overrides.insert(
                            (norm_tenant.clone(), rel as u8),
                            BuiltinRelationOverrideState {
                                enabled: ov.enabled,
                                shadow: ov.shadow,
                            },
                        );
                    }
                    None => {
                        rejected.push(RejectedBaselineDefinition {
                            tenant_id: norm_tenant.clone(),
                            slug: ov.relation.clone(),
                            reason: format!("unknown or non-builtin relation {:?}", ov.relation),
                        });
                    }
                }
            }

            // 2. Validate & compile custom definitions + Tier-0 exempt subjects.
            let seen_slugs = seen_slugs_per_tenant
                .entry(norm_tenant.clone())
                .or_default();
            let tenant_compiled = tenants.entry(norm_tenant.clone()).or_default();
            for raw_t0 in t_payload
                .tier0_subjects
                .iter()
                .take(MAX_TIER0_SUBJECTS_PER_TENANT)
            {
                let trimmed = raw_t0.trim();
                if trimmed.is_empty() || trimmed.len() > MAX_EXTRACTED_VALUE_BYTES {
                    continue;
                }
                tenant_compiled
                    .tier0_subjects
                    .insert(trimmed.to_ascii_lowercase());
                if let Some(canon) = canonical_subject(trimmed) {
                    tenant_compiled.tier0_subjects.insert(canon);
                }
            }

            for def_wire in &t_payload.definitions {
                let total_cnt = total_per_tenant.entry(norm_tenant.clone()).or_insert(0);
                *total_cnt += 1;
                if *total_cnt > MAX_TOTAL_DEFINITIONS_PER_TENANT {
                    rejected.push(RejectedBaselineDefinition {
                        tenant_id: norm_tenant.clone(),
                        slug: def_wire.slug.clone(),
                        reason: format!(
                            "tenant exceeds maximum total definitions ({MAX_TOTAL_DEFINITIONS_PER_TENANT})"
                        ),
                    });
                    continue;
                }

                match compile_single_definition(def_wire) {
                    Ok(compiled) => {
                        if !seen_slugs.insert(compiled.slug.clone()) {
                            rejected.push(RejectedBaselineDefinition {
                                tenant_id: norm_tenant.clone(),
                                slug: compiled.slug.clone(),
                                reason: format!(
                                    "duplicate custom baseline slug {:?} for tenant {:?}",
                                    compiled.slug, norm_tenant
                                ),
                            });
                            continue;
                        }
                        if compiled.enabled {
                            let active_cnt =
                                active_per_tenant.entry(norm_tenant.clone()).or_insert(0);
                            *active_cnt += 1;
                            if *active_cnt > MAX_ACTIVE_DEFINITIONS_PER_TENANT {
                                rejected.push(RejectedBaselineDefinition {
                                    tenant_id: norm_tenant.clone(),
                                    slug: compiled.slug.clone(),
                                    reason: format!(
                                        "tenant exceeds cap of {MAX_ACTIVE_DEFINITIONS_PER_TENANT} active definitions"
                                    ),
                                });
                                continue;
                            }
                            total_active_defs += 1;
                        }

                        let idx = tenant_compiled.definitions.len();
                        if compiled.enabled {
                            for &cuid in &compiled.class_uids {
                                tenant_compiled
                                    .by_class_uid
                                    .entry(cuid)
                                    .or_default()
                                    .push(idx);
                            }
                        }
                        tenant_compiled
                            .by_slug_ver
                            .insert((compiled.slug.clone(), compiled.version), idx);
                        tenant_compiled.definitions.push(compiled);
                    }
                    Err(reason) => {
                        rejected.push(RejectedBaselineDefinition {
                            tenant_id: norm_tenant.clone(),
                            slug: def_wire.slug.clone(),
                            reason,
                        });
                    }
                }
            }
        }

        if !rejected.is_empty() {
            if !lenient {
                let summary = rejected
                    .iter()
                    .take(3)
                    .map(|r| {
                        if r.slug.is_empty() {
                            format!("[{}] {}", r.tenant_id, r.reason)
                        } else {
                            format!("[{}/{}] {}", r.tenant_id, r.slug, r.reason)
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("; ");
                return Err(BaselineDefinitionsValidationError {
                    message: summary,
                    rejected,
                });
            }
            for r in rejected.iter().take(10) {
                tracing::warn!(
                    tenant_id = %r.tenant_id,
                    slug = %r.slug,
                    reason = %r.reason,
                    "skipping invalid baseline definition/override during lenient compilation"
                );
            }
            if rejected.len() > 10 {
                tracing::warn!(
                    skipped_additional = rejected.len() - 10,
                    "skipped additional invalid baseline definitions/overrides during lenient compilation"
                );
            }
        }

        let response = BaselineDefinitionsSyncResponse {
            revision: payload.revision,
            tenants: tenants.len(),
            builtin_overrides: builtin_overrides.len(),
            active_definitions: total_active_defs,
            rejected_definitions: rejected,
            stale_ignored: false,
        };
        let revision = payload.revision;
        Ok((
            Self {
                payload,
                revision,
                loaded: true,
                builtin_overrides,
                tenants,
                active_definition_count: total_active_defs,
            },
            response,
        ))
    }

    pub fn payload(&self) -> &SpoolBaselineDefinitionsPayload {
        &self.payload
    }

    #[inline]
    pub fn revision(&self) -> u64 {
        self.revision
    }

    #[inline]
    pub fn tenant_count(&self) -> usize {
        self.tenants.len()
    }

    /// True once any validated payload has been explicitly installed via [`Self::compile`].
    #[inline]
    pub fn is_loaded(&self) -> bool {
        self.loaded
    }

    /// True when no definitions or built-in overrides are installed and nothing has been loaded.
    #[inline]
    pub fn is_empty(&self) -> bool {
        !self.loaded
            && self.revision == 0
            && self.builtin_overrides.is_empty()
            && self.tenants.values().all(|t| t.definitions.is_empty())
    }

    #[inline]
    pub fn active_definition_count(&self) -> usize {
        self.active_definition_count
    }

    #[inline]
    pub fn builtin_override_count(&self) -> usize {
        self.builtin_overrides.len()
    }

    /// Fast hot-path check: returns `false` ONLY when a built-in relation is explicitly disabled
    /// for `tenant_id` (or wildcard `"*"`).
    #[inline]
    pub fn is_builtin_enabled(&self, tenant_id: &str, rel: BehaviorRelation) -> bool {
        if self.builtin_overrides.is_empty() || rel.is_custom() {
            return true;
        }
        let norm_t = normalize_tenant_id(tenant_id);
        if let Some(ov) = self.builtin_overrides.get(&(norm_t, rel as u8)) {
            return ov.enabled;
        }
        if let Some(ov) = self.builtin_overrides.get(&("*".to_string(), rel as u8)) {
            return ov.enabled;
        }
        true
    }

    /// Fast reducer check: returns `Some(shadow)` when a built-in relation has an explicit shadow
    /// override for `tenant_id` (or wildcard `"*"`). Missing/`None` means "no operator override".
    #[inline]
    pub fn builtin_shadow_override(&self, tenant_id: &str, rel: BehaviorRelation) -> Option<bool> {
        if self.builtin_overrides.is_empty() || rel.is_custom() {
            return None;
        }
        let norm_t = normalize_tenant_id(tenant_id);
        if let Some(ov) = self.builtin_overrides.get(&(norm_t, rel as u8)) {
            if ov.shadow.is_some() {
                return ov.shadow;
            }
        }
        if let Some(ov) = self.builtin_overrides.get(&("*".to_string(), rel as u8)) {
            return ov.shadow;
        }
        None
    }

    /// Fast hot-path lookup returning the tenant's compiled definitions table + the pre-indexed
    /// slice of active definition indices matching `class_uid`.
    /// Returns `None` in ~5 ns with ZERO JSON traversal when no custom definition matches.
    #[inline]
    pub fn matching_defs_for_class(
        &self,
        tenant_id: &str,
        class_uid: u32,
    ) -> Option<(&CompiledTenantDefinitions, &[usize])> {
        if self.active_definition_count == 0 {
            return None;
        }
        let norm_t = normalize_tenant_id(tenant_id);
        let tenant_defs = self.tenants.get(&norm_t)?;
        let indices = tenant_defs.defs_for_class(class_uid)?;
        (!indices.is_empty()).then_some((tenant_defs, indices))
    }

    /// Look up a compiled custom definition (enabled or disabled) by `(tenant_id, slug, version)`.
    #[inline]
    pub fn lookup_definition(
        &self,
        tenant_id: &str,
        slug: &str,
        version: u32,
    ) -> Option<&CompiledCustomBaselineDef> {
        let norm_t = normalize_tenant_id(tenant_id);
        self.tenants
            .get(&norm_t)
            .and_then(|t| t.lookup(slug, version))
    }

    /// True when `subject` is listed in the tenant's (or wildcard `"*"`) `tier0_subjects`,
    /// exempting it from the adaptive built-in noisy-entity throttle.
    #[inline]
    pub fn is_tier0_subject(&self, tenant_id: &str, subject: &str) -> bool {
        if self.tenants.is_empty() || subject.is_empty() {
            return false;
        }
        let norm_s = subject.trim().to_ascii_lowercase();
        let norm_t = normalize_tenant_id(tenant_id);
        if self
            .tenants
            .get(&norm_t)
            .is_some_and(|t| t.tier0_subjects.contains(&norm_s))
        {
            return true;
        }
        self.tenants
            .get("*")
            .is_some_and(|t| t.tier0_subjects.contains(&norm_s))
    }
}

// =============================================================================
// 4. Custom Subject Namespacing Helpers (Isolated Warmup & GDPR Art. 17 Scrub)
// =============================================================================

/// Build the ledger-internal namespaced subject key `{slug}::v{version}::{subject}` so every
/// custom definition and version starts with an isolated `active_days = 0` warmup window.
#[inline]
pub fn format_custom_subject_namespace(slug: &str, version: u32, subject: &str) -> String {
    format!("{slug}::v{version}::{subject}")
}

/// Parse a ledger-internal namespaced custom subject `{slug}::v{version}::{subject}`.
/// Unambiguous even when `subject` contains `::` (IPv6 addresses, AWS ARNs, etc.) because
/// `slug` is validated strictly as `[a-z0-9_-]+`.
pub fn parse_custom_subject_namespace(ns: &str) -> Option<(&str, u32, &str)> {
    let (slug, rest) = ns.split_once("::v")?;
    if !is_valid_slug(slug) {
        return None;
    }
    let (ver_str, raw_subject) = rest.split_once("::")?;
    if ver_str.is_empty() || raw_subject.is_empty() {
        return None;
    }
    let version = ver_str.parse::<u32>().ok()?;
    if version == 0 {
        return None;
    }
    Some((slug, version, raw_subject))
}

/// Strip any `{slug}::v{version}::` namespace prefix, returning the underlying raw entity subject
/// (or `s` unchanged if not namespaced). Used by GDPR Art. 17 erasure matching so erasing
/// `"alice@corp.com"` scrubs EVERY custom baseline profile, edge, and tracker for `"alice@corp.com"`.
#[inline]
pub fn strip_custom_subject_namespace(s: &str) -> &str {
    parse_custom_subject_namespace(s)
        .map(|(_, _, raw)| raw)
        .unwrap_or(s)
}

// =============================================================================
// 5. Internal Validation Helpers
// =============================================================================

#[inline]
pub(crate) fn normalize_tenant_id(raw: &str) -> String {
    let t = raw.trim().to_ascii_lowercase();
    if t.is_empty() {
        "default".to_string()
    } else {
        t
    }
}

#[inline]
pub fn is_valid_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= MAX_DEFINITION_SLUG_BYTES
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Resolve a canonical dotted built-in relation name (e.g. `"network.host_destination"`).
/// Reserved custom slots (`250..=253`) are rejected as built-in override targets.
pub fn resolve_builtin_relation(raw: &str) -> Option<BehaviorRelation> {
    let norm = raw.trim().to_ascii_lowercase();
    BehaviorRelation::ALL
        .iter()
        .copied()
        .find(|rel| !rel.is_custom() && rel.as_str() == norm)
}

fn compile_single_definition(
    wire: &CustomBaselineDefinitionWire,
) -> Result<CompiledCustomBaselineDef, String> {
    if !is_valid_slug(&wire.slug) {
        return Err(format!(
            "invalid slug {:?}: must be 1..={MAX_DEFINITION_SLUG_BYTES} lowercase chars matching [a-z0-9_-]+",
            wire.slug
        ));
    }
    if wire.version == 0 {
        return Err("version must be >= 1".to_string());
    }
    if wire.spec.schema_version == 0
        || wire.spec.schema_version > MAX_SUPPORTED_BASELINE_SCHEMA_VERSION
    {
        return Err(format!(
            "unsupported baseline schema_version {}: engine supports 1..={MAX_SUPPORTED_BASELINE_SCHEMA_VERSION}",
            wire.spec.schema_version
        ));
    }
    if let Some(ref min_ver_raw) = wire.spec.engine_min_version {
        let min_ver = parse_engine_version(min_ver_raw)?;
        if min_ver > BASELINE_ENGINE_VERSION {
            return Err(format!(
                "definition requires engine_min_version >= {min_ver_raw:?}, current engine is {BASELINE_ENGINE_VERSION_STR:?}"
            ));
        }
    }
    let mut v2_features: Vec<&'static str> = Vec::new();
    let family_norm = {
        let f = wire.family.trim().to_ascii_lowercase();
        if f.is_empty() {
            "custom".to_string()
        } else {
            if f.len() > 64
                || !f
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
            {
                return Err(format!(
                    "invalid family {:?}: must be <= 64 lowercase chars matching [a-z0-9_-]+",
                    wire.family
                ));
            }
            f
        }
    };

    // Match: class_uids (1..=16, MUST NOT contain 2004 or 2099!)
    if wire.spec.r#match.class_uids.is_empty()
        || wire.spec.r#match.class_uids.len() > MAX_MATCH_CLASS_UIDS
    {
        return Err(format!(
            "match.class_uids must contain 1..={MAX_MATCH_CLASS_UIDS} items (got {})",
            wire.spec.r#match.class_uids.len()
        ));
    }
    let mut class_uids = Vec::with_capacity(wire.spec.r#match.class_uids.len());
    for &cuid in &wire.spec.r#match.class_uids {
        if cuid == PREVALENCE_EXCLUDED_FINDING_CLASS_UID || cuid == DEVIATION_CLASS_UID {
            return Err(format!(
                "match.class_uids must not contain {PREVALENCE_EXCLUDED_FINDING_CLASS_UID} (Detection Finding) or {DEVIATION_CLASS_UID} (Deviation); got {cuid}"
            ));
        }
        if !class_uids.contains(&cuid) {
            class_uids.push(cuid);
        }
    }

    // Match: source_types (<= 32, lowercased)
    if wire.spec.r#match.source_types.len() > MAX_MATCH_SOURCE_TYPES {
        return Err(format!(
            "match.source_types exceeds maximum of {MAX_MATCH_SOURCE_TYPES} items"
        ));
    }
    let source_types = if wire.spec.r#match.source_types.is_empty() {
        None
    } else {
        let mut set = HashSet::with_capacity(wire.spec.r#match.source_types.len());
        for raw_src in &wire.spec.r#match.source_types {
            let norm = raw_src.trim().to_ascii_lowercase();
            if norm.is_empty() || norm.len() > 128 {
                return Err(format!(
                    "match.source_types entry {raw_src:?} must be 1..=128 chars"
                ));
            }
            set.insert(norm);
        }
        Some(set)
    };

    // Match: where & any_of clauses (bounded total leaf clauses <= 16, depth <= 2, regex <= 4)
    if wire.spec.r#match.r#where.len() > MAX_WHERE_CLAUSES {
        return Err(format!(
            "match.where exceeds maximum of {MAX_WHERE_CLAUSES} clauses"
        ));
    }
    if wire.spec.r#match.any_of.len() > MAX_WHERE_CLAUSES {
        return Err(format!(
            "match.any_of exceeds maximum of {MAX_WHERE_CLAUSES} clauses"
        ));
    }
    let mut total_leaf_clauses = 0usize;
    let mut total_regex_clauses = 0usize;
    let mut where_clauses = Vec::with_capacity(wire.spec.r#match.r#where.len());
    for clause_wire in &wire.spec.r#match.r#where {
        where_clauses.push(CompiledWhereClause::compile(
            clause_wire,
            0,
            &mut total_leaf_clauses,
            &mut total_regex_clauses,
            &mut v2_features,
        )?);
    }
    let mut any_of_clauses = Vec::with_capacity(wire.spec.r#match.any_of.len());
    if !wire.spec.r#match.any_of.is_empty() {
        if !v2_features.contains(&"match.any_of") {
            v2_features.push("match.any_of");
        }
        for clause_wire in &wire.spec.r#match.any_of {
            any_of_clauses.push(CompiledWhereClause::compile(
                clause_wire,
                1,
                &mut total_leaf_clauses,
                &mut total_regex_clauses,
                &mut v2_features,
            )?);
        }
    }

    // Subject: 1..=6 fallback dot-paths OR Engine v2 composite subject via `subject.join`
    if wire.spec.subject.fields.is_empty()
        || wire.spec.subject.fields.len() > MAX_EXTRACTOR_FIELDS
    {
        return Err(format!(
            "subject.fields must contain 1..={MAX_EXTRACTOR_FIELDS} items (got {})",
            wire.spec.subject.fields.len()
        ));
    }
    let mut subject_chains = Vec::with_capacity(wire.spec.subject.fields.len());
    for f in &wire.spec.subject.fields {
        subject_chains.push(CompiledFallbackChain::parse(f)?);
    }
    let subject_normalizer = NormalizerKind::parse(wire.spec.subject.normalizer.as_deref())?;
    let subject_extractor = match wire.spec.subject.join.as_deref() {
        Some(sep) => {
            if sep.is_empty() || sep.len() > 8 || sep.chars().any(|c| c.is_control()) {
                return Err(format!(
                    "subject.join separator {sep:?} must be 1..=8 non-control chars"
                ));
            }
            if subject_chains.len() < 2 {
                return Err(
                    "subject.join composite subjects require at least 2 entries in subject.fields"
                        .to_string(),
                );
            }
            if !v2_features.contains(&"subject.join") {
                v2_features.push("subject.join");
            }
            let normalizers = if wire.spec.subject.normalizers.is_empty() {
                vec![subject_normalizer; subject_chains.len()]
            } else {
                if !v2_features.contains(&"subject.normalizers") {
                    v2_features.push("subject.normalizers");
                }
                if wire.spec.subject.normalizers.len() != subject_chains.len() {
                    return Err(format!(
                        "subject.normalizers length ({}) must match subject.fields length ({})",
                        wire.spec.subject.normalizers.len(),
                        subject_chains.len()
                    ));
                }
                let mut parsed = Vec::with_capacity(subject_chains.len());
                for raw_n in &wire.spec.subject.normalizers {
                    parsed.push(NormalizerKind::parse(Some(raw_n.as_str()))?);
                }
                parsed
            };
            let display_label = wire.spec.subject.fields.join(&format!(" {sep} "));
            CompiledSubjectExtractor::Composite {
                chains: subject_chains,
                normalizers,
                separator: sep.to_string(),
                display_label,
            }
        }
        None => {
            if !wire.spec.subject.normalizers.is_empty() {
                return Err(
                    "subject.normalizers is only supported for composite subjects with subject.join"
                        .to_string(),
                );
            }
            let display_label = wire
                .spec
                .subject
                .fields
                .first()
                .cloned()
                .unwrap_or_default();
            CompiledSubjectExtractor::Fallback {
                chains: subject_chains,
                normalizer: subject_normalizer,
                display_label,
            }
        }
    };

    // Metric: required for `volume`, validated if present for any mode.
    let metric_chain = match &wire.spec.metric {
        Some(m) => Some(CompiledFallbackChain::parse(&m.field)?),
        None => {
            if wire.mode == CustomBaselineMode::Volume {
                return Err("metric.field is required for volume mode".to_string());
            }
            None
        }
    };

    // Ratio: required for `ratio` mode (gated behind Engine v2 `schema_version: 2`).
    if wire.mode == CustomBaselineMode::Ratio && !v2_features.contains(&"mode.ratio") {
        v2_features.push("mode.ratio");
    }
    let (ratio_extractor, ratio_meta) = match &wire.spec.ratio {
        Some(r) => {
            if !v2_features.contains(&"ratio") {
                v2_features.push("ratio");
            }
            if !r.min_denominator.is_finite() || !(1.0..=1_000_000.0).contains(&r.min_denominator) {
                return Err("ratio.min_denominator must be finite and in 1..=1000000".to_string());
            }
            if !r.laplace_alpha.is_finite() || !(0.01..=100.0).contains(&r.laplace_alpha) {
                return Err("ratio.laplace_alpha must be finite and in 0.01..=100".to_string());
            }
            if !r.min_ratio_multiplier.is_finite()
                || !(1.25..=100.0).contains(&r.min_ratio_multiplier)
            {
                return Err("ratio.min_ratio_multiplier must be finite and in 1.25..=100".to_string());
            }
            if !(60..=604_800).contains(&r.window_secs) {
                return Err("ratio.window_secs must be in 60..=604800".to_string());
            }
            let meta = CustomRatioScoringMeta {
                min_denominator: r.min_denominator,
                laplace_alpha: r.laplace_alpha,
                min_ratio_multiplier: r.min_ratio_multiplier,
                window_secs: r.window_secs,
            };
            let extractor = match (&r.numerator_field, &r.denominator_field) {
                (Some(nf), Some(df)) => CompiledRatioExtractor::NumericFields {
                    numerator_chain: CompiledFallbackChain::parse(nf)?,
                    denominator_chain: CompiledFallbackChain::parse(df)?,
                },
                (None, None) if !r.numerator_where.is_empty() => {
                    // P1-14: Share ONE definition-wide leaf (<= 16) and regex (<= 4) budget across
                    // match.where, match.any_of, ratio.numerator_where, and ratio.denominator_where.
                    let mut num_w = Vec::with_capacity(r.numerator_where.len());
                    for c in &r.numerator_where {
                        num_w.push(CompiledWhereClause::compile(
                            c,
                            0,
                            &mut total_leaf_clauses,
                            &mut total_regex_clauses,
                            &mut v2_features,
                        )?);
                    }
                    let mut den_w = Vec::with_capacity(r.denominator_where.len());
                    for c in &r.denominator_where {
                        den_w.push(CompiledWhereClause::compile(
                            c,
                            0,
                            &mut total_leaf_clauses,
                            &mut total_regex_clauses,
                            &mut v2_features,
                        )?);
                    }
                    CompiledRatioExtractor::PredicateCounters {
                        numerator_where: num_w,
                        denominator_where: den_w,
                    }
                }
                _ => {
                    return Err(
                        "ratio requires either numerator_where predicates or both numerator_field and denominator_field"
                            .to_string(),
                    );
                }
            };
            (Some(extractor), Some(meta))
        }
        None => {
            if wire.mode == CustomBaselineMode::Ratio {
                return Err("ratio spec is required for ratio mode".to_string());
            }
            (None, None)
        }
    };

    // Object: required for `categorical` and `cardinality`, optional for `rate_burst` ("*") and `volume` (`metric.field`).
    let object_extractor = match &wire.spec.object {
        Some(obj_wire) if !obj_wire.fields.is_empty() => {
            if wire.mode == CustomBaselineMode::Ratio
                && (obj_wire.fan_out || obj_wire.max_fan_out.is_some())
            {
                return Err(
                    "object.fan_out / object.max_fan_out is not supported for ratio mode (ratio aggregates once per event per subject)"
                        .to_string(),
                );
            }
            if obj_wire.fields.len() > MAX_EXTRACTOR_FIELDS {
                return Err(format!(
                    "object.fields must contain 1..={MAX_EXTRACTOR_FIELDS} items (got {})",
                    obj_wire.fields.len()
                ));
            }
            let max_fan_out = match obj_wire.max_fan_out {
                Some(cap) => {
                    if !obj_wire.fan_out {
                        return Err("object.max_fan_out requires object.fan_out: true".to_string());
                    }
                    let cap_usize = cap as usize;
                    if !(1..=MAX_OBJECT_FAN_OUT_CAP).contains(&cap_usize) {
                        return Err(format!(
                            "object.max_fan_out must be in 1..={MAX_OBJECT_FAN_OUT_CAP} (got {cap})"
                        ));
                    }
                    if !v2_features.contains(&"object.max_fan_out") {
                        v2_features.push("object.max_fan_out");
                    }
                    cap_usize
                }
                None => MAX_OBJECT_FAN_OUT_VALUES,
            };
            let mut chains = Vec::with_capacity(obj_wire.fields.len());
            for f in &obj_wire.fields {
                chains.push(CompiledFallbackChain::parse(f)?);
            }
            let normalizer = NormalizerKind::parse(obj_wire.normalizer.as_deref())?;
            match obj_wire.join.as_deref().filter(|s| !s.is_empty()) {
                Some(sep) => {
                    if sep.len() > 16 {
                        return Err(format!(
                            "object.join separator {sep:?} exceeds maximum length of 16 bytes"
                        ));
                    }
                    CompiledObjectExtractor::Join {
                        chains,
                        separator: sep.to_string(),
                        normalizer,
                        fan_out: obj_wire.fan_out,
                        max_fan_out,
                    }
                }
                None => CompiledObjectExtractor::Fallback {
                    chains,
                    normalizer,
                    fan_out: obj_wire.fan_out,
                    max_fan_out,
                },
            }
        }
        _ => match wire.mode {
            CustomBaselineMode::Categorical | CustomBaselineMode::Cardinality => {
                return Err(format!(
                    "object.fields is required for {} mode",
                    wire.mode.as_str()
                ));
            }
            CustomBaselineMode::RateBurst | CustomBaselineMode::Ratio => {
                CompiledObjectExtractor::Constant("*".to_string())
            }
            CustomBaselineMode::Volume => {
                let default_obj = wire
                    .spec
                    .metric
                    .as_ref()
                    .map(|m| m.field.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "*".to_string());
                CompiledObjectExtractor::Constant(default_obj)
            }
        },
    };

    // Validate rolling_window_days (7 or 30, volume mode only, Engine v2 gated).
    let rolling_window_days = match wire.spec.thresholds.rolling_window_days {
        Some(w) => {
            if !matches!(w, 7 | 30) {
                return Err(format!(
                    "thresholds.rolling_window_days must be 7 or 30 (got {w})"
                ));
            }
            if wire.mode != CustomBaselineMode::Volume {
                return Err(
                    "thresholds.rolling_window_days is only supported for volume mode".to_string(),
                );
            }
            if !v2_features.contains(&"thresholds.rolling_window_days") {
                v2_features.push("thresholds.rolling_window_days");
            }
            Some(w)
        }
        None => None,
    };

    // Enforce Engine v2 schema_version gating when any v2-only feature is used.
    if !v2_features.is_empty() && wire.spec.schema_version < BASELINE_SPEC_SCHEMA_VERSION_V2 {
        return Err(format!(
            "definition uses Engine v2 feature(s) [{}]; set schema_version: 2 so older v1 engines cannot silently misread this pack",
            v2_features.join(", ")
        ));
    }

    // Validate finite floats + clamp thresholds & limits.
    let th = &wire.spec.thresholds;
    if !th.surprise_floor_bits.is_finite()
        || !th.burst_multiplier.is_finite()
        || !th.burst_floor.is_finite()
    {
        return Err("threshold float values must be finite".to_string());
    }
    let tenure_scope = match th.tenure_scope.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some(raw_scope) => {
            let norm_scope = raw_scope.to_ascii_lowercase();
            match norm_scope.as_str() {
                "definition" | "global_subject" => Some(norm_scope),
                _ => {
                    return Err(format!(
                        "thresholds.tenure_scope {raw_scope:?} must be 'definition' or 'global_subject'"
                    ));
                }
            }
        }
    };
    let min_days_floor = if wire.privileged { 0 } else { 1 };
    let thresholds = CustomBaselineThresholdsWire {
        min_active_days: th.min_active_days.clamp(min_days_floor, 90),
        surprise_floor_bits: th.surprise_floor_bits.clamp(1.0, 30.0),
        fanout_threshold: th.fanout_threshold.clamp(2, 512),
        burst_multiplier: th.burst_multiplier.clamp(1.5, 100.0),
        burst_floor: th.burst_floor.clamp(1.0, 1_000_000_000_000.0),
        fleet_common_damping: th.fleet_common_damping,
        tenure_scope,
        rolling_window_days,
    };
    let max_edges_per_tenant = wire.spec.limits.max_edges_per_tenant.clamp(100, 250_000);

    Ok(CompiledCustomBaselineDef {
        slug: wire.slug.clone(),
        version: wire.version,
        schema_version: wire.spec.schema_version,
        name: wire.name.clone(),
        family: family_norm,
        mode: wire.mode,
        privileged: wire.privileged,
        enabled: wire.enabled,
        shadow: wire.shadow,
        class_uids,
        source_types,
        where_clauses,
        any_of_clauses,
        subject_extractor,
        object_extractor,
        metric_chain,
        ratio_extractor,
        ratio_meta,
        thresholds,
        max_edges_per_tenant,
        fan_out_truncated: Arc::new(AtomicU64::new(0)),
    })
}

// =============================================================================
// 6. Unit Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_payload() -> SpoolBaselineDefinitionsPayload {
        serde_json::from_value(json!({
            "revision": 7,
            "tenants": [
                {
                    "tenant_id": "default",
                    "builtin_overrides": [
                        { "relation": "network.host_destination", "enabled": true, "shadow": false },
                        { "relation": "process.host_file_hash", "enabled": false }
                    ],
                    "definitions": [
                        {
                            "slug": "snowflake_schema_fanout",
                            "version": 1,
                            "name": "Snowflake schema fan-out",
                            "family": "cloud_iam",
                            "mode": "cardinality",
                            "privileged": false,
                            "enabled": true,
                            "shadow": false,
                            "spec": {
                                "match": {
                                    "class_uids": [6003],
                                    "source_types": ["snowflake"],
                                    "where": [
                                        { "field": "api.operation", "op": "in", "values": ["SELECT", "COPY"], "case_sensitive": false }
                                    ]
                                },
                                "subject": { "fields": ["actor.user.name", "user.name"], "kind": "user", "normalizer": "lower" },
                                "object": { "fields": ["resources.0.name|database.name"], "join": null, "normalizer": "lower" },
                                "thresholds": {
                                    "min_active_days": 3,
                                    "surprise_floor_bits": 4.0,
                                    "fanout_threshold": 8,
                                    "burst_multiplier": 4.0,
                                    "burst_floor": 10.0,
                                    "fleet_common_damping": true
                                },
                                "limits": { "max_edges_per_tenant": 50000 }
                            }
                        }
                    ]
                }
            ]
        }))
        .unwrap()
    }

    #[test]
    fn compiles_valid_payload_and_indexes_by_class_uid() {
        let payload = sample_payload();
        let (compiled, resp) = CompiledBaselineDefinitions::compile(payload).unwrap();
        assert_eq!(resp.revision, 7);
        assert_eq!(resp.tenants, 1);
        assert_eq!(resp.builtin_overrides, 2);
        assert_eq!(resp.active_definitions, 1);
        assert!(resp.rejected_definitions.is_empty());

        assert!(compiled.is_builtin_enabled("default", BehaviorRelation::NetHostDestination));
        assert_eq!(
            compiled.builtin_shadow_override("default", BehaviorRelation::NetHostDestination),
            Some(false)
        );
        assert!(!compiled.is_builtin_enabled("default", BehaviorRelation::HostFileHash));
        assert_eq!(
            compiled.builtin_shadow_override("default", BehaviorRelation::HostFileHash),
            None
        );

        // Zero match for unrelated class_uid -> None immediately!
        assert!(compiled.matching_defs_for_class("default", 3002).is_none());
        let (tdefs, indices) = compiled.matching_defs_for_class("default", 6003).unwrap();
        assert_eq!(indices.len(), 1);
        let def = tdefs.get(indices[0]).unwrap();

        let rec_ok = json!({
            "class_uid": 6003,
            "api": { "operation": "select" },
            "actor": { "user": { "name": "Alice@Corp.COM" } },
            "resources": [{ "name": "FINANCE_PROD" }]
        });
        let obs = def.evaluate("snowflake", rec_ok.as_object().unwrap()).unwrap();
        assert_eq!(obs.subject, "alice@corp.com");
        assert_eq!(obs.object, "finance_prod");

        // Wrong source_type -> skipped!
        assert!(def.evaluate("aws_cloudtrail", rec_ok.as_object().unwrap()).is_none());

        // Fallback to `database.name` when `resources.0.name` absent!
        let rec_fallback = json!({
            "class_uid": 6003,
            "api": { "operation": "COPY" },
            "user": { "name": "Bob" },
            "database": { "name": "HR_WAREHOUSE" }
        });
        let obs2 = def.evaluate("snowflake", rec_fallback.as_object().unwrap()).unwrap();
        assert_eq!(obs2.subject, "bob");
        assert_eq!(obs2.object, "hr_warehouse");
    }

    #[test]
    fn rejects_feedback_loop_class_uids_2004_and_2099_and_bad_slugs_and_regex() {
        for bad_cuid in [2004u32, 2099u32] {
            let mut p = sample_payload();
            p.tenants[0].definitions[0].spec.r#match.class_uids = vec![bad_cuid];
            let err = CompiledBaselineDefinitions::compile(p).unwrap_err();
            assert!(!err.rejected.is_empty());
            assert!(err.message.contains("2004") || err.message.contains("2099"));
        }

        // Uppercase or invalid characters in slug rejected
        let mut p_slug = sample_payload();
        p_slug.tenants[0].definitions[0].slug = "Bad.Slug!".to_string();
        assert!(CompiledBaselineDefinitions::compile(p_slug).is_err());

        // Regex operator rejected when schema_version is v1 (version gating) OR pattern is invalid
        let mut p_regex = sample_payload();
        p_regex.tenants[0].definitions[0].spec.r#match.r#where[0].op = "regex".to_string();
        assert!(CompiledBaselineDefinitions::compile(p_regex).is_err());

        // Unknown normalizer rejected
        let mut p_norm = sample_payload();
        p_norm.tenants[0].definitions[0].spec.subject.normalizer = Some("evil_script".to_string());
        assert!(CompiledBaselineDefinitions::compile(p_norm).is_err());

        // Volume mode requires metric.field
        let mut p_vol = sample_payload();
        p_vol.tenants[0].definitions[0].mode = CustomBaselineMode::Volume;
        p_vol.tenants[0].definitions[0].spec.metric = None;
        assert!(CompiledBaselineDefinitions::compile(p_vol).is_err());
    }

    #[test]
    fn dot_path_supports_numeric_index_and_array_element_scan_and_join_normalizers() {
        let p: SpoolBaselineDefinitionsPayload = serde_json::from_value(json!({
            "revision": 2,
            "tenants": [{
                "tenant_id": "t1",
                "definitions": [{
                    "slug": "proc_parent_child_custom",
                    "version": 1,
                    "family": "process",
                    "mode": "categorical",
                    "spec": {
                        "match": {
                            "class_uids": [1007],
                            "where": [
                                { "field": "resources.type", "op": "eq", "values": ["secret"] },
                                { "field": "process.cmd_line", "op": "contains", "values": ["Invoke-"], "case_sensitive": false },
                                { "field": "device.hostname", "op": "exists" }
                            ]
                        },
                        "subject": { "fields": ["device.hostname"], "normalizer": "lower" },
                        "object": {
                            "fields": ["process.parent_process.name|actor.process.name", "process.name"],
                            "join": "->",
                            "normalizer": "basename"
                        }
                    }
                }]
            }]
        }))
        .unwrap();
        let (compiled, _) = CompiledBaselineDefinitions::compile(p).unwrap();
        let (tdefs, idxs) = compiled.matching_defs_for_class("t1", 1007).unwrap();
        let def = tdefs.get(idxs[0]).unwrap();

        let rec = json!({
            "class_uid": 1007,
            "device": { "hostname": "WKS-01" },
            "actor": { "process": { "name": "C:\\Windows\\System32\\WINWORD.EXE" } },
            "process": {
                "name": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\PowerShell.EXE",
                "cmd_line": "powershell -enc invoke-mimikatz"
            },
            "resources": [
                { "uid": "r1" },
                { "type": "secret", "name": "vault-1" }
            ]
        });
        let obs = def.evaluate("sysmon", rec.as_object().unwrap()).unwrap();
        assert_eq!(obs.subject, "wks-01");
        assert_eq!(obs.object, "winword.exe->powershell.exe");

        // Missing joined component skips record cleanly
        let rec_missing_part = json!({
            "class_uid": 1007,
            "device": { "hostname": "WKS-01" },
            "process": { "name": "powershell.exe", "cmd_line": "invoke-foo" },
            "resources": [{ "type": "secret" }]
        });
        assert!(def
            .evaluate("sysmon", rec_missing_part.as_object().unwrap())
            .is_none());
    }

    #[test]
    fn normalizers_and_namespace_roundtrip_handle_ipv6_and_arns() {
        assert_eq!(
            NormalizerKind::RegisteredDomain.apply("api.sub.Example.COM.").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            NormalizerKind::PublicIp.apply("198.51.100.42").as_deref(),
            Some("198.51.100.42")
        );
        assert_eq!(NormalizerKind::PublicIp.apply("10.0.0.5"), None);
        assert_eq!(
            NormalizerKind::RouteTemplate
                .apply("https://app.example.com/v1/orders/987654?token=abc")
                .as_deref(),
            Some("/v1/orders/<INT>")
        );
        assert!(NormalizerKind::CmdlineSkeleton
            .apply("curl https://1.2.3.4/a1b2c3d4e5f67890")
            .is_some());

        let ipv6_ns = format_custom_subject_namespace("ssh_v6", 3, "2001:db8::1");
        assert_eq!(
            parse_custom_subject_namespace(&ipv6_ns),
            Some(("ssh_v6", 3, "2001:db8::1"))
        );
        assert_eq!(strip_custom_subject_namespace(&ipv6_ns), "2001:db8::1");

        let arn_ns =
            format_custom_subject_namespace("iam_custom", 1, "arn:aws:iam::123456:user/alice");
        assert_eq!(
            strip_custom_subject_namespace(&arn_ns),
            "arn:aws:iam::123456:user/alice"
        );
        assert_eq!(strip_custom_subject_namespace("alice@corp.com"), "alice@corp.com");
    }

    #[test]
    fn enforces_128_active_definitions_cap_per_tenant() {
        let mut defs = Vec::new();
        for i in 0..129 {
            defs.push(CustomBaselineDefinitionWire {
                slug: format!("def_{i:03}"),
                version: 1,
                name: format!("Def {i}"),
                family: "custom".to_string(),
                mode: CustomBaselineMode::RateBurst,
                privileged: false,
                enabled: true,
                shadow: false,
                spec: CustomBaselineSpecWire {
                    schema_version: BASELINE_SPEC_SCHEMA_VERSION_V1,
                    engine_min_version: None,
                    r#match: CustomBaselineMatchWire {
                        class_uids: vec![6003],
                        source_types: Vec::new(),
                        r#where: Vec::new(),
                        any_of: Vec::new(),
                    },
                    subject: CustomBaselineSubjectWire {
                        fields: vec!["actor.user.name".to_string()],
                        kind: None,
                        normalizer: None,
                        join: None,
                        normalizers: Vec::new(),
                    },
                    object: None,
                    metric: None,
                    ratio: None,
                    thresholds: CustomBaselineThresholdsWire::default(),
                    limits: CustomBaselineLimitsWire::default(),
                },
            });
        }
        let payload = SpoolBaselineDefinitionsPayload {
            revision: 1,
            tenants: vec![TenantBaselineDefinitionsPayload {
                tenant_id: "t1".to_string(),
                builtin_overrides: Vec::new(),
                definitions: defs,
                tier0_subjects: Vec::new(),
            }],
        };
        let err = CompiledBaselineDefinitions::compile(payload).unwrap_err();
        assert!(err.message.contains("128"));
    }

    #[test]
    fn threshold_clamps_align_burst_floor_fanout_and_min_active_days() {
        let p: SpoolBaselineDefinitionsPayload = serde_json::from_value(json!({
            "revision": 3,
            "tenants": [{
                "tenant_id": "t1",
                "definitions": [{
                    "slug": "big_volume_exfil",
                    "version": 1,
                    "mode": "volume",
                    "spec": {
                        "match": { "class_uids": [4001] },
                        "subject": { "fields": ["device.hostname"] },
                        "metric": { "field": "traffic.bytes_out" },
                        "thresholds": {
                            "min_active_days": 0,
                            "fanout_threshold": 9999,
                            "burst_floor": 10_485_760.0
                        }
                    }
                }, {
                    "slug": "extreme_burst_floor",
                    "version": 1,
                    "mode": "volume",
                    "spec": {
                        "match": { "class_uids": [4001] },
                        "subject": { "fields": ["device.hostname"] },
                        "metric": { "field": "traffic.bytes_out" },
                        "thresholds": {
                            "min_active_days": 5,
                            "fanout_threshold": 1,
                            "burst_floor": 5_000_000_000_000.0
                        }
                    }
                }]
            }]
        }))
        .unwrap();
        let (compiled, _) = CompiledBaselineDefinitions::compile(p).unwrap();
        let d1 = compiled.lookup_definition("t1", "big_volume_exfil", 1).unwrap();
        assert_eq!(d1.thresholds.min_active_days, 1, "non-privileged min_active_days must clamp 0 -> 1");
        assert_eq!(d1.thresholds.fanout_threshold, 512, "fanout_threshold max must align to 512");
        assert_eq!(d1.thresholds.burst_floor, 10_485_760.0, "10 MiB UI preset must not be truncated");

        let d2 = compiled.lookup_definition("t1", "extreme_burst_floor", 1).unwrap();
        assert_eq!(d2.thresholds.fanout_threshold, 2);
        assert_eq!(d2.thresholds.burst_floor, 1_000_000_000_000.0, "burst_floor max must clamp to 1e12");

        // Privileged definition preserves `min_active_days: 0` AND numeric-string volume fallback chains parse cleanly.
        let p_priv: SpoolBaselineDefinitionsPayload = serde_json::from_value(json!({
            "revision": 4,
            "tenants": [{
                "tenant_id": "t1",
                "definitions": [{
                    "slug": "priv_day0_breakglass",
                    "version": 1,
                    "mode": "categorical",
                    "privileged": true,
                    "spec": {
                        "match": { "class_uids": [3002] },
                        "subject": { "fields": ["user.name"] },
                        "object": { "fields": ["src_endpoint.ip"] },
                        "thresholds": { "min_active_days": 0 }
                    }
                }, {
                    "slug": "s3_metric_chain",
                    "version": 1,
                    "mode": "volume",
                    "spec": {
                        "match": { "class_uids": [6003] },
                        "subject": { "fields": ["actor.user.name"] },
                        "metric": { "field": "traffic.bytes_out|http_response.length|unmapped.bytes_sent" }
                    }
                }]
            }]
        }))
        .unwrap();
        let (compiled_priv, _) = CompiledBaselineDefinitions::compile(p_priv).unwrap();
        let d_priv = compiled_priv.lookup_definition("t1", "priv_day0_breakglass", 1).unwrap();
        assert_eq!(d_priv.thresholds.min_active_days, 0, "privileged min_active_days=0 must be preserved");
        let d_s3 = compiled_priv.lookup_definition("t1", "s3_metric_chain", 1).unwrap();
        let s3_rec = json!({
            "class_uid": 6003,
            "actor": { "user": { "name": "alice" } },
            "unmapped": { "bytes_sent": "3462992" }
        });
        let obs = d_s3.evaluate("aws_s3_access", s3_rec.as_object().unwrap()).unwrap();
        assert_eq!(obs.metric_value, Some(3_462_992.0));
    }

    #[test]
    fn compile_lenient_skips_bad_or_future_definitions_while_keeping_valid_ones() {
        let raw = json!({
            "revision": 9,
            "tenants": [{
                "tenant_id": "t1",
                "builtin_overrides": [
                    { "relation": "network.host_destination", "enabled": true, "shadow": false },
                    { "relation": "future.unknown_relation_v9", "enabled": true, "shadow": null }
                ],
                "definitions": [
                    {
                        "slug": "future_mode_def",
                        "version": 1,
                        "mode": "future_ml_mode_v9",
                        "spec": {
                            "match": { "class_uids": [6003] },
                            "subject": { "fields": ["actor.user.name"] }
                        }
                    },
                    {
                        "slug": "bad_feedback_loop",
                        "version": 1,
                        "mode": "rate_burst",
                        "spec": {
                            "match": { "class_uids": [2099] },
                            "subject": { "fields": ["actor.user.name"] }
                        }
                    },
                    {
                        "slug": "valid_rate_def",
                        "version": 1,
                        "mode": "rate_burst",
                        "spec": {
                            "match": { "class_uids": [6003] },
                            "subject": { "fields": ["actor.user.name"] }
                        }
                    }
                ]
            }]
        });
        let (compiled, report) =
            CompiledBaselineDefinitions::compile_lenient_from_json_value(raw).unwrap();
        assert_eq!(report.revision, 9);
        assert_eq!(report.active_definitions, 1);
        assert_eq!(report.builtin_overrides, 1);
        assert_eq!(report.rejected_definitions.len(), 3);
        assert!(compiled.lookup_definition("t1", "valid_rate_def", 1).is_some());
        assert_eq!(
            compiled.builtin_shadow_override("t1", BehaviorRelation::NetHostDestination),
            Some(false)
        );
    }

    #[test]
    fn dynamic_engine_v2_operators_normalizers_fan_out_tenure_scope_and_tier0() {
        // 1. New normalizers: cloud_principal, ip_subnet, email_domain, file_path
        assert_eq!(
            NormalizerKind::CloudPrincipal
                .apply("arn:aws:sts::123456789012:assumed-role/DataRole/botocore-session-12345")
                .as_deref(),
            Some("datarole")
        );
        assert_eq!(
            NormalizerKind::IpSubnet.apply("198.51.100.42").as_deref(),
            Some("198.51.100.0/24")
        );
        assert_eq!(
            NormalizerKind::IpSubnet.apply("2001:db8:abcd:0012::42").as_deref(),
            Some("2001:db8:abcd::/48")
        );
        assert_eq!(
            NormalizerKind::EmailDomain.apply("<Alice.Smith@Partner.EXAMPLE.com.>").as_deref(),
            Some("partner.example.com")
        );
        assert_eq!(
            NormalizerKind::FilePath
                .apply(r"C:\Users\Alice\AppData\Local\Temp\550e8400-e29b-41d4-a716-446655440000\evil.dll")
                .as_deref(),
            Some("c:/users/<user>/appdata/local/temp/<guid>/evil.dll")
        );
        assert_eq!(
            NormalizerKind::FilePath
                .apply(r"C:\Windows\Temp\tmp_9a8b7c6d.sys")
                .as_deref(),
            Some("c:/windows/temp/<tmp>.sys")
        );
        assert_eq!(
            NormalizerKind::FilePath
                .apply("/home/bob/bin/helper.so")
                .as_deref(),
            Some("/home/<user>/bin/helper.so")
        );

        // 2. New operators (contains_any, suffix, gt/gte/lt/lte, eq_field/neq_field) + fan_out cap 16 + tier0
        let payload: SpoolBaselineDefinitionsPayload = serde_json::from_value(json!({
            "revision": 11,
            "tenants": [{
                "tenant_id": "t1",
                "tier0_subjects": ["DC01.corp.local", "arn:aws:sts::123456789012:assumed-role/BreakGlass/i-0abc123def456"],
                "definitions": [
                    {
                        "slug": "email_fanout_v2",
                        "version": 1,
                        "family": "network",
                        "mode": "cardinality",
                        "spec": {
                            "match": {
                                "class_uids": [4009],
                                "where": [
                                    { "field": "email.from", "op": "neq_field", "value": "email.to" },
                                    { "field": "email.subject", "op": "contains_any", "values": ["invoice", "wire"] },
                                    { "field": "email.size", "op": "gte", "value": 1000 },
                                    { "field": "email.size", "op": "lt", "value": 5000000 },
                                    { "field": "email.files.name", "op": "suffix", "value": ".zip" }
                                ]
                            },
                            "subject": { "fields": ["email.from"], "normalizer": "lower" },
                            "object": { "fields": ["email.to"], "normalizer": "email_domain", "fan_out": true },
                            "thresholds": { "min_active_days": 3, "tenure_scope": "global_subject" }
                        }
                    }
                ]
            }]
        }))
        .unwrap();
        let (compiled, _) = CompiledBaselineDefinitions::compile(payload).unwrap();
        assert!(compiled.is_tier0_subject("t1", "dc01.corp.local"));
        assert!(compiled.is_tier0_subject("t1", "breakglass"));
        assert!(!compiled.is_tier0_subject("t1", "ws-fin-01"));

        let def = compiled.lookup_definition("t1", "email_fanout_v2", 1).unwrap();
        assert!(def.thresholds.uses_global_subject_tenure());

        // Self-send only -> neq_field MUST reject!
        let self_send = json!({
            "class_uid": 4009,
            "email": {
                "from": "alice@corp.com",
                "to": ["alice@corp.com"],
                "subject": "Urgent Wire Transfer",
                "size": 2048,
                "files": [{ "name": "docs.ZIP" }]
            }
        });
        assert!(def.evaluate_many("m365", self_send.as_object().unwrap()).is_empty());

        // 20 distinct external recipients -> deduplicated, deterministically sorted, & capped at 16!
        let rcpts: Vec<String> = (0..20).map(|i| format!("user{i}@ext{i:02}.example")).collect();
        let mut rcpts_shuffled_with_dups = rcpts.clone();
        rcpts_shuffled_with_dups.reverse();
        // Prepend duplicates of the first recipient to prove dedup happens BEFORE truncation!
        for _ in 0..8 {
            rcpts_shuffled_with_dups.insert(0, "dup@ext00.example".to_string());
        }
        let multi_send = json!({
            "class_uid": 4009,
            "email": {
                "from": "alice@corp.com",
                "to": rcpts,
                "subject": "Monthly Invoice",
                "size": "4096",
                "files": [{ "name": "archive.zip" }]
            }
        });
        let multi_send_shuffled = json!({
            "class_uid": 4009,
            "email": {
                "from": "alice@corp.com",
                "to": rcpts_shuffled_with_dups,
                "subject": "Monthly Invoice",
                "size": "4096",
                "files": [{ "name": "archive.zip" }]
            }
        });
        let global_before = fan_out_truncated_total();
        assert_eq!(def.fan_out_truncated_count(), 0);
        let obs = def.evaluate_many("m365", multi_send.as_object().unwrap());
        let obs_shuffled = def.evaluate_many("m365", multi_send_shuffled.as_object().unwrap());
        assert_eq!(obs.len(), MAX_OBJECT_FAN_OUT_VALUES);
        assert_eq!(obs, obs_shuffled, "fan_out truncation must be deterministic across orderings and duplicates");
        assert_eq!(obs[0].subject, "alice@corp.com");
        assert_eq!(obs[0].object, "ext00.example");
        assert_eq!(obs[15].object, "ext15.example");
        assert_eq!(def.fan_out_truncated_count(), 2);
        assert!(fan_out_truncated_total() >= global_before + 2);

        // <= 16 distinct objects (even with duplicates totaling > 16 raw items) must NOT mark truncated!
        let mut exact_16: Vec<String> = (0..16).map(|i| format!("u{i}@dom{i:02}.example")).collect();
        for _ in 0..5 {
            exact_16.push("dup@dom00.example".to_string());
        }
        let no_trunc_send = json!({
            "class_uid": 4009,
            "email": {
                "from": "alice@corp.com",
                "to": exact_16,
                "subject": "Monthly Invoice",
                "size": "4096",
                "files": [{ "name": "archive.zip" }]
            }
        });
        let obs_16 = def.evaluate_many("m365", no_trunc_send.as_object().unwrap());
        assert_eq!(obs_16.len(), 16);
        assert_eq!(def.fan_out_truncated_count(), 2, "16 distinct objects with duplicates must not increment fan_out_truncated");

        // Numeric filter rejects out-of-range values
        let small_send = json!({
            "class_uid": 4009,
            "email": {
                "from": "alice@corp.com",
                "to": ["bob@ext.example"],
                "subject": "Monthly Invoice",
                "size": 500,
                "attachment": "archive.zip"
            }
        });
        assert!(def.evaluate_many("m365", small_send.as_object().unwrap()).is_empty());

        // Invalid tenure_scope rejected at compile time
        let bad_scope: SpoolBaselineDefinitionsPayload = serde_json::from_value(json!({
            "revision": 12,
            "tenants": [{
                "tenant_id": "t1",
                "definitions": [{
                    "slug": "bad_scope",
                    "mode": "rate_burst",
                    "spec": {
                        "match": { "class_uids": [6003] },
                        "subject": { "fields": ["actor.user.name"] },
                        "thresholds": { "tenure_scope": "bad_value" }
                    }
                }]
            }]
        }))
        .unwrap();
        assert!(CompiledBaselineDefinitions::compile(bad_scope).is_err());
    }

    #[test]
    fn engine_v2_or_regex_suffix_any_field_normalizer_composite_subjects_fanout_and_version_gate() {
        // 1. Upgraded normalizers parity checks (AWS/GCP/Azure, CIDR/IPv4-mapped IPv6, display email, SID/PID path).
        assert_eq!(
            NormalizerKind::CloudPrincipal
                .apply("serviceAccount:etl-bot@Prod-Data.iam.gserviceaccount.com")
                .as_deref(),
            Some("etl-bot@prod-data.iam.gserviceaccount.com")
        );
        assert_eq!(
            NormalizerKind::CloudPrincipal
                .apply("oid:{550E8400-E29B-41D4-A716-446655440000}")
                .as_deref(),
            Some("550e8400-e29b-41d4-a716-446655440000")
        );
        assert_eq!(
            NormalizerKind::CloudPrincipal
                .apply("arn:aws:iam::123456789012:root")
                .as_deref(),
            Some("root:123456789012")
        );
        assert_eq!(
            NormalizerKind::IpSubnet.apply("::ffff:198.51.100.77").as_deref(),
            Some("198.51.100.0/24")
        );
        assert_eq!(
            NormalizerKind::IpSubnet.apply("10.1.2.9/32").as_deref(),
            Some("10.1.2.0/24")
        );
        assert_eq!(
            NormalizerKind::EmailDomain
                .apply("\"CFO\" <cfo@External.Partner.ORG.>")
                .as_deref(),
            Some("external.partner.org")
        );
        assert_eq!(
            NormalizerKind::FilePath
                .apply(r"C:\$Recycle.Bin\S-1-5-21-100-200-300-1001\drop.dll")
                .as_deref(),
            Some("c:/$recycle.bin/<sid>/drop.dll")
        );
        assert_eq!(
            NormalizerKind::FilePath.apply("/proc/9912/exe").as_deref(),
            Some("/proc/<pid>/exe")
        );

        // 2. Full Engine v2 definition: OR (`any_of`), bounded `regex`, `suffix_any`,
        //    field-to-field with `email_domain` normalizer, numeric comparisons,
        //    composite subject (`cloud_principal` + `lower` joined with `+`), and `max_fan_out: 32`.
        let v2_payload: SpoolBaselineDefinitionsPayload = serde_json::from_value(json!({
            "revision": 20,
            "tenants": [{
                "tenant_id": "t1",
                "definitions": [
                    {
                        "slug": "v2_external_mail_user_app",
                        "version": 1,
                        "family": "network",
                        "mode": "cardinality",
                        "spec": {
                            "schema_version": 2,
                            "engine_min_version": "2.7.4",
                            "match": {
                                "class_uids": [4009],
                                "where": [
                                    { "field": "email.from", "op": "field_ne", "value": "email.to", "normalizer": "email_domain" },
                                    { "field": "email.size", "op": "gt", "value": 100 },
                                    { "field": "email.size", "op": "lte", "value": 1000000 },
                                    {
                                        "any_of": [
                                            { "field": "email.subject", "op": "regex", "value": "(wire|payroll)[-_ ]?[0-9]{2,4}" },
                                            { "field": "email.files.name", "op": "suffix_any", "values": [".zip", ".7z"] }
                                        ]
                                    }
                                ]
                            },
                            "subject": {
                                "fields": ["actor.user.name|email.from", "app.name"],
                                "join": "+",
                                "normalizers": ["cloud_principal", "lower"],
                                "kind": "user"
                            },
                            "object": {
                                "fields": ["email.to"],
                                "normalizer": "email_domain",
                                "fan_out": true,
                                "max_fan_out": 32
                            }
                        }
                    },
                    {
                        "slug": "v2_s3_cross_acct_caller_owner",
                        "version": 1,
                        "family": "cloud_iam",
                        "mode": "categorical",
                        "spec": {
                            "schema_version": 2,
                            "match": {
                                "class_uids": [6003],
                                "where": [
                                    { "field": "actor.user.account.uid", "op": "field_ne", "value": "resources.owner.account.uid" }
                                ],
                                "any_of": [
                                    { "field": "api.operation", "op": "eq", "value": "GetObject" },
                                    { "field": "api.operation", "op": "ends_with", "value": "BucketPolicy" }
                                ]
                            },
                            "subject": {
                                "fields": ["actor.user.uid", "api.service.name"],
                                "join": "|",
                                "normalizers": ["cloud_principal", "lower"]
                            },
                            "object": {
                                "fields": ["resources.name"],
                                "normalizer": "lower"
                            }
                        }
                    }
                ]
            }]
        }))
        .unwrap();
        let (compiled, report) = CompiledBaselineDefinitions::compile(v2_payload).unwrap();
        assert_eq!(report.active_definitions, 2);

        let mail_def = compiled.lookup_definition("t1", "v2_external_mail_user_app", 1).unwrap();
        assert_eq!(mail_def.schema_version, 2);
        assert_eq!(mail_def.subject_display_label(), "actor.user.name|email.from + app.name");

        // Same-domain email (alice@corp.com -> bob@corp.com) rejected by `field_ne` with `email_domain`!
        let internal_mail = json!({
            "class_uid": 4009,
            "email": {
                "from": "alice@corp.com",
                "to": ["bob@corp.com"],
                "subject": "payroll-2026",
                "size": 5000
            },
            "app": { "name": "Outlook" }
        });
        assert!(mail_def.evaluate_many("m365", internal_mail.as_object().unwrap()).is_empty());

        // External email matching regex branch of `any_of` with 40 recipients -> capped at max_fan_out=32!
        let ext_rcpts: Vec<String> = (0..40).map(|i| format!("r{i}@ext{i:02}.io")).collect();
        let ext_mail = json!({
            "class_uid": 4009,
            "actor": { "user": { "name": "upn:Alice@Corp.COM" } },
            "email": {
                "from": "alice@corp.com",
                "to": ext_rcpts,
                "subject": "Urgent WIRE_2026 transfer",
                "size": 5000
            },
            "app": { "name": "Outlook" }
        });
        let obs = mail_def.evaluate_many("m365", ext_mail.as_object().unwrap());
        assert_eq!(obs.len(), 32, "max_fan_out: 32 must override default 16");
        assert_eq!(obs[0].subject, "c2:14:alice@corp.com|7:outlook");
        assert_eq!(obs[0].subject_display.as_deref(), Some("alice@corp.com+outlook"));
        assert_eq!(obs[0].object, "ext00.io");
        assert_eq!(obs[31].object, "ext31.io");

        // Second branch of `any_of` (`suffix_any: [".zip", ".7z"]`) matches even when subject doesn't match regex!
        let ext_attach = json!({
            "class_uid": 4009,
            "email": {
                "from": "alice@corp.com",
                "to": ["vendor@partner.io"],
                "subject": "hello",
                "files": [{ "name": "export.7Z" }],
                "size": 500
            },
            "app": { "name": "Gmail" }
        });
        let obs_att = mail_def.evaluate_many("m365", ext_attach.as_object().unwrap());
        assert_eq!(obs_att.len(), 1);
        assert_eq!(obs_att[0].subject, "c2:14:alice@corp.com|5:gmail");
        assert_eq!(obs_att[0].subject_display.as_deref(), Some("alice@corp.com+gmail"));
        assert_eq!(obs_att[0].object, "partner.io");

        // Missing or null composite subject component OR missing/null numeric field gracefully returns empty!
        let missing_app = json!({
            "class_uid": 4009,
            "email": {
                "from": "alice@corp.com",
                "to": ["vendor@partner.io"],
                "files": [{ "name": "export.zip" }],
                "size": 500
            },
            "app": { "name": null }
        });
        assert!(mail_def.evaluate_many("m365", missing_app.as_object().unwrap()).is_empty());

        let placeholder_app = json!({
            "class_uid": 4009,
            "email": {
                "from": "alice@corp.com",
                "to": ["vendor@partner.io"],
                "files": [{ "name": "export.zip" }],
                "size": 500
            },
            "app": { "name": "unknown" }
        });
        assert!(mail_def.evaluate_many("m365", placeholder_app.as_object().unwrap()).is_empty());

        let non_numeric_size = json!({
            "class_uid": 4009,
            "email": {
                "from": "alice@corp.com",
                "to": ["vendor@partner.io"],
                "files": [{ "name": "export.zip" }],
                "size": "NaN"
            },
            "app": { "name": "Outlook" }
        });
        assert!(mail_def.evaluate_many("m365", non_numeric_size.as_object().unwrap()).is_empty());

        // Cross-account S3 check (`caller_account != bucket_owner` + top-level `match.any_of` + composite subject).
        let s3_def = compiled.lookup_definition("t1", "v2_s3_cross_acct_caller_owner", 1).unwrap();
        let cross_acct_ev = json!({
            "class_uid": 6003,
            "api": { "service": { "name": "S3" }, "operation": "PutBucketPolicy" },
            "actor": {
                "user": {
                    "uid": "arn:aws:sts::111111111111:assumed-role/AnalyticsRole/botocore-session-99",
                    "account": { "uid": "111111111111" }
                }
            },
            "resources": [{ "name": "prod-pii-bucket", "owner": { "account": { "uid": "222222222222" } } }]
        });
        let s3_obs = s3_def.evaluate("aws_cloudtrail", cross_acct_ev.as_object().unwrap()).unwrap();
        assert_eq!(s3_obs.subject, "c2:13:analyticsrole|2:s3");
        assert_eq!(s3_obs.subject_display.as_deref(), Some("analyticsrole|s3"));
        assert_eq!(s3_obs.object, "prod-pii-bucket");

        let same_acct_ev = json!({
            "class_uid": 6003,
            "api": { "service": { "name": "S3" }, "operation": "GetObject" },
            "actor": {
                "user": {
                    "uid": "arn:aws:sts::111111111111:assumed-role/AnalyticsRole/botocore-session-99",
                    "account": { "uid": "111111111111" }
                }
            },
            "resources": [{ "name": "prod-pii-bucket", "owner": { "account": { "uid": "111111111111" } } }]
        });
        assert!(s3_def.evaluate("aws_cloudtrail", same_acct_ev.as_object().unwrap()).is_none());

        // 3. Rejection checks: oversized regex NFA, >4 regexes, future schema_version, future engine_min_version,
        //    and max_fan_out > 64.
        let bad_nfa: SpoolBaselineDefinitionsPayload = serde_json::from_value(json!({
            "revision": 21,
            "tenants": [{
                "tenant_id": "t1",
                "definitions": [{
                    "slug": "bad_nfa",
                    "mode": "rate_burst",
                    "spec": {
                        "schema_version": 2,
                        "match": {
                            "class_uids": [4003],
                            "where": [{ "field": "query.hostname", "op": "regex", "value": "[a-z]{5000}" }]
                        },
                        "subject": { "fields": ["device.hostname"] }
                    }
                }]
            }]
        }))
        .unwrap();
        assert!(CompiledBaselineDefinitions::compile(bad_nfa).is_err());

        let future_ver: SpoolBaselineDefinitionsPayload = serde_json::from_value(json!({
            "revision": 22,
            "tenants": [{
                "tenant_id": "t1",
                "definitions": [{
                    "slug": "future_v3",
                    "mode": "rate_burst",
                    "spec": {
                        "schema_version": 3,
                        "match": { "class_uids": [4003] },
                        "subject": { "fields": ["device.hostname"] }
                    }
                }]
            }]
        }))
        .unwrap();
        assert!(CompiledBaselineDefinitions::compile(future_ver).is_err());

        let future_engine: SpoolBaselineDefinitionsPayload = serde_json::from_value(json!({
            "revision": 23,
            "tenants": [{
                "tenant_id": "t1",
                "definitions": [{
                    "slug": "future_engine",
                    "mode": "rate_burst",
                    "spec": {
                        "schema_version": 2,
                        "engine_min_version": "9.0.0",
                        "match": { "class_uids": [4003] },
                        "subject": { "fields": ["device.hostname"] }
                    }
                }]
            }]
        }))
        .unwrap();
        assert!(CompiledBaselineDefinitions::compile(future_engine).is_err());

        let over_fanout: SpoolBaselineDefinitionsPayload = serde_json::from_value(json!({
            "revision": 24,
            "tenants": [{
                "tenant_id": "t1",
                "definitions": [{
                    "slug": "over_fanout",
                    "mode": "cardinality",
                    "spec": {
                        "schema_version": 2,
                        "match": { "class_uids": [4009] },
                        "subject": { "fields": ["email.from"] },
                        "object": { "fields": ["email.to"], "fan_out": true, "max_fan_out": 65 }
                    }
                }]
            }]
        }))
        .unwrap();
        assert!(CompiledBaselineDefinitions::compile(over_fanout).is_err());

        // Unknown field rejected cleanly via `#[serde(deny_unknown_fields)]`!
        let unknown_field_raw = json!({
            "revision": 25,
            "tenants": [{
                "tenant_id": "t1",
                "definitions": [{
                    "slug": "unknown_f",
                    "mode": "rate_burst",
                    "spec": {
                        "schema_version": 2,
                        "future_key": true,
                        "match": { "class_uids": [4003] },
                        "subject": { "fields": ["device.hostname"] }
                    }
                }]
            }]
        });
        assert!(serde_json::from_value::<SpoolBaselineDefinitionsPayload>(unknown_field_raw).is_err());
    }

    #[test]
    fn fable_p1_9_p1_14_p2_18_p2_20_spool_definitions_regressions() {
        // P2-18: Composite subject length-prefixed identity prevents separator & truncation collisions!
        let id_ab_c = encode_composite_subject_identity(&["a+b".into(), "c".into()]);
        let id_a_bc = encode_composite_subject_identity(&["a".into(), "b+c".into()]);
        assert_ne!(id_ab_c, id_a_bc, "separator collision must be impossible");

        let id_pipe1 = encode_composite_subject_identity(&["a|b".into(), "c".into()]);
        let id_pipe2 = encode_composite_subject_identity(&["a".into(), "b|c".into()]);
        assert_ne!(id_pipe1, id_pipe2, "pipe separator collision must be impossible");

        let long_first = "x".repeat(500);
        let id_long1 = encode_composite_subject_identity(&[long_first.clone(), "app_one".into()]);
        let id_long2 = encode_composite_subject_identity(&[long_first, "app_two".into()]);
        assert_ne!(id_long1, id_long2, "long first component must NEVER truncate away second component");
        assert!(id_long1.len() <= MAX_EXTRACTED_VALUE_BYTES);
        assert!(id_long2.len() <= MAX_EXTRACTED_VALUE_BYTES);

        // P2-20: Legacy UDM root prefixes are rejected in CompiledFieldPath::parse.
        assert!(CompiledFieldPath::parse("principal.user.userid").is_err());
        assert!(CompiledFieldPath::parse("target.hostname").is_err());
        assert!(CompiledFieldPath::parse("security_result.action").is_err());
        assert!(CompiledFieldPath::parse("unmapped").is_err());
        assert!(CompiledFieldPath::parse("user.name").is_ok());
        assert!(CompiledFieldPath::parse("unmapped.custom_k").is_ok());

        // P1-9: Ratio mode rejects object.fan_out / object.max_fan_out at compile time.
        let ratio_fanout: SpoolBaselineDefinitionsPayload = serde_json::from_value(json!({
            "revision": 30,
            "tenants": [{
                "tenant_id": "t1",
                "definitions": [{
                    "slug": "ratio_fanout_bad",
                    "mode": "ratio",
                    "spec": {
                        "schema_version": 2,
                        "match": { "class_uids": [6003] },
                        "subject": { "fields": ["actor.user.name"] },
                        "object": { "fields": ["resources.name"], "fan_out": true, "max_fan_out": 16 },
                        "ratio": {
                            "numerator_where": [{ "field": "api.operation", "op": "eq", "value": "DeleteObject" }]
                        }
                    }
                }]
            }]
        }))
        .unwrap();
        assert!(CompiledBaselineDefinitions::compile(ratio_fanout).is_err());

        // P1-14: Shared definition-wide regex (<= 4) & leaf (<= 16) budget across match + ratio predicates.
        let shared_rx_over: SpoolBaselineDefinitionsPayload = serde_json::from_value(json!({
            "revision": 31,
            "tenants": [{
                "tenant_id": "t1",
                "definitions": [{
                    "slug": "ratio_rx_over",
                    "mode": "ratio",
                    "spec": {
                        "schema_version": 2,
                        "match": {
                            "class_uids": [6003],
                            "where": [
                                { "field": "unmapped.a", "op": "regex", "value": "^a+$" },
                                { "field": "unmapped.b", "op": "regex", "value": "^b+$" },
                                { "field": "unmapped.c", "op": "regex", "value": "^c+$" }
                            ]
                        },
                        "subject": { "fields": ["actor.user.name"] },
                        "ratio": {
                            "numerator_where": [
                                { "field": "unmapped.d", "op": "regex", "value": "^d+$" },
                                { "field": "unmapped.e", "op": "regex", "value": "^e+$" }
                            ]
                        }
                    }
                }]
            }]
        }))
        .unwrap();
        assert!(
            CompiledBaselineDefinitions::compile(shared_rx_over).is_err(),
            "3 match regexes + 2 ratio regexes = 5 > 4 must be rejected"
        );

        // P2-20: Spool enforces the shared embedded OCSF 1.9/1.10 registry with exact array-aware
        // numeric index semantics in 1:1 parity with nanosiem-core!
        assert!(CompiledFieldPath::parse("ext.custom_attr").is_err());
        assert!(CompiledFieldPath::parse("source_type").is_err());
        assert!(CompiledFieldPath::parse("made_up.nonexistent_field").is_err());
        assert!(CompiledFieldPath::parse("resources.0.name").is_ok());
        assert!(CompiledFieldPath::parse("email.to.0").is_ok());
        assert!(CompiledFieldPath::parse("user.name.0").is_err());
        assert!(CompiledFieldPath::parse("0.user.name").is_err());
        assert!(CompiledFieldPath::parse("actor.0.user.name").is_err());
        assert!(CompiledFieldPath::parse("resources.0.0.name").is_err());
        // P2-20: Overflowing / out-of-range array indices MUST fail validation instead of
        // silently degrading to non-indexed array scan — 1:1 parity with nanosiem-core!
        assert!(CompiledFieldPath::parse("resources.18446744073709551616.name").is_err());
        assert!(CompiledFieldPath::parse("resources.99999999999999999999999.name").is_err());
        assert!(CompiledFieldPath::parse("resources.10001.name").is_err());
        assert!(CompiledFieldPath::parse("resources.10000.name").is_ok());
        assert!(CompiledFieldPath::parse("unmapped.items.10000.name").is_ok());
        assert!(CompiledFieldPath::parse("unmapped.items.10001.name").is_err());
        assert!(CompiledFieldPath::parse("unmapped.items.18446744073709551616.name").is_err());
        assert!(CompiledFieldPath::parse("unmapped.items.99999999999999999999999.name").is_err());

        // P2-18: Composite subject identity hashes complete raw components BEFORE any 512-byte
        // display truncation, and explicitly rejects components > 4096 bytes.
        let comp_payload: SpoolBaselineDefinitionsPayload = serde_json::from_value(json!({
            "revision": 32,
            "tenants": [{
                "tenant_id": "t1",
                "definitions": [{
                    "slug": "comp_long_id",
                    "mode": "categorical",
                    "spec": {
                        "schema_version": 2,
                        "match": { "class_uids": [6003] },
                        "subject": {
                            "fields": ["actor.user.name", "app_name"],
                            "join": " + ",
                            "normalizers": ["none", "lower"]
                        },
                        "object": { "fields": ["api.operation"] }
                    }
                }]
            }]
        }))
        .unwrap();
        let (compiled_comp, _) = CompiledBaselineDefinitions::compile(comp_payload).unwrap();
        let (_, idxs) = compiled_comp.matching_defs_for_class("t1", 6003).unwrap();
        let def = &compiled_comp.tenants.get("t1").unwrap().definitions[idxs[0]];

        let prefix600 = "a".repeat(600);
        let u1 = format!("{prefix600}-suffix-alpha");
        let u2 = format!("{prefix600}-suffix-beta");
        let ev1 = json!({"actor": {"user": {"name": u1}}, "app_name": "aws", "api": {"operation": "GetObject"}});
        let ev2 = json!({"actor": {"user": {"name": u2}}, "app_name": "aws", "api": {"operation": "GetObject"}});
        let obs1 = def.evaluate_many("aws_s3", ev1.as_object().unwrap());
        let obs2 = def.evaluate_many("aws_s3", ev2.as_object().unwrap());
        assert_eq!(obs1.len(), 1);
        assert_eq!(obs2.len(), 1);
        assert_ne!(
            obs1[0].subject, obs2[0].subject,
            "composite identities differing only past byte 512 MUST NOT collide!"
        );
        assert!(obs1[0].subject.len() <= MAX_EXTRACTED_VALUE_BYTES);
        assert!(obs1[0].subject_display.is_some());

        // Oversized component (> 4096 B) explicitly rejected rather than truncated.
        let huge = "z".repeat(MAX_RAW_COMPOSITE_COMPONENT_BYTES + 10);
        let ev_huge = json!({"actor": {"user": {"name": huge}}, "app_name": "aws", "api": {"operation": "GetObject"}});
        assert!(
            def.evaluate_many("aws_s3", ev_huge.as_object().unwrap()).is_empty(),
            "component exceeding MAX_RAW_COMPOSITE_COMPONENT_BYTES must be rejected explicitly"
        );
    }
}
