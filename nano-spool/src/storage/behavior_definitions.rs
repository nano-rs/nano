// SPDX-License-Identifier: AGPL-3.0-or-later

//! Dynamic Baselines Runtime Compiler, Validator & Single-Pass Evaluator for `nano-spool`.
//!
//! Compiles control-plane [`SpoolBaselineDefinitionsPayload`] snapshots into an immutable
//! [`CompiledBaselineDefinitions`] shared lock-free via `Arc<ArcSwap<CompiledBaselineDefinitions>>`
//! across ingest (`BehaviorDeltaAccumulator`), reduction (`BehaviorLedgerReducer`), live queries
//! (`BehaviorLedgerHandle`), and HTTP/PG control-plane sync.
//!
//! Hot-path guarantees:
//! - **Zero regex**: `match.where` supports strictly linear `O(n)` string/numeric/field predicates
//!   (`eq | neq | in | not_in | prefix | suffix | contains | contains_any | gt | gte | lt | lte | eq_field | neq_field | exists | not_exists`) — zero ReDoS surface.
//! - **Zero wasted traversal**: active custom definitions are pre-indexed per `(tenant, class_uid)`;
//!   records whose `class_uid` matches zero custom definitions pay ONE hash lookup (~5 ns) and ZERO
//!   JSON tree walks.
//! - **Anti-feedback loop**: `class_uid = 2004` (Detection Finding) and `class_uid = 2099`
//!   (Behavioral Deviation) are rejected at compile time.
//! - **Bounded caps**: per-tenant active cap (`128`), `class_uids` (`1..=16`), `source_types`
//!   (`<= 32`), `where` clauses (`<= 16`), `in`/`not_in` values (`<= 64`), field paths (`1..=8`
//!   segments), extracted string cap (`512` bytes), and clamped thresholds / edge budgets.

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
/// Maximum `where` clauses per definition.
pub const MAX_WHERE_CLAUSES: usize = 16;
/// Maximum values in an `in` / `not_in` clause.
pub const MAX_WHERE_IN_VALUES: usize = 64;
/// Maximum segments in a dot-path (`1..=8`).
pub const MAX_FIELD_PATH_SEGMENTS: usize = 8;
/// Maximum entries in `subject.fields` or `object.fields`.
pub const MAX_EXTRACTOR_FIELDS: usize = 6;
/// Maximum `|` fallback alternatives within a single field specification string.
pub const MAX_FALLBACK_ALTERNATIVES_PER_FIELD: usize = 6;
/// Maximum byte length of any extracted/normalized string or `where` literal value.
pub const MAX_EXTRACTED_VALUE_BYTES: usize = 512;
/// Maximum array elements fanned out per event when `object.fan_out == true`.
pub const MAX_OBJECT_FAN_OUT_VALUES: usize = 16;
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
}

impl CustomBaselineMode {
    pub const fn relation(self) -> BehaviorRelation {
        match self {
            Self::Categorical => BehaviorRelation::CustomCategorical,
            Self::RateBurst => BehaviorRelation::CustomRateBurst,
            Self::Volume => BehaviorRelation::CustomVolume,
            Self::Cardinality => BehaviorRelation::CustomCardinality,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Categorical => "categorical",
            Self::RateBurst => "rate_burst",
            Self::Volume => "volume",
            Self::Cardinality => "cardinality",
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

/// Declarative extraction, filtering, threshold, and resource-limit specification.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CustomBaselineSpecWire {
    #[serde(rename = "match")]
    pub r#match: CustomBaselineMatchWire,
    pub subject: CustomBaselineSubjectWire,
    #[serde(default)]
    pub object: Option<CustomBaselineObjectWire>,
    #[serde(default)]
    pub metric: Option<CustomBaselineMetricWire>,
    #[serde(default)]
    pub thresholds: CustomBaselineThresholdsWire,
    #[serde(default)]
    pub limits: CustomBaselineLimitsWire,
}

/// Record selection filter (`class_uids`, optional `source_types`, optional `where` predicates).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CustomBaselineMatchWire {
    #[serde(default)]
    pub class_uids: Vec<u32>,
    #[serde(default)]
    pub source_types: Vec<String>,
    #[serde(default, rename = "where")]
    pub r#where: Vec<CustomBaselineWhereClauseWire>,
}

/// One linear-time predicate inside `spec.match.where`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CustomBaselineWhereClauseWire {
    pub field: String,
    pub op: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
    #[serde(default)]
    pub values: Vec<Value>,
    #[serde(default)]
    pub case_sensitive: bool,
}

/// Subject extractor specification (`1..=6` dot-paths, optional `kind`, optional `normalizer`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CustomBaselineSubjectWire {
    #[serde(default)]
    pub fields: Vec<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub normalizer: Option<String>,
}

/// Object extractor specification (`fields`, optional `join` separator, optional `normalizer`,
/// optional `fan_out` for array-valued fields like `email.to[]`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CustomBaselineObjectWire {
    #[serde(default)]
    pub fields: Vec<String>,
    #[serde(default)]
    pub join: Option<String>,
    #[serde(default)]
    pub normalizer: Option<String>,
    #[serde(default)]
    pub fan_out: bool,
}

/// Numeric metric extractor specification (required for `volume` mode).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CustomBaselineMetricWire {
    pub field: String,
}

/// Clamped scoring thresholds for a custom baseline definition.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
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
        }
    }
}

/// Per-tenant edge budget limit for a custom baseline definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
            Self::CloudPrincipal => canonical_subject(raw)?,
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
        let capped = truncate_utf8_bytes(&norm, MAX_EXTRACTED_VALUE_BYTES);
        if capped.is_empty() {
            None
        } else {
            Some(capped.to_string())
        }
    }
}

/// Normalize an IPv4 address to `/24` or an IPv6 address to `/48`.
fn normalize_ip_subnet(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_matches(|c| c == '[' || c == ']' || c == '"' || c == '\'')
        .trim();
    if trimmed.is_empty() {
        return None;
    }
    let ip: IpAddr = trimmed
        .parse::<IpAddr>()
        .ok()
        .or_else(|| trimmed.parse::<SocketAddr>().ok().map(|sa| sa.ip()))?;
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            Some(format!("{a}.{b}.{c}.0/24"))
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            let masked = Ipv6Addr::new(segs[0], segs[1], segs[2], 0, 0, 0, 0, 0);
            Some(format!("{masked}/48"))
        }
    }
}

/// Extract the lowercased domain part after `@` from an email address.
fn normalize_email_domain(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_matches(|c| matches!(c, '<' | '>' | '"' | '\''))
        .trim();
    let (local, domain) = trimmed.split_once('@')?;
    let local = local.trim();
    let domain = domain.trim().trim_end_matches('.');
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || domain.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return None;
    }
    Some(domain.to_ascii_lowercase())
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

/// Lowercase a file path, normalize `\` -> `/`, and collapse volatile GUID, temp,
/// and user-profile directory tokens so identical modules/drivers group across hosts.
fn normalize_file_path(raw: &str) -> Option<String> {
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
                seg.parse::<usize>().ok()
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

/// Strictly non-regex linear-time `where` predicate operator.
#[derive(Debug, Clone, PartialEq)]
enum CompiledWhereOp {
    Eq(String),
    Neq(String),
    In(HashSet<String>),
    NotIn(HashSet<String>),
    Prefix(String),
    Suffix(String),
    Contains(String),
    ContainsAny(Vec<String>),
    Gt(f64),
    Gte(f64),
    Lt(f64),
    Lte(f64),
    EqField(CompiledFieldPath),
    NeqField(CompiledFieldPath),
    Exists,
    NotExists,
}

#[derive(Debug, Clone, PartialEq)]
struct CompiledWhereClause {
    path: CompiledFieldPath,
    op: CompiledWhereOp,
    case_sensitive: bool,
}

impl CompiledWhereClause {
    fn compile(wire: &CustomBaselineWhereClauseWire) -> Result<Self, String> {
        let path = CompiledFieldPath::parse(&wire.field)?;
        let op_str = wire.op.trim().to_ascii_lowercase();
        let cs = wire.case_sensitive;

        let fmt_val = |v: &Value| -> Result<String, String> {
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
            Ok(if cs { raw } else { raw.to_ascii_lowercase() })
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
            "suffix" => CompiledWhereOp::Suffix(single_target()?),
            "contains" => CompiledWhereOp::Contains(single_target()?),
            "contains_any" => CompiledWhereOp::ContainsAny(multi_targets_vec()?),
            "gt" => CompiledWhereOp::Gt(single_f64_target()?),
            "gte" => CompiledWhereOp::Gte(single_f64_target()?),
            "lt" => CompiledWhereOp::Lt(single_f64_target()?),
            "lte" => CompiledWhereOp::Lte(single_f64_target()?),
            "eq_field" => CompiledWhereOp::EqField(single_field_target()?),
            "neq_field" => CompiledWhereOp::NeqField(single_field_target()?),
            "exists" => CompiledWhereOp::Exists,
            "not_exists" => CompiledWhereOp::NotExists,
            other => {
                return Err(format!(
                    "unsupported where op {other:?}; allowed: eq, neq, in, not_in, prefix, suffix, contains, contains_any, gt, gte, lt, lte, eq_field, neq_field, exists, not_exists"
                ));
            }
        };

        Ok(Self {
            path,
            op,
            case_sensitive: cs,
        })
    }

    #[inline]
    fn matches(&self, root: &Map<String, Value>) -> bool {
        match &self.op {
            CompiledWhereOp::Exists => self.path.exists(root),
            CompiledWhereOp::NotExists => !self.path.exists(root),
            CompiledWhereOp::Eq(target) => self
                .extract_cmp(root)
                .is_some_and(|actual| actual == *target),
            CompiledWhereOp::Neq(target) => self
                .extract_cmp(root)
                .map_or(true, |actual| actual != *target),
            CompiledWhereOp::In(set) => self
                .extract_cmp(root)
                .is_some_and(|actual| set.contains(&actual)),
            CompiledWhereOp::NotIn(set) => self
                .extract_cmp(root)
                .map_or(true, |actual| !set.contains(&actual)),
            CompiledWhereOp::Prefix(pfx) => self
                .extract_cmp(root)
                .is_some_and(|actual| actual.starts_with(pfx.as_str())),
            CompiledWhereOp::Suffix(sfx) => self
                .extract_cmp(root)
                .is_some_and(|actual| actual.ends_with(sfx.as_str())),
            CompiledWhereOp::Contains(needle) => self
                .extract_cmp(root)
                .is_some_and(|actual| actual.contains(needle.as_str())),
            CompiledWhereOp::ContainsAny(needles) => self
                .extract_cmp(root)
                .is_some_and(|actual| needles.iter().any(|n| actual.contains(n.as_str()))),
            CompiledWhereOp::Gt(rhs) => self
                .path
                .extract_finite_f64(root)
                .is_some_and(|lhs| lhs > *rhs),
            CompiledWhereOp::Gte(rhs) => self
                .path
                .extract_finite_f64(root)
                .is_some_and(|lhs| lhs >= *rhs),
            CompiledWhereOp::Lt(rhs) => self
                .path
                .extract_finite_f64(root)
                .is_some_and(|lhs| lhs < *rhs),
            CompiledWhereOp::Lte(rhs) => self
                .path
                .extract_finite_f64(root)
                .is_some_and(|lhs| lhs <= *rhs),
            CompiledWhereOp::EqField(rhs_path) => {
                let lhs = self.extract_cmp_many(&self.path, root);
                let rhs = self.extract_cmp_many(rhs_path, root);
                !lhs.is_empty()
                    && !rhs.is_empty()
                    && lhs.iter().any(|l| rhs.iter().any(|r| l == r))
            }
            CompiledWhereOp::NeqField(rhs_path) => {
                let lhs = self.extract_cmp_many(&self.path, root);
                let rhs = self.extract_cmp_many(rhs_path, root);
                !lhs.is_empty()
                    && !rhs.is_empty()
                    && lhs.iter().any(|l| rhs.iter().any(|r| l != r))
            }
        }
    }

    #[inline]
    fn extract_cmp(&self, root: &Map<String, Value>) -> Option<String> {
        let s = self.path.extract_string(root)?;
        if self.case_sensitive {
            Some(s)
        } else {
            Some(s.to_ascii_lowercase())
        }
    }

    #[inline]
    fn extract_cmp_many(&self, path: &CompiledFieldPath, root: &Map<String, Value>) -> Vec<String> {
        let raw = path.extract_all_strings(root, MAX_OBJECT_FAN_OUT_VALUES);
        if self.case_sensitive {
            raw
        } else {
            raw.into_iter().map(|s| s.to_ascii_lowercase()).collect()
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
    },
    Join {
        chains: Vec<CompiledFallbackChain>,
        separator: String,
        normalizer: NormalizerKind,
        fan_out: bool,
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
    /// sorted deterministically BEFORE truncating to [`MAX_OBJECT_FAN_OUT_VALUES`].
    fn extract_many(&self, root: &Map<String, Value>) -> (Vec<String>, bool) {
        match self {
            Self::Constant(s) => (vec![s.clone()], false),
            Self::Fallback {
                chains,
                normalizer,
                fan_out,
            } => {
                if !*fan_out {
                    return (self.extract(root).into_iter().collect(), false);
                }
                for chain in chains {
                    let (vals, truncated) = chain.extract_all_normalized(
                        root,
                        *normalizer,
                        MAX_OBJECT_FAN_OUT_VALUES,
                    );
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
                let truncated = any_chain_truncated || deduped.len() > MAX_OBJECT_FAN_OUT_VALUES;
                let out: Vec<String> = deduped
                    .into_iter()
                    .take(MAX_OBJECT_FAN_OUT_VALUES)
                    .collect();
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
    pub object: String,
    pub metric_value: Option<f64>,
}

/// Immutable compiled custom dynamic baseline definition.
#[derive(Debug, Clone)]
pub struct CompiledCustomBaselineDef {
    pub slug: String,
    pub version: u32,
    pub name: String,
    pub family: String,
    pub mode: CustomBaselineMode,
    pub privileged: bool,
    pub enabled: bool,
    pub shadow: bool,
    pub class_uids: Vec<u32>,
    source_types: Option<HashSet<String>>,
    where_clauses: Vec<CompiledWhereClause>,
    subject_chains: Vec<CompiledFallbackChain>,
    subject_normalizer: NormalizerKind,
    object_extractor: CompiledObjectExtractor,
    metric_chain: Option<CompiledFallbackChain>,
    pub thresholds: CustomBaselineThresholdsWire,
    pub max_edges_per_tenant: usize,
    fan_out_truncated: Arc<AtomicU64>,
}

impl CompiledCustomBaselineDef {
    /// Number of events evaluated by this definition whose `fan_out` object list exceeded
    /// [`MAX_OBJECT_FAN_OUT_VALUES`] (16) and was deterministically sorted & truncated.
    pub fn fan_out_truncated_count(&self) -> u64 {
        self.fan_out_truncated.load(Ordering::Relaxed)
    }
    /// Evaluate `source_types`, `where` clauses, `subject`, `object`, and (for `volume`) `metric`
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

    /// Evaluate `source_types`, `where` clauses, `subject`, `object` (supporting `fan_out: true`
    /// capped at [`MAX_OBJECT_FAN_OUT_VALUES`]), and (for `volume`) `metric` in one linear pass.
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
        let mut subject = None;
        for chain in &self.subject_chains {
            if let Some(s) = chain.extract_normalized(root, self.subject_normalizer) {
                subject = Some(s);
                break;
            }
        }
        let Some(subject) = subject else {
            return Vec::new();
        };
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
                object,
                metric_value,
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

    // Match: where clauses (<= 16, NO regex!)
    if wire.spec.r#match.r#where.len() > MAX_WHERE_CLAUSES {
        return Err(format!(
            "match.where exceeds maximum of {MAX_WHERE_CLAUSES} clauses"
        ));
    }
    let mut where_clauses = Vec::with_capacity(wire.spec.r#match.r#where.len());
    for clause_wire in &wire.spec.r#match.r#where {
        where_clauses.push(CompiledWhereClause::compile(clause_wire)?);
    }

    // Subject: 1..=6 fallback dot-paths (with optional `|` fallback chains)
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

    // Object: required for `categorical` and `cardinality`, optional for `rate_burst` ("*") and `volume` (`metric.field`).
    let object_extractor = match &wire.spec.object {
        Some(obj_wire) if !obj_wire.fields.is_empty() => {
            if obj_wire.fields.len() > MAX_EXTRACTOR_FIELDS {
                return Err(format!(
                    "object.fields must contain 1..={MAX_EXTRACTOR_FIELDS} items (got {})",
                    obj_wire.fields.len()
                ));
            }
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
                    }
                }
                None => CompiledObjectExtractor::Fallback {
                    chains,
                    normalizer,
                    fan_out: obj_wire.fan_out,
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
            CustomBaselineMode::RateBurst => CompiledObjectExtractor::Constant("*".to_string()),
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
    };
    let max_edges_per_tenant = wire.spec.limits.max_edges_per_tenant.clamp(100, 250_000);

    Ok(CompiledCustomBaselineDef {
        slug: wire.slug.clone(),
        version: wire.version,
        name: wire.name.clone(),
        family: family_norm,
        mode: wire.mode,
        privileged: wire.privileged,
        enabled: wire.enabled,
        shadow: wire.shadow,
        class_uids,
        source_types,
        where_clauses,
        subject_chains,
        subject_normalizer,
        object_extractor,
        metric_chain,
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

        // Regex operator rejected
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
                    r#match: CustomBaselineMatchWire {
                        class_uids: vec![6003],
                        source_types: Vec::new(),
                        r#where: Vec::new(),
                    },
                    subject: CustomBaselineSubjectWire {
                        fields: vec!["actor.user.name".to_string()],
                        kind: None,
                        normalizer: None,
                    },
                    object: None,
                    metric: None,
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
                                    { "field": "email.attachment", "op": "suffix", "value": ".zip" }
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
                "attachment": "docs.ZIP"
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
                "attachment": "archive.zip"
            }
        });
        let multi_send_shuffled = json!({
            "class_uid": 4009,
            "email": {
                "from": "alice@corp.com",
                "to": rcpts_shuffled_with_dups,
                "subject": "Monthly Invoice",
                "size": "4096",
                "attachment": "archive.zip"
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
                "attachment": "archive.zip"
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
}
