// SPDX-License-Identifier: AGPL-3.0-or-later

//! Declarative Continuous Baseline Definitions, Built-in Catalog, `baselines.main`
//! Starter Pack Parser, PostgreSQL Repository, and `nano-spool` Push Payload (`2.7.3 GA`).
//!
//! # Architecture
//! - **Built-in Catalog (`origin = 'builtin'`)**: All 41 native `BehaviorRelation` lanes
//!   from `nano-spool`. Idempotently seeded per tenant (`ON CONFLICT DO NOTHING`) so
//!   operators can toggle `enabled` and `shadow` at runtime without redeploying.
//! - **Signed Channel Packs (`origin = 'channel'`)**: YAML baseline packs delivered via
//!   the `baselines.main` Ed25519-signed content channel (`nano-rs/baselines`), with a
//!   bundled 8-pack starter fallback (`BUNDLED_STARTER_PACK_FILES`) when the remote channel
//!   is unpublished or offline. Re-syncing updates upstream specs while preserving operator
//!   `enabled` and `shadow` overrides.
//! - **Custom Definitions (`origin = 'custom'`)**: Analyst-authored declarative OCSF
//!   `X -> Y`, cardinality fan-out, rate-burst, and volume baselines validated strictly
//!   against recursive finding/deviation loops (`2004`/`2099`), field-path caps, and a
//!   per-tenant cap of 128 active custom/channel definitions.
//! - **Authoritative Push**: `build_spool_push_payload` serializes all tenants' built-in
//!   toggles and enabled custom/channel specs into the exact `PUT /internal/baseline/definitions`
//!   and `nanostore_control_state` (`domain = 'baseline_definitions'`) wire contract.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use nanosiem_core::nanostore_control_plane::is_undefined_table_error;

/// Canonical content channel ID for signed first-party baseline packs.
pub const BASELINES_CONTENT_CHANNEL_ID: &str = "baselines.main";

/// Hard ceiling on active (enabled) custom + channel definitions per tenant.
pub const MAX_CUSTOM_OR_CHANNEL_DEFINITIONS_PER_TENANT: usize = 128;

/// Hard ceiling on total stored custom definitions per tenant (enabled or disabled)
/// to prevent unbounded metadata growth.
pub const MAX_TOTAL_CUSTOM_DEFINITIONS_PER_TENANT: usize = 256;

/// OCSF class UIDs strictly banned in baseline match specs to prevent recursive
/// detection-finding (`2004`) and behavioral-deviation (`2099`) feedback loops.
pub const FORBIDDEN_BASELINE_CLASS_UIDS: &[u32] = &[2004, 2099];

/// Canonical behavioral family identifiers shared across core, API, spool, and web UI.
pub const ALLOWED_BASELINE_FAMILIES: &[&str] = &[
    "cloud_iam",
    "identity",
    "process",
    "web_api",
    "network",
    "file",
    "registry",
    "custom",
];

pub const MAX_SLUG_LEN: usize = 64;
pub const MAX_NAME_LEN: usize = 160;
pub const MAX_DESCRIPTION_LEN: usize = 1_000;
pub const MAX_CLASS_UIDS: usize = 16;
pub const MAX_SOURCE_TYPES: usize = 32;
pub const MAX_WHERE_CLAUSES: usize = 16;
pub const MAX_WHERE_DEPTH: usize = 2;
pub const MAX_WHERE_IN_VALUES: usize = 64;
pub const MAX_WHERE_VALUE_LEN: usize = 512;
pub const MAX_REGEX_PATTERN_LEN: usize = 256;
pub const MAX_REGEX_CLAUSES_PER_DEFINITION: usize = 4;
pub const MAX_REGEX_COMPILED_SIZE_BYTES: usize = 64 * 1024;
pub const MAX_REGEX_DFA_SIZE_BYTES: usize = 64 * 1024;
pub const MAX_REGEX_NEST_LIMIT: u32 = 32;
pub const DEFAULT_OBJECT_FAN_OUT: u32 = 16;
pub const MAX_OBJECT_FAN_OUT_CAP: u32 = 64;
pub const BASELINE_SPEC_SCHEMA_VERSION_V1: u32 = 1;
pub const BASELINE_SPEC_SCHEMA_VERSION_V2: u32 = 2;
pub const MAX_SUPPORTED_BASELINE_SCHEMA_VERSION: u32 = BASELINE_SPEC_SCHEMA_VERSION_V2;
pub const BASELINE_ENGINE_VERSION: (u32, u32, u32) = (2, 7, 4);
pub const BASELINE_ENGINE_VERSION_STR: &str = "2.7.4";
pub const MAX_PATH_SEGMENTS: usize = 8;
pub const MAX_FALLBACK_PATHS: usize = 6;
pub const MAX_SUBJECT_FIELDS: usize = 6;
pub const MAX_OBJECT_FIELDS: usize = 4;
pub const MIN_MIN_ACTIVE_DAYS: u32 = 1;
pub const MIN_PRIVILEGED_MIN_ACTIVE_DAYS: u32 = 0;
pub const MAX_MIN_ACTIVE_DAYS: u32 = 90;
pub const MIN_SURPRISE_FLOOR_BITS: f64 = 1.0;
pub const MAX_SURPRISE_FLOOR_BITS: f64 = 30.0;
pub const MIN_FANOUT_THRESHOLD: u32 = 2;
/// Aligned 1:1 with `nano-spool`'s 512-object per-subject cardinality tracking cap so every
/// accepted `fanout_threshold` is reachable at runtime.
pub const MAX_FANOUT_THRESHOLD: u32 = 512;
pub const MIN_BURST_MULTIPLIER: f64 = 1.5;
pub const MAX_BURST_MULTIPLIER: f64 = 100.0;
pub const MIN_BURST_FLOOR: f64 = 1.0;
/// Unified burst floor cap (`1e12` = 1 TiB / 1T units), matching `nano-spool` and the UI's
/// 10 MiB (`10_485_760`) data-volume preset across all burst/volume modes.
pub const MAX_BURST_FLOOR: f64 = 1_000_000_000_000.0;
pub const MAX_RATE_BURST_FLOOR: f64 = MAX_BURST_FLOOR;
pub const MAX_VOLUME_BURST_FLOOR: f64 = MAX_BURST_FLOOR;
pub const MIN_EDGES_PER_TENANT: u32 = 100;
pub const MAX_EDGES_PER_TENANT: u32 = 250_000;
/// Maximum serialized JSON size (bytes) for a single baseline definition `spec` (`16 KiB`).
pub const MAX_SPEC_JSON_BYTES: usize = 16 * 1024;
/// Maximum total serialized JSON size (bytes) for one `PUT /internal/baseline/definitions`
/// cross-tenant push payload (`12 MiB`, staying safely below `nano-spool`'s body limit).
pub const MAX_SPOOL_PUSH_PAYLOAD_BYTES: usize = 12 * 1024 * 1024;

/// Origin of a baseline definition row.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum BaselineDefinitionOrigin {
    Builtin,
    Channel,
    Custom,
}

impl BaselineDefinitionOrigin {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Builtin => "builtin",
            Self::Channel => "channel",
            Self::Custom => "custom",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "builtin" => Some(Self::Builtin),
            "channel" => Some(Self::Channel),
            "custom" => Some(Self::Custom),
            _ => None,
        }
    }
}

/// Statistical scoring mode of a baseline definition.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum BaselineDefinitionMode {
    Categorical,
    RateBurst,
    Volume,
    Cardinality,
    Ratio,
}

impl BaselineDefinitionMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Categorical => "categorical",
            Self::RateBurst => "rate_burst",
            Self::Volume => "volume",
            Self::Cardinality => "cardinality",
            Self::Ratio => "ratio",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "categorical" => Some(Self::Categorical),
            "rate_burst" => Some(Self::RateBurst),
            "volume" => Some(Self::Volume),
            "cardinality" => Some(Self::Cardinality),
            "ratio" => Some(Self::Ratio),
            _ => None,
        }
    }
}

/// Predicate operator supported inside `BaselineMatchSpec::where_clauses` and `any_of`.
///
/// **Ordinal stability**: Variants `0..=15` (`Eq` through `NotExists`) preserve their exact
/// v2.7.3 declaration order; Engine v2 variants (`Or`, `SuffixAny`, `Regex`) are appended.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum BaselineWhereOp {
    Eq,
    Neq,
    In,
    NotIn,
    Prefix,
    #[serde(alias = "ends_with")]
    Suffix,
    Contains,
    ContainsAny,
    Gt,
    Gte,
    Lt,
    Lte,
    #[serde(alias = "field_eq")]
    EqField,
    #[serde(alias = "field_ne")]
    NeqField,
    Exists,
    NotExists,
    /// Disjunction group (`any_of` / `or`): matches if at least one child clause in `any_of` holds.
    #[default]
    #[serde(alias = "any_of")]
    Or,
    /// Engine v2 suffix list match (`ends_with` any of `values`).
    SuffixAny,
    /// Engine v2 bounded-cost regex match (pre-compiled with strict NFA/DFA caps).
    Regex,
}

/// Canonicalizer applied to extracted subject or object field values.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum BaselineNormalizer {
    #[default]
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

fn scalar_json_to_string(v: serde_json::Value) -> Result<String, String> {
    match v {
        serde_json::Value::String(s) => Ok(s),
        serde_json::Value::Number(n) => Ok(n.to_string()),
        serde_json::Value::Bool(b) => Ok(if b { "true" } else { "false" }.to_string()),
        other => Err(format!(
            "expected scalar string, number, or boolean value; got {other}"
        )),
    }
}

fn deserialize_opt_scalar_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt = Option::<serde_json::Value>::deserialize(deserializer)?;
    match opt {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => scalar_json_to_string(v)
            .map(Some)
            .map_err(serde::de::Error::custom),
    }
}

fn deserialize_vec_scalar_strings<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = Vec::<serde_json::Value>::deserialize(deserializer)?;
    raw.into_iter()
        .map(|v| scalar_json_to_string(v).map_err(serde::de::Error::custom))
        .collect()
}

/// Single event filter clause (or `any_of` disjunction group) inside `match.where`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BaselineWhereClause {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub field: String,
    #[serde(default)]
    pub op: BaselineWhereOp,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_scalar_string"
    )]
    pub value: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_vec_scalar_strings"
    )]
    pub values: Vec<String>,
    #[serde(default)]
    pub case_sensitive: bool,
    /// Optional Engine v2 normalizer applied to extracted field value(s) before predicate evaluation
    /// (including both sides of `eq_field` / `neq_field`, e.g. `email_domain` on `email.from != email.to`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normalizer: Option<BaselineNormalizer>,
    /// Engine v2 disjunction children (`OR`): when non-empty (with `op == Or`), at least one child
    /// clause must match. Depth is strictly bounded to [`MAX_WHERE_DEPTH`] (`2`).
    #[serde(default, skip_serializing_if = "Vec::is_empty", alias = "or")]
    #[schema(no_recursion)]
    pub any_of: Vec<BaselineWhereClause>,
}

/// Event matching selector for a declarative baseline definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BaselineMatchSpec {
    pub class_uids: Vec<u32>,
    #[serde(default)]
    pub source_types: Vec<String>,
    #[serde(default, rename = "where")]
    pub where_clauses: Vec<BaselineWhereClause>,
    /// Optional Engine v2 top-level disjunction (`OR`): when non-empty, at least one clause in
    /// `any_of` must match in addition to all AND clauses in `where`.
    #[serde(default, skip_serializing_if = "Vec::is_empty", alias = "or")]
    pub any_of: Vec<BaselineWhereClause>,
}

fn default_subject_kind() -> String {
    "entity".to_string()
}

/// Subject extraction specification (the `X` in `X -> Y`).
///
/// - When `join` is `None` (v1 default), `fields` acts as a fallback list (first non-empty field wins).
/// - When `join` is `Some(sep)` (Engine v2 composite subject), ALL entries in `fields` (`>= 2`)
///   are extracted, normalized (using `normalizers[i]` if provided else `normalizer`), verified
///   non-null/non-empty, and joined deterministically with `sep` (e.g. `user + app`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BaselineSubjectSpec {
    pub fields: Vec<String>,
    #[serde(default = "default_subject_kind")]
    pub kind: String,
    #[serde(default)]
    pub normalizer: BaselineNormalizer,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub normalizers: Vec<BaselineNormalizer>,
}

/// Object extraction specification (the `Y` in `X -> Y` for categorical / cardinality lanes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BaselineObjectSpec {
    pub fields: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join: Option<String>,
    #[serde(default)]
    pub normalizer: BaselineNormalizer,
    /// When `true`, array-valued object fields (e.g. `email.to[]`) fan out into up to
    /// `max_fan_out.unwrap_or(16)` individual `X -> Y` observations per event (hard ceiling 64).
    #[serde(default)]
    pub fan_out: bool,
    /// Optional Engine v2 per-event fan-out ceiling (`1..=64`, default `16`). Requires `fan_out: true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_fan_out: Option<u32>,
}

/// Numeric metric extraction specification for `volume` baselines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BaselineMetricSpec {
    pub field: String,
}

const fn default_ratio_min_denominator() -> f64 {
    20.0
}
const fn default_ratio_laplace_alpha() -> f64 {
    1.0
}
const fn default_ratio_min_multiplier() -> f64 {
    3.0
}
const fn default_ratio_window_secs() -> u32 {
    3600
}

/// Paired numerator/denominator specification for Engine v2 `ratio` mode baselines
/// (e.g., `deletes:reads`, `failed:total`, `egress:ingress`).
///
/// Supports either:
/// - **Event-predicate counters**: `numerator_where` (and optional `denominator_where`; if
///   omitted every matched event increments the denominator by `1.0`), OR
/// - **Paired numeric fields**: `numerator_field` + `denominator_field` (e.g.
///   `traffic.bytes_out` / `traffic.bytes_in`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BaselineRatioSpec {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub numerator_where: Vec<BaselineWhereClause>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denominator_where: Vec<BaselineWhereClause>,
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

const fn default_min_active_days() -> u32 {
    3
}
const fn default_surprise_floor_bits() -> f64 {
    6.0
}
const fn default_fanout_threshold() -> u32 {
    10
}
const fn default_burst_multiplier() -> f64 {
    4.0
}
const fn default_burst_floor() -> f64 {
    10.0
}
const fn default_fleet_common_damping() -> bool {
    true
}
const fn default_max_edges_per_tenant() -> u32 {
    50_000
}

/// Statistical thresholds controlling warm-up, surprise floor, fan-out, and burst detection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BaselineThresholdsSpec {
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
    #[serde(default = "default_fleet_common_damping")]
    pub fleet_common_damping: bool,
    /// Controls which tenure counter gates `min_active_days`:
    /// - `None` or `Some("definition")` (default): active days observed under this definition.
    /// - `Some("global_subject")`: `max(definition_active_days, global_subject_active_days)` so a
    ///   mature user's first-ever rare SaaS/vault/email action scores immediately.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenure_scope: Option<String>,
    /// Optional Engine v2 rolling cumulative window (`7` or `30` days) for slow-and-low volume
    /// baselines (requires `schema_version: 2`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rolling_window_days: Option<u32>,
}

impl Default for BaselineThresholdsSpec {
    fn default() -> Self {
        Self {
            min_active_days: default_min_active_days(),
            surprise_floor_bits: default_surprise_floor_bits(),
            fanout_threshold: default_fanout_threshold(),
            burst_multiplier: default_burst_multiplier(),
            burst_floor: default_burst_floor(),
            fleet_common_damping: default_fleet_common_damping(),
            tenure_scope: None,
            rolling_window_days: None,
        }
    }
}

/// Memory and state-cardinality bounds enforced by `nano-spool`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BaselineLimitsSpec {
    #[serde(default = "default_max_edges_per_tenant")]
    pub max_edges_per_tenant: u32,
}

impl Default for BaselineLimitsSpec {
    fn default() -> Self {
        Self {
            max_edges_per_tenant: default_max_edges_per_tenant(),
        }
    }
}

const fn default_schema_version_v1() -> u32 {
    BASELINE_SPEC_SCHEMA_VERSION_V1
}

fn is_schema_version_v1(v: &u32) -> bool {
    *v == BASELINE_SPEC_SCHEMA_VERSION_V1
}

/// Complete declarative specification (`snake_case` wire format shared with `nanosiem-web`
/// and `nano-spool` `PUT /internal/baseline/definitions`).
///
/// # Version Gating (Engine v1 vs v2)
/// - `schema_version` defaults to `1` so all v1 packs (`deploy/baselines-pack/*.yaml`) continue
///   to parse, validate, and evaluate identically with zero edits.
/// - Specs using Engine v2 features (`any_of`/`OR`, `regex`, `suffix_any`, `where[].normalizer`,
///   composite subjects via `subject.join`/`subject.normalizers`, or `object.max_fan_out`) MUST
///   declare `schema_version: 2` (and optionally `engine_min_version: "2.7.4"`).
/// - Strict `#[serde(deny_unknown_fields)]` prevents silently dropping unrecognized future fields.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BaselineDefinitionSpec {
    #[serde(
        default = "default_schema_version_v1",
        skip_serializing_if = "is_schema_version_v1"
    )]
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_min_version: Option<String>,
    #[serde(rename = "match")]
    pub match_spec: BaselineMatchSpec,
    pub subject: BaselineSubjectSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object: Option<BaselineObjectSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric: Option<BaselineMetricSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ratio: Option<BaselineRatioSpec>,
    #[serde(default)]
    pub thresholds: BaselineThresholdsSpec,
    #[serde(default)]
    pub limits: BaselineLimitsSpec,
}

impl BaselineDefinitionSpec {
    /// Return the list of Engine v2-only features used by this spec (empty for pure v1 specs).
    pub fn v2_features_used(&self) -> Vec<&'static str> {
        let mut features: Vec<&'static str> = Vec::new();
        let mut add = |name: &'static str| {
            if !features.contains(&name) {
                features.push(name);
            }
        };
        if !self.match_spec.any_of.is_empty() {
            add("match.any_of");
        }
        fn inspect_where(clauses: &[BaselineWhereClause], add: &mut impl FnMut(&'static str)) {
            for c in clauses {
                if c.op == BaselineWhereOp::Or || !c.any_of.is_empty() {
                    add("match.where.any_of");
                }
                if c.op == BaselineWhereOp::Regex {
                    add("match.where.regex");
                }
                if c.op == BaselineWhereOp::SuffixAny {
                    add("match.where.suffix_any");
                }
                if c.normalizer.is_some() {
                    add("match.where.normalizer");
                }
                if !c.any_of.is_empty() {
                    inspect_where(&c.any_of, add);
                }
            }
        }
        inspect_where(&self.match_spec.where_clauses, &mut add);
        inspect_where(&self.match_spec.any_of, &mut add);
        if self.subject.join.is_some() {
            add("subject.join");
        }
        if !self.subject.normalizers.is_empty() {
            add("subject.normalizers");
        }
        if self
            .object
            .as_ref()
            .is_some_and(|o| o.max_fan_out.is_some())
        {
            add("object.max_fan_out");
        }
        if self.ratio.is_some() {
            add("ratio");
        }
        if self.thresholds.rolling_window_days.is_some() {
            add("thresholds.rolling_window_days");
        }
        features
    }
}

/// Parse a strict `MAJOR.MINOR.PATCH` engine version requirement string.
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
            "Invalid engine_min_version '{raw}': expected strict 'MAJOR.MINOR.PATCH' (e.g. '{BASELINE_ENGINE_VERSION_STR}')"
        ));
    }
    let major = major_s
        .parse::<u32>()
        .map_err(|_| format!("Invalid major version in engine_min_version '{raw}'"))?;
    let minor = minor_s
        .parse::<u32>()
        .map_err(|_| format!("Invalid minor version in engine_min_version '{raw}'"))?;
    let patch = patch_s
        .parse::<u32>()
        .map_err(|_| format!("Invalid patch version in engine_min_version '{raw}'"))?;
    Ok((major, minor, patch))
}

/// Compile a bounded-cost regular expression for `match.where` (`op: regex`), enforcing
/// pattern length, NFA size, DFA cache size, and AST nesting depth ceilings so one pack
/// can never cause pathological compile-time or ingest-time CPU/RAM overhead.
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
        .map_err(|e| format!("invalid or over-budget regex pattern '{pattern}': {e}"))
}

// =============================================================================
// Built-in 41-Relation Catalog (1:1 with `nano_spool::storage::behavior_ledger::BehaviorRelation`)
// =============================================================================

/// Static descriptor for one native built-in baseline relation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuiltinBaselineEntry {
    pub slug: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub family: &'static str,
    pub mode: BaselineDefinitionMode,
    pub privileged: bool,
    pub default_enabled: bool,
    pub default_shadow: bool,
}

/// All 41 native built-in continuous baseline relations (excluding the 4 reserved
/// `custom.*` forward-compatibility slots).
///
/// Exact defaults: `default_enabled: true` for all 41; `default_shadow: true` for the
/// 4 high-volume shadow lanes (`web.client_cluster_route`, `network.host_destination`,
/// `network.host_bytes_out`, `network.domain_subdomain_cardinality` — matching
/// `nano-spool`'s `BehaviorRelation::is_shadow()`) and `false` for the other 37.
pub const BUILTIN_BASELINE_CATALOG: &[BuiltinBaselineEntry] = &[
    // --- Cloud & IAM (6) ---
    BuiltinBaselineEntry {
        slug: "cloud.principal_op_family",
        name: "Cloud operation family",
        description: "Tracks each cloud principal's habitual API operation families across cloud audit logs.",
        family: "cloud_iam",
        mode: BaselineDefinitionMode::Categorical,
        privileged: false,
        default_enabled: true,
        default_shadow: false,
    },
    BuiltinBaselineEntry {
        slug: "cloud.principal_service",
        name: "Cloud service access",
        description: "Flags when a cloud IAM principal invokes a cloud service outside its historical baseline.",
        family: "cloud_iam",
        mode: BaselineDefinitionMode::Categorical,
        privileged: false,
        default_enabled: true,
        default_shadow: false,
    },
    BuiltinBaselineEntry {
        slug: "cloud.principal_region",
        name: "Cloud region activity",
        description: "Detects cloud principals issuing API calls from previously unseen cloud regions.",
        family: "cloud_iam",
        mode: BaselineDefinitionMode::Categorical,
        privileged: false,
        default_enabled: true,
        default_shadow: false,
    },
    BuiltinBaselineEntry {
        slug: "cloud.privileged_op",
        name: "Privileged cloud operation",
        description: "Monitors sensitive IAM, KMS, audit-tampering, and secrets operations per principal with privileged novelty budgets.",
        family: "cloud_iam",
        mode: BaselineDefinitionMode::Categorical,
        privileged: true,
        default_enabled: true,
        default_shadow: false,
    },
    BuiltinBaselineEntry {
        slug: "cloud.denied_ops_per_hour",
        name: "Denied cloud API burst",
        description: "Detects sudden spikes in access-denied cloud API calls indicative of IAM permission enumeration.",
        family: "cloud_iam",
        mode: BaselineDefinitionMode::RateBurst,
        privileged: true,
        default_enabled: true,
        default_shadow: false,
    },
    BuiltinBaselineEntry {
        slug: "cloud.principal_src_ip",
        name: "Cloud caller source IP",
        description: "Flags cloud principals authenticating or issuing API requests from novel external source IPs.",
        family: "cloud_iam",
        mode: BaselineDefinitionMode::Categorical,
        privileged: true,
        default_enabled: true,
        default_shadow: false,
    },
    // --- Identity & Auth (14) ---
    BuiltinBaselineEntry {
        slug: "auth.user_asn",
        name: "User sign-in ASN",
        description: "Tracks each user's habitual autonomous systems (ASNs) during authentication events.",
        family: "identity",
        mode: BaselineDefinitionMode::Categorical,
        privileged: false,
        default_enabled: true,
        default_shadow: false,
    },
    BuiltinBaselineEntry {
        slug: "auth.user_country",
        name: "User sign-in country",
        description: "Flags user sign-ins originating from countries outside the account's established baseline.",
        family: "identity",
        mode: BaselineDefinitionMode::Categorical,
        privileged: false,
        default_enabled: true,
        default_shadow: false,
    },
    BuiltinBaselineEntry {
        slug: "auth.user_device",
        name: "User sign-in device",
        description: "Detects users authenticating from previously unseen endpoints or device fingerprints.",
        family: "identity",
        mode: BaselineDefinitionMode::Categorical,
        privileged: false,
        default_enabled: true,
        default_shadow: false,
    },
    BuiltinBaselineEntry {
        slug: "auth.user_app",
        name: "User application sign-in",
        description: "Baselines which SaaS and enterprise applications each user habitually signs into.",
        family: "identity",
        mode: BaselineDefinitionMode::Categorical,
        privileged: false,
        default_enabled: true,
        default_shadow: false,
    },
    BuiltinBaselineEntry {
        slug: "auth.user_mfa_method",
        name: "User MFA method change",
        description: "Alerts when a user authenticates with a novel or downgraded MFA factor.",
        family: "identity",
        mode: BaselineDefinitionMode::Categorical,
        privileged: true,
        default_enabled: true,
        default_shadow: false,
    },
    BuiltinBaselineEntry {
        slug: "auth.failure_ratio",
        name: "Authentication failure spike",
        description: "Detects abnormal increases in failed authentication ratio for an account.",
        family: "identity",
        mode: BaselineDefinitionMode::RateBurst,
        privileged: false,
        default_enabled: true,
        default_shadow: false,
    },
    BuiltinBaselineEntry {
        slug: "auth.password_spray",
        name: "Password spray fan-out",
        description: "Identifies a source IP failing authentication across an unusual number of distinct user accounts.",
        family: "identity",
        mode: BaselineDefinitionMode::Cardinality,
        privileged: false,
        default_enabled: true,
        default_shadow: false,
    },
    BuiltinBaselineEntry {
        slug: "auth.credential_stuffing",
        name: "Credential stuffing burst",
        description: "Flags high-velocity authentication failures targeting an account or identity endpoint.",
        family: "identity",
        mode: BaselineDefinitionMode::RateBurst,
        privileged: false,
        default_enabled: true,
        default_shadow: false,
    },
    BuiltinBaselineEntry {
        slug: "auth.user_auth_path",
        name: "Abnormal authentication path",
        description: "Detects accounts switching to unusual auth protocols or bypassing SSO/MFA via direct password logon.",
        family: "identity",
        mode: BaselineDefinitionMode::Categorical,
        privileged: true,
        default_enabled: true,
        default_shadow: false,
    },
    BuiltinBaselineEntry {
        slug: "auth.src_ip_saas_fanout",
        name: "Multi-SaaS IP pivot",
        description: "Flags a single source IP authenticating across multiple SaaS applications and user accounts outside baseline.",
        family: "identity",
        mode: BaselineDefinitionMode::Cardinality,
        privileged: true,
        default_enabled: true,
        default_shadow: false,
    },
    BuiltinBaselineEntry {
        slug: "auth.nonstandard_device_name",
        name: "Non-standard device hostname",
        description: "Detects authentications from hostnames that deviate from the fleet's lexical naming pattern.",
        family: "identity",
        mode: BaselineDefinitionMode::Categorical,
        privileged: false,
        default_enabled: true,
        default_shadow: false,
    },
    BuiltinBaselineEntry {
        slug: "auth.nonexistent_user_probe",
        name: "Unknown user enumeration",
        description: "Detects sources probing multiple non-existent usernames during authentication.",
        family: "identity",
        mode: BaselineDefinitionMode::Cardinality,
        privileged: false,
        default_enabled: true,
        default_shadow: false,
    },
    BuiltinBaselineEntry {
        slug: "auth.user_spn_fanout",
        name: "Kerberos SPN fan-out",
        description: "Detects a user requesting Kerberos service tickets for an anomalous number of SPNs (Kerberoasting).",
        family: "identity",
        mode: BaselineDefinitionMode::Cardinality,
        privileged: true,
        default_enabled: true,
        default_shadow: false,
    },
    BuiltinBaselineEntry {
        slug: "auth.privileged_group_change",
        name: "Privileged group membership change",
        description: "Flags additions or modifications to high-privilege directory and admin groups.",
        family: "identity",
        mode: BaselineDefinitionMode::Categorical,
        privileged: true,
        default_enabled: true,
        default_shadow: false,
    },
    // --- Process (5) ---
    BuiltinBaselineEntry {
        slug: "process.host_process",
        name: "Host process execution",
        description: "Baselines which process binaries routinely execute on each host.",
        family: "process",
        mode: BaselineDefinitionMode::Categorical,
        privileged: false,
        default_enabled: true,
        default_shadow: false,
    },
    BuiltinBaselineEntry {
        slug: "process.user_process",
        name: "User process execution",
        description: "Tracks which process binaries each user habitually runs across endpoints.",
        family: "process",
        mode: BaselineDefinitionMode::Categorical,
        privileged: false,
        default_enabled: true,
        default_shadow: false,
    },
    BuiltinBaselineEntry {
        slug: "process.host_parent_child",
        name: "Parent-to-child process tree",
        description: "Flags unusual parent-to-child process spawn pairs on endpoints.",
        family: "process",
        mode: BaselineDefinitionMode::Categorical,
        privileged: false,
        default_enabled: true,
        default_shadow: false,
    },
    BuiltinBaselineEntry {
        slug: "process.host_cmdline_skeleton",
        name: "Command-line skeleton",
        description: "Baselines structural command-line templates per host to catch novel LOLBins and high-perplexity launchers.",
        family: "process",
        mode: BaselineDefinitionMode::Categorical,
        privileged: false,
        default_enabled: true,
        default_shadow: false,
    },
    BuiltinBaselineEntry {
        slug: "process.host_file_hash",
        name: "Host binary hash",
        description: "Tracks habitual executable SHA-256 hashes observed running on each host.",
        family: "process",
        mode: BaselineDefinitionMode::Categorical,
        privileged: false,
        default_enabled: true,
        default_shadow: false,
    },
    // --- Web & API (6) ---
    BuiltinBaselineEntry {
        slug: "web.principal_route",
        name: "Principal HTTP route",
        description: "Baselines which normalized HTTP routes each authenticated principal accesses.",
        family: "web_api",
        mode: BaselineDefinitionMode::Categorical,
        privileged: false,
        default_enabled: true,
        default_shadow: false,
    },
    BuiltinBaselineEntry {
        slug: "web.route_rate",
        name: "HTTP route request rate burst",
        description: "Detects 5-minute request rate spikes on admitted web and API routes.",
        family: "web_api",
        mode: BaselineDefinitionMode::RateBurst,
        privileged: false,
        default_enabled: true,
        default_shadow: false,
    },
    BuiltinBaselineEntry {
        slug: "web.route_discarded_id_cardinality",
        name: "Route ID enumeration (IDOR)",
        description: "Flags anomalous distinct path-ID cardinality on admitted API routes indicative of IDOR scraping.",
        family: "web_api",
        mode: BaselineDefinitionMode::Cardinality,
        privileged: false,
        default_enabled: true,
        default_shadow: false,
    },
    BuiltinBaselineEntry {
        slug: "web.route_query_param",
        name: "Novel route query parameter",
        description: "Detects previously unseen query parameter names sent to admitted HTTP routes.",
        family: "web_api",
        mode: BaselineDefinitionMode::Categorical,
        privileged: false,
        default_enabled: true,
        default_shadow: false,
    },
    BuiltinBaselineEntry {
        slug: "web.route_status_waf_bot",
        name: "Route WAF / bot score shift",
        description: "Flags sharp increases in WAF blocks or low bot-score ratios on admitted web routes.",
        family: "web_api",
        mode: BaselineDefinitionMode::RateBurst,
        privileged: false,
        default_enabled: true,
        default_shadow: false,
    },
    BuiltinBaselineEntry {
        slug: "web.client_cluster_route",
        name: "Client cluster route access",
        description: "Tracks anonymous edge client clusters (ASN + JA4/UA family) accessing normalized web routes.",
        family: "web_api",
        mode: BaselineDefinitionMode::Categorical,
        privileged: false,
        default_enabled: true,
        default_shadow: true,
    },
    // --- Network & DNS (8) ---
    BuiltinBaselineEntry {
        slug: "network.host_destination",
        name: "Host outbound destination",
        description: "Baselines external domains and destination endpoints contacted by each host.",
        family: "network",
        mode: BaselineDefinitionMode::Categorical,
        privileged: false,
        default_enabled: true,
        default_shadow: true,
    },
    BuiltinBaselineEntry {
        slug: "network.host_bytes_out",
        name: "Host outbound bytes spike",
        description: "Detects anomalous outbound byte transfer spikes per host and destination.",
        family: "network",
        mode: BaselineDefinitionMode::Volume,
        privileged: false,
        default_enabled: true,
        default_shadow: true,
    },
    BuiltinBaselineEntry {
        slug: "network.domain_subdomain_cardinality",
        name: "Domain subdomain fan-out",
        description: "Detects sudden spikes in distinct subdomains under a registered domain (DNS tunneling / OAST).",
        family: "network",
        mode: BaselineDefinitionMode::Cardinality,
        privileged: false,
        default_enabled: true,
        default_shadow: true,
    },
    BuiltinBaselineEntry {
        slug: "network.host_internal_lateral",
        name: "Internal lateral / IMDS access",
        description: "Flags unusual internal peer fan-out or cloud metadata service (IMDS) access from a host.",
        family: "network",
        mode: BaselineDefinitionMode::Cardinality,
        privileged: true,
        default_enabled: true,
        default_shadow: false,
    },
    BuiltinBaselineEntry {
        slug: "dns.host_nxdomain_novel",
        name: "Novel DNS NXDOMAIN probe",
        description: "Detects hosts generating novel or high-perplexity NXDOMAIN queries indicative of DGA or C2 fallback.",
        family: "network",
        mode: BaselineDefinitionMode::Cardinality,
        privileged: false,
        default_enabled: true,
        default_shadow: false,
    },
    BuiltinBaselineEntry {
        slug: "dns.host_rare_query_type",
        name: "Rare DNS query record type",
        description: "Flags hosts issuing uncommon DNS record types (TXT, NULL, AXFR, IXFR) outside baseline.",
        family: "network",
        mode: BaselineDefinitionMode::Categorical,
        privileged: true,
        default_enabled: true,
        default_shadow: false,
    },
    BuiltinBaselineEntry {
        slug: "network.process_destination",
        name: "Process-to-destination connection",
        description: "Baselines external destinations contacted by specific processes on each host.",
        family: "network",
        mode: BaselineDefinitionMode::Categorical,
        privileged: false,
        default_enabled: true,
        default_shadow: false,
    },
    BuiltinBaselineEntry {
        slug: "network.host_external_port",
        name: "Host external destination port",
        description: "Detects hosts initiating outbound network connections to previously unseen external ports.",
        family: "network",
        mode: BaselineDefinitionMode::Categorical,
        privileged: false,
        default_enabled: true,
        default_shadow: false,
    },
    // --- File (1) ---
    BuiltinBaselineEntry {
        slug: "file.host_sensitive_or_burst",
        name: "Sensitive file access or mutation burst",
        description: "Flags access to sensitive credential/secret paths or sudden high-volume file modification bursts on a host.",
        family: "file",
        mode: BaselineDefinitionMode::RateBurst,
        privileged: true,
        default_enabled: true,
        default_shadow: false,
    },
    // --- Registry (1) ---
    BuiltinBaselineEntry {
        slug: "registry.host_persistence",
        name: "Host persistence key or scheduled task",
        description: "Detects novel modifications to Windows persistence registry keys and startup locations per host.",
        family: "registry",
        mode: BaselineDefinitionMode::Categorical,
        privileged: true,
        default_enabled: true,
        default_shadow: false,
    },
    // --- Temporal, Cadence & Sequence Dimensions (3 — v2.7.3-rc.5) ---
    BuiltinBaselineEntry {
        slug: "temporal.off_hours_privileged",
        name: "Off-hours privileged or dormant reactivation",
        description: "Detects privileged or sensitive actions outside an account's 168-hour circadian schedule (DST-safe ±1h margin, 24x7 service-account exempt) or after 30+ days of dormancy.",
        family: "identity",
        mode: BaselineDefinitionMode::Categorical,
        privileged: true,
        default_enabled: true,
        default_shadow: false,
    },
    BuiltinBaselineEntry {
        slug: "process.cadence_automation_burst",
        name: "Machine-cadence or rapid automation burst",
        description: "Detects robotic low-variance inter-arrival execution cadence or sudden 60-second distinct-operation bursts on historically human-paced subjects.",
        family: "process",
        mode: BaselineDefinitionMode::RateBurst,
        privileged: false,
        default_enabled: true,
        default_shadow: false,
    },
    BuiltinBaselineEntry {
        slug: "sequence.transition_rare",
        name: "Rare ordered behavioral sequence transition",
        description: "Models short-window (<=10 min) ordered behavioral bi-gram transitions per actor and elevates curated high-risk kill-chain transitions above surprise threshold.",
        family: "process",
        mode: BaselineDefinitionMode::Categorical,
        privileged: false,
        default_enabled: true,
        default_shadow: true,
    },
    BuiltinBaselineEntry {
        slug: "temporal.source_absence",
        name: "Log source or heartbeat absence",
        description: "Learns expected reporting cadence per log source or host and alerts when an established active telemetry source goes silent past its learned grace interval.",
        family: "network",
        mode: BaselineDefinitionMode::RateBurst,
        privileged: false,
        default_enabled: true,
        default_shadow: false,
    },
    // --- Behavioral Sequence Signals (2 - v2.7.4 NAN-6168) ---
    BuiltinBaselineEntry {
        slug: "sequence.access_denied_then_priv_success",
        name: "Probe followed by privileged success",
        description: "Detects two or more distinct denied operations followed within 15 minutes by a privileged successful operation for the same entity.",
        family: "cloud_iam",
        mode: BaselineDefinitionMode::Categorical,
        privileged: true,
        default_enabled: true,
        default_shadow: false,
    },
    BuiltinBaselineEntry {
        slug: "sequence.rare_op_transition",
        name: "Rare Markov operation transition",
        description: "Models per-entity and per-tenant Markov operation bigrams with burn-in gating to detect rare operation jumps alongside unary novelty.",
        family: "cloud_iam",
        mode: BaselineDefinitionMode::Categorical,
        privileged: false,
        default_enabled: true,
        default_shadow: false,
    },
];

/// Embedded starter first-party baseline pack YAML files matching `nano-rs/baselines`.
/// Used as a clean fallback by `POST /api/baselines/definitions/sync` when `baselines.main`
/// is unpublished or unreachable in air-gapped / pre-publish environments.
pub const BUNDLED_STARTER_PACK_FILES: &[(&str, &str)] = &[
    (
        "snowflake_schema_fanout.yaml",
        include_str!("../../deploy/baselines-pack/snowflake_schema_fanout.yaml"),
    ),
    (
        "erp_sap_bulk_export.yaml",
        include_str!("../../deploy/baselines-pack/erp_sap_bulk_export.yaml"),
    ),
    (
        "ci_github_secret_access.yaml",
        include_str!("../../deploy/baselines-pack/ci_github_secret_access.yaml"),
    ),
    (
        "idp_breakglass_admin_login.yaml",
        include_str!("../../deploy/baselines-pack/idp_breakglass_admin_login.yaml"),
    ),
    (
        "s3_cross_account_exfil.yaml",
        include_str!("../../deploy/baselines-pack/s3_cross_account_exfil.yaml"),
    ),
    (
        "k8s_pod_exec_egress.yaml",
        include_str!("../../deploy/baselines-pack/k8s_pod_exec_egress.yaml"),
    ),
    (
        "dns_txt_null_tunneling.yaml",
        include_str!("../../deploy/baselines-pack/dns_txt_null_tunneling.yaml"),
    ),
    (
        "saas_oauth_app_consent_rare.yaml",
        include_str!("../../deploy/baselines-pack/saas_oauth_app_consent_rare.yaml"),
    ),
    (
        "m365_mailbox_takeover.yaml",
        include_str!("../../deploy/baselines-pack/m365_mailbox_takeover.yaml"),
    ),
    (
        "saas_file_exfil_burst.yaml",
        include_str!("../../deploy/baselines-pack/saas_file_exfil_burst.yaml"),
    ),
    (
        "ad_workstation_lateral_logon.yaml",
        include_str!("../../deploy/baselines-pack/ad_workstation_lateral_logon.yaml"),
    ),
    (
        "pam_vault_secret_retrieval_burst.yaml",
        include_str!("../../deploy/baselines-pack/pam_vault_secret_retrieval_burst.yaml"),
    ),
    (
        "email_outbound_recipient_burst.yaml",
        include_str!("../../deploy/baselines-pack/email_outbound_recipient_burst.yaml"),
    ),
    (
        "edr_lsass_process_access_actor.yaml",
        include_str!("../../deploy/baselines-pack/edr_lsass_process_access_actor.yaml"),
    ),
    (
        "endpoint_driver_module_load_rare.yaml",
        include_str!("../../deploy/baselines-pack/endpoint_driver_module_load_rare.yaml"),
    ),
    (
        "gcp_bigquery_export_burst.yaml",
        include_str!("../../deploy/baselines-pack/gcp_bigquery_export_burst.yaml"),
    ),
    (
        "slack_file_export_burst.yaml",
        include_str!("../../deploy/baselines-pack/slack_file_export_burst.yaml"),
    ),
];

/// True if `slug` matches any built-in native relation slug.
pub fn is_builtin_slug(slug: &str) -> bool {
    BUILTIN_BASELINE_CATALOG.iter().any(|entry| entry.slug == slug)
}

// =============================================================================
// Validation & YAML Parsing
// =============================================================================

/// Legacy UDM root prefixes strictly prohibited in OCSF baseline definitions (`CLAUDE.md`
/// OCSF-only invariant).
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

/// Validate a single OCSF dot-path (`1..=8` segments of `[a-zA-Z0-9_]+`).
///
/// Rejects legacy UDM root segments and checks membership against the embedded OCSF 1.9 / 1.10
/// schema registry (`ocsf_registry::is_known`), permitting OCSF `unmapped.*`, `ext.*`, and
/// operational event columns (`source_type`, `timestamp`, `time_dt`, `id`, `metadata.log_source`).
pub fn is_valid_ocsf_dot_path(path: &str) -> bool {
    if path.is_empty() || path.len() > 128 {
        return false;
    }
    let mut seg_count = 0usize;
    let mut first_seg: Option<&str> = None;
    for seg in path.split('.') {
        seg_count += 1;
        if seg_count == 1 {
            first_seg = Some(seg);
        }
        if seg.is_empty()
            || seg.len() > 64
            || seg_count > MAX_PATH_SEGMENTS
            || !seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return false;
        }
        // P2-20: Validate numeric array index segments against `0..=MAX_OCSF_ARRAY_INDEX`
        // BEFORE the `unmapped.*` early return so `unmapped.items.18446744073709551616.name`
        // and `unmapped.items.10001.name` fail with 1:1 parity across core and spool.
        if seg.bytes().all(|b| b.is_ascii_digit()) {
            let Ok(idx) = seg.parse::<usize>() else {
                return false;
            };
            if idx > nanosiem_core::schema::ocsf_registry::MAX_OCSF_ARRAY_INDEX {
                return false;
            }
        }
    }
    if seg_count < 1 {
        return false;
    }
    let root = first_seg.unwrap_or("");
    if FORBIDDEN_LEGACY_UDM_ROOTS
        .iter()
        .any(|u| root.eq_ignore_ascii_case(u))
    {
        return false;
    }
    if root.eq_ignore_ascii_case("unmapped") {
        return seg_count >= 2;
    }
    nanosiem_core::schema::ocsf_registry::is_known_with_array_indices(path)
}

/// Validate a subject/object field expression supporting `|` fallback chains
/// (e.g., `"actor.user.name|user.name"`), where each branch is a valid dot-path.
pub fn is_valid_field_expr(expr: &str) -> bool {
    if expr.is_empty() || expr.len() > 256 {
        return false;
    }
    let mut count = 0usize;
    for branch in expr.split('|') {
        count += 1;
        if count > MAX_FALLBACK_PATHS || !is_valid_ocsf_dot_path(branch.trim()) {
            return false;
        }
    }
    count >= 1
}

/// Validate a custom or channel baseline slug (`1..=64` chars, lowercase ASCII
/// `[a-z0-9_-]`, no `custom.` prefix, no collision with built-in slugs).
pub fn validate_custom_slug(slug: &str) -> Result<(), String> {
    if slug.is_empty() {
        return Err("Baseline slug must not be empty".into());
    }
    if slug.len() > MAX_SLUG_LEN {
        return Err(format!("Baseline slug exceeds {MAX_SLUG_LEN} characters"));
    }
    if slug.starts_with("custom.") {
        return Err("Custom baseline slug must not start with 'custom.'".into());
    }
    if is_builtin_slug(slug) {
        return Err(format!(
            "Baseline slug '{slug}' collides with a built-in baseline relation"
        ));
    }
    if !slug
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err(format!(
            "Invalid baseline slug '{slug}': use lowercase ASCII letters, digits, '_' or '-'"
        ));
    }
    Ok(())
}

/// Validate `family`, `name`, and `description` metadata fields.
pub fn validate_definition_metadata(
    name: &str,
    description: &str,
    family: &str,
) -> Result<(), String> {
    let trimmed_name = name.trim();
    if trimmed_name.is_empty() {
        return Err("Baseline definition name must not be empty".into());
    }
    if trimmed_name.chars().count() > MAX_NAME_LEN {
        return Err(format!(
            "Baseline definition name exceeds {MAX_NAME_LEN} characters"
        ));
    }
    if description.chars().count() > MAX_DESCRIPTION_LEN {
        return Err(format!(
            "Baseline definition description exceeds {MAX_DESCRIPTION_LEN} characters"
        ));
    }
    if !ALLOWED_BASELINE_FAMILIES.contains(&family) {
        return Err(format!(
            "Invalid baseline family '{family}': expected one of {}",
            ALLOWED_BASELINE_FAMILIES.join(", ")
        ));
    }
    Ok(())
}

/// Strictly validate a declarative baseline definition slug, scoring mode, and spec
/// (non-privileged defaults: requires `thresholds.min_active_days >= 1`).
pub fn validate_baseline_definition_spec(
    slug: &str,
    mode: BaselineDefinitionMode,
    spec: &BaselineDefinitionSpec,
) -> Result<(), String> {
    validate_baseline_definition_spec_for(slug, mode, false, spec)
}

/// Strictly validate a declarative baseline definition slug, scoring mode, privilege flag,
/// and spec. Privileged definitions allow `thresholds.min_active_days == 0` so a tenured
/// user's first-ever rare privileged action (OAuth consent, M365 inbox rule, break-glass
/// login, K8s exec) is scored immediately rather than silently absorbed into baseline.
pub fn validate_baseline_definition_spec_for(
    slug: &str,
    mode: BaselineDefinitionMode,
    privileged: bool,
    spec: &BaselineDefinitionSpec,
) -> Result<(), String> {
    validate_custom_slug(slug)?;

    // 0. Schema & engine version gating (Engine v1 vs v2).
    if spec.schema_version == 0 || spec.schema_version > MAX_SUPPORTED_BASELINE_SCHEMA_VERSION {
        return Err(format!(
            "Unsupported baseline schema_version {}: this engine supports schema_version 1..={MAX_SUPPORTED_BASELINE_SCHEMA_VERSION}",
            spec.schema_version
        ));
    }
    if let Some(ref min_ver_raw) = spec.engine_min_version {
        let min_ver = parse_engine_version(min_ver_raw)?;
        if min_ver > BASELINE_ENGINE_VERSION {
            return Err(format!(
                "Baseline definition requires engine_min_version >= '{min_ver_raw}', but current engine version is '{BASELINE_ENGINE_VERSION_STR}'"
            ));
        }
    }
    let mut v2_features = spec.v2_features_used();
    if mode == BaselineDefinitionMode::Ratio && !v2_features.contains(&"mode.ratio") {
        v2_features.push("mode.ratio");
    }
    if !v2_features.is_empty() && spec.schema_version < BASELINE_SPEC_SCHEMA_VERSION_V2 {
        return Err(format!(
            "Baseline definition uses Engine v2 feature(s) [{}]; set schema_version: 2 (and optionally engine_min_version: \"{BASELINE_ENGINE_VERSION_STR}\") so older v1 engines cannot silently misread this pack",
            v2_features.join(", ")
        ));
    }

    // 1. match.class_uids
    if spec.match_spec.class_uids.is_empty() || spec.match_spec.class_uids.len() > MAX_CLASS_UIDS {
        return Err(format!(
            "match.class_uids must contain 1..={MAX_CLASS_UIDS} OCSF class UIDs"
        ));
    }
    for &uid in &spec.match_spec.class_uids {
        if uid == 0 {
            return Err("match.class_uids must contain positive OCSF class UIDs".into());
        }
        if FORBIDDEN_BASELINE_CLASS_UIDS.contains(&uid) {
            return Err(format!(
                "match.class_uids cannot include forbidden class_uid {uid} (prevents recursive finding/deviation loops)"
            ));
        }
    }

    // 2. match.source_types
    if spec.match_spec.source_types.len() > MAX_SOURCE_TYPES {
        return Err(format!(
            "match.source_types cannot exceed {MAX_SOURCE_TYPES} entries"
        ));
    }
    for st in &spec.match_spec.source_types {
        let trimmed = st.trim();
        if trimmed.is_empty()
            || trimmed.len() > 128
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'/'))
        {
            return Err(format!("Invalid source_type '{st}' in match.source_types"));
        }
    }

    // 3. match.where & match.any_of (bounded total clauses, depth, and regex budget)
    let mut total_leaf_clauses = 0usize;
    let mut total_regex_clauses = 0usize;
    validate_where_clause_list(
        &spec.match_spec.where_clauses,
        "match.where",
        0,
        &mut total_leaf_clauses,
        &mut total_regex_clauses,
    )?;
    if !spec.match_spec.any_of.is_empty() {
        validate_where_clause_list(
            &spec.match_spec.any_of,
            "match.any_of",
            1,
            &mut total_leaf_clauses,
            &mut total_regex_clauses,
        )?;
    }

    // 4. subject (fallback list or Engine v2 composite subject via `join`)
    if spec.subject.fields.is_empty() || spec.subject.fields.len() > MAX_SUBJECT_FIELDS {
        return Err(format!(
            "subject.fields must contain 1..={MAX_SUBJECT_FIELDS} valid OCSF paths"
        ));
    }
    for f in &spec.subject.fields {
        if !is_valid_field_expr(f) {
            return Err(format!(
                "subject.fields entry '{f}' is not a valid OCSF field path or fallback chain"
            ));
        }
    }
    if let Some(ref join) = spec.subject.join {
        if join.is_empty() || join.len() > 8 || join.chars().any(|c| c.is_control()) {
            return Err(
                "subject.join must be 1..=8 non-control characters for composite subjects".into(),
            );
        }
        if spec.subject.fields.len() < 2 {
            return Err(
                "subject.join composite subjects require at least 2 entries in subject.fields"
                    .into(),
            );
        }
    }
    if !spec.subject.normalizers.is_empty() {
        if spec.subject.join.is_none() {
            return Err(
                "subject.normalizers is only supported for composite subjects with subject.join"
                    .into(),
            );
        }
        if spec.subject.normalizers.len() != spec.subject.fields.len() {
            return Err(format!(
                "subject.normalizers length ({}) must match subject.fields length ({})",
                spec.subject.normalizers.len(),
                spec.subject.fields.len()
            ));
        }
    }
    let subj_kind = spec.subject.kind.trim();
    if subj_kind.is_empty()
        || subj_kind.len() > 32
        || !subj_kind
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err(format!(
            "Invalid subject.kind '{}': use 1..=32 lowercase ASCII chars [a-z0-9_-]",
            spec.subject.kind
        ));
    }

    // 5. object (required for categorical & cardinality)
    match (&spec.object, mode) {
        (None, BaselineDefinitionMode::Categorical | BaselineDefinitionMode::Cardinality) => {
            return Err(format!(
                "object is required for '{}' baseline mode",
                mode.as_str()
            ));
        }
        (Some(obj), _) => {
            if obj.fields.is_empty() || obj.fields.len() > MAX_OBJECT_FIELDS {
                return Err(format!(
                    "object.fields must contain 1..={MAX_OBJECT_FIELDS} valid OCSF paths"
                ));
            }
            for f in &obj.fields {
                if !is_valid_field_expr(f) {
                    return Err(format!(
                        "object.fields entry '{f}' is not a valid OCSF field path or fallback chain"
                    ));
                }
            }
            if let Some(ref join) = obj.join {
                if join.len() > 8 {
                    return Err("object.join cannot exceed 8 characters".into());
                }
            }
            if mode == BaselineDefinitionMode::Ratio
                && (obj.fan_out || obj.max_fan_out.is_some())
            {
                return Err(
                    "object.fan_out / object.max_fan_out is not supported for 'ratio' baseline mode (ratio aggregates once per event per subject)"
                        .into(),
                );
            }
            if let Some(cap) = obj.max_fan_out {
                if !obj.fan_out {
                    return Err("object.max_fan_out requires object.fan_out: true".into());
                }
                if !(1..=MAX_OBJECT_FAN_OUT_CAP).contains(&cap) {
                    return Err(format!(
                        "object.max_fan_out must be in 1..={MAX_OBJECT_FAN_OUT_CAP} (got {cap})"
                    ));
                }
            }
        }
        (None, _) => {}
    }

    // 6. metric (required for volume; supports `|` fallback chains matching nano-spool)
    match (&spec.metric, mode) {
        (None, BaselineDefinitionMode::Volume) => {
            return Err("metric.field is required for 'volume' baseline mode".into());
        }
        (Some(metric), _) => {
            if !is_valid_field_expr(&metric.field) {
                return Err(format!(
                    "metric.field '{}' is not a valid OCSF field path or fallback chain",
                    metric.field
                ));
            }
        }
        (None, _) => {}
    }

    // 6b. ratio (required for `ratio` mode: either predicate counters or paired numeric fields)
    match (&spec.ratio, mode) {
        (None, BaselineDefinitionMode::Ratio) => {
            return Err("ratio spec is required for 'ratio' baseline mode".into());
        }
        (Some(ratio), _) => {
            let has_pred = !ratio.numerator_where.is_empty();
            let has_fields =
                ratio.numerator_field.is_some() && ratio.denominator_field.is_some();
            if !has_pred && !has_fields {
                return Err(
                    "ratio requires either numerator_where predicates or both numerator_field and denominator_field"
                        .into(),
                );
            }
            if ratio.numerator_field.is_some() != ratio.denominator_field.is_some() {
                return Err(
                    "ratio numerator_field and denominator_field must either both be set or both be omitted"
                        .into(),
                );
            }
            if let Some(ref nf) = ratio.numerator_field {
                if !is_valid_field_expr(nf) {
                    return Err(format!(
                        "ratio.numerator_field '{nf}' is not a valid OCSF field path or fallback chain"
                    ));
                }
            }
            if let Some(ref df) = ratio.denominator_field {
                if !is_valid_field_expr(df) {
                    return Err(format!(
                        "ratio.denominator_field '{df}' is not a valid OCSF field path or fallback chain"
                    ));
                }
            }
            // Share the single definition-wide leaf (`<= 16`) and regex (`<= 4`) budget across
            // `match.where`, `match.any_of`, `ratio.numerator_where`, and `ratio.denominator_where`.
            if !ratio.numerator_where.is_empty() {
                validate_where_clause_list(
                    &ratio.numerator_where,
                    "ratio.numerator_where",
                    0,
                    &mut total_leaf_clauses,
                    &mut total_regex_clauses,
                )?;
            }
            if !ratio.denominator_where.is_empty() {
                validate_where_clause_list(
                    &ratio.denominator_where,
                    "ratio.denominator_where",
                    0,
                    &mut total_leaf_clauses,
                    &mut total_regex_clauses,
                )?;
            }
            if !ratio.min_denominator.is_finite()
                || !(1.0..=1_000_000.0).contains(&ratio.min_denominator)
            {
                return Err("ratio.min_denominator must be finite and in 1..=1000000".into());
            }
            if !ratio.laplace_alpha.is_finite() || !(0.01..=100.0).contains(&ratio.laplace_alpha) {
                return Err("ratio.laplace_alpha must be finite and in 0.01..=100".into());
            }
            if !ratio.min_ratio_multiplier.is_finite()
                || !(1.25..=100.0).contains(&ratio.min_ratio_multiplier)
            {
                return Err("ratio.min_ratio_multiplier must be finite and in 1.25..=100".into());
            }
            if !(60..=604_800).contains(&ratio.window_secs) {
                return Err("ratio.window_secs must be in 60..=604800".into());
            }
        }
        (None, _) => {}
    }

    // 7. thresholds
    let t = &spec.thresholds;
    let min_active_days_floor = if privileged {
        MIN_PRIVILEGED_MIN_ACTIVE_DAYS
    } else {
        MIN_MIN_ACTIVE_DAYS
    };
    if !(min_active_days_floor..=MAX_MIN_ACTIVE_DAYS).contains(&t.min_active_days) {
        return Err(format!(
            "thresholds.min_active_days must be in {min_active_days_floor}..={MAX_MIN_ACTIVE_DAYS}"
        ));
    }
    if !t.surprise_floor_bits.is_finite()
        || !(MIN_SURPRISE_FLOOR_BITS..=MAX_SURPRISE_FLOOR_BITS).contains(&t.surprise_floor_bits)
    {
        return Err(format!(
            "thresholds.surprise_floor_bits must be a finite number in {MIN_SURPRISE_FLOOR_BITS}..={MAX_SURPRISE_FLOOR_BITS}"
        ));
    }
    if !(MIN_FANOUT_THRESHOLD..=MAX_FANOUT_THRESHOLD).contains(&t.fanout_threshold) {
        return Err(format!(
            "thresholds.fanout_threshold must be in {MIN_FANOUT_THRESHOLD}..={MAX_FANOUT_THRESHOLD}"
        ));
    }
    if !t.burst_multiplier.is_finite()
        || !(MIN_BURST_MULTIPLIER..=MAX_BURST_MULTIPLIER).contains(&t.burst_multiplier)
    {
        return Err(format!(
            "thresholds.burst_multiplier must be a finite number in {MIN_BURST_MULTIPLIER}..={MAX_BURST_MULTIPLIER}"
        ));
    }
    if !t.burst_floor.is_finite()
        || !(MIN_BURST_FLOOR..=MAX_BURST_FLOOR).contains(&t.burst_floor)
    {
        return Err(format!(
            "thresholds.burst_floor must be a finite number in {MIN_BURST_FLOOR}..={MAX_BURST_FLOOR}"
        ));
    }
    if let Some(ref scope) = t.tenure_scope {
        let norm_scope = scope.trim().to_ascii_lowercase();
        if !matches!(norm_scope.as_str(), "definition" | "global_subject") {
            return Err(format!(
                "thresholds.tenure_scope '{scope}' must be 'definition' or 'global_subject'"
            ));
        }
    }
    if let Some(win_days) = t.rolling_window_days {
        if !matches!(win_days, 7 | 30) {
            return Err(format!(
                "thresholds.rolling_window_days must be 7 or 30 (got {win_days})"
            ));
        }
        if mode != BaselineDefinitionMode::Volume {
            return Err(
                "thresholds.rolling_window_days is only supported for 'volume' baseline mode"
                    .into(),
            );
        }
    }

    // 8. limits
    if !(MIN_EDGES_PER_TENANT..=MAX_EDGES_PER_TENANT).contains(&spec.limits.max_edges_per_tenant) {
        return Err(format!(
            "limits.max_edges_per_tenant must be in {MIN_EDGES_PER_TENANT}..={MAX_EDGES_PER_TENANT}"
        ));
    }

    // 9. serialized spec JSON size bound (<= 16 KiB) to prevent oversized control-plane payloads.
    let serialized_len = serde_json::to_vec(spec)
        .map_err(|e| format!("failed to serialize baseline spec: {e}"))?
        .len();
    if serialized_len > MAX_SPEC_JSON_BYTES {
        return Err(format!(
            "Baseline definition spec JSON ({serialized_len} bytes) exceeds maximum of {MAX_SPEC_JSON_BYTES} bytes"
        ));
    }

    Ok(())
}

fn validate_where_clause_list(
    clauses: &[BaselineWhereClause],
    path_label: &str,
    depth: usize,
    total_leaf_clauses: &mut usize,
    total_regex_clauses: &mut usize,
) -> Result<(), String> {
    if depth > MAX_WHERE_DEPTH {
        return Err(format!(
            "{path_label} exceeds maximum nesting depth of {MAX_WHERE_DEPTH}"
        ));
    }
    if clauses.len() > MAX_WHERE_CLAUSES {
        return Err(format!(
            "{path_label} cannot exceed {MAX_WHERE_CLAUSES} clauses"
        ));
    }
    for (idx, clause) in clauses.iter().enumerate() {
        let label = format!("{path_label}[{idx}]");
        if clause.op == BaselineWhereOp::Or {
            if clause.any_of.is_empty() {
                return Err(format!(
                    "{label} requires either a leaf 'op' or a non-empty 'any_of' clause list"
                ));
            }
            if !clause.field.is_empty()
                || clause.value.is_some()
                || !clause.values.is_empty()
                || clause.normalizer.is_some()
            {
                return Err(format!(
                    "{label} (any_of/or) must not specify 'field', 'value', 'values', or 'normalizer'"
                ));
            }
            validate_where_clause_list(
                &clause.any_of,
                &format!("{label}.any_of"),
                depth + 1,
                total_leaf_clauses,
                total_regex_clauses,
            )?;
            continue;
        }
        if !clause.any_of.is_empty() {
            return Err(format!(
                "{label} ({:?}) cannot combine leaf 'op' with 'any_of'",
                clause.op
            ));
        }
        *total_leaf_clauses += 1;
        if *total_leaf_clauses > MAX_WHERE_CLAUSES {
            return Err(format!(
                "baseline definition predicates exceed maximum total of {MAX_WHERE_CLAUSES} leaf clauses"
            ));
        }
        if !is_valid_ocsf_dot_path(&clause.field) {
            return Err(format!(
                "{label}.field '{}' is not a valid OCSF dot-path",
                clause.field
            ));
        }
        match clause.op {
            BaselineWhereOp::Eq
            | BaselineWhereOp::Neq
            | BaselineWhereOp::Prefix
            | BaselineWhereOp::Suffix
            | BaselineWhereOp::Contains => {
                if !clause.values.is_empty() {
                    return Err(format!(
                        "{label} ({:?}) must specify 'value', not 'values'",
                        clause.op
                    ));
                }
                let Some(val) = clause.value.as_deref() else {
                    return Err(format!(
                        "{label} ({:?}) requires a non-empty 'value'",
                        clause.op
                    ));
                };
                if val.is_empty() || val.len() > MAX_WHERE_VALUE_LEN {
                    return Err(format!(
                        "{label}.value must be 1..={MAX_WHERE_VALUE_LEN} bytes"
                    ));
                }
            }
            BaselineWhereOp::Regex => {
                if !clause.values.is_empty() {
                    return Err(format!(
                        "{label} (Regex) must specify 'value', not 'values'"
                    ));
                }
                let Some(val) = clause.value.as_deref() else {
                    return Err(format!("{label} (Regex) requires a non-empty 'value'"));
                };
                *total_regex_clauses += 1;
                if *total_regex_clauses > MAX_REGEX_CLAUSES_PER_DEFINITION {
                    return Err(format!(
                        "{label} exceeds maximum of {MAX_REGEX_CLAUSES_PER_DEFINITION} regex clauses per definition"
                    ));
                }
                compile_bounded_baseline_regex(val, clause.case_sensitive)
                    .map_err(|e| format!("{label}: {e}"))?;
            }
            BaselineWhereOp::In
            | BaselineWhereOp::NotIn
            | BaselineWhereOp::ContainsAny
            | BaselineWhereOp::SuffixAny => {
                if clause.value.is_some() {
                    return Err(format!(
                        "{label} ({:?}) must specify 'values', not 'value'",
                        clause.op
                    ));
                }
                if clause.values.is_empty() || clause.values.len() > MAX_WHERE_IN_VALUES {
                    return Err(format!(
                        "{label} ({:?}) requires 1..={MAX_WHERE_IN_VALUES} entries in 'values'",
                        clause.op
                    ));
                }
                for v in &clause.values {
                    if v.is_empty() || v.len() > MAX_WHERE_VALUE_LEN {
                        return Err(format!(
                            "{label}.values entries must be 1..={MAX_WHERE_VALUE_LEN} bytes"
                        ));
                    }
                }
            }
            BaselineWhereOp::Gt
            | BaselineWhereOp::Gte
            | BaselineWhereOp::Lt
            | BaselineWhereOp::Lte => {
                if clause.normalizer.is_some() {
                    return Err(format!(
                        "{label} ({:?}) does not accept 'normalizer' on numeric comparisons",
                        clause.op
                    ));
                }
                if !clause.values.is_empty() {
                    return Err(format!(
                        "{label} ({:?}) must specify numeric 'value', not 'values'",
                        clause.op
                    ));
                }
                let Some(val) = clause.value.as_deref() else {
                    return Err(format!(
                        "{label} ({:?}) requires a finite numeric 'value'",
                        clause.op
                    ));
                };
                match val.trim().parse::<f64>() {
                    Ok(n) if n.is_finite() => {}
                    _ => {
                        return Err(format!(
                            "{label}.value '{val}' for {:?} must be a finite number",
                            clause.op
                        ));
                    }
                }
            }
            BaselineWhereOp::EqField | BaselineWhereOp::NeqField => {
                if !clause.values.is_empty() {
                    return Err(format!(
                        "{label} ({:?}) must specify target OCSF dot-path in 'value', not 'values'",
                        clause.op
                    ));
                }
                let Some(val) = clause.value.as_deref() else {
                    return Err(format!(
                        "{label} ({:?}) requires a valid OCSF dot-path in 'value'",
                        clause.op
                    ));
                };
                if !is_valid_ocsf_dot_path(val.trim()) {
                    return Err(format!(
                        "{label}.value '{val}' for {:?} is not a valid OCSF dot-path",
                        clause.op
                    ));
                }
            }
            BaselineWhereOp::Exists | BaselineWhereOp::NotExists => {
                if clause.value.is_some() || !clause.values.is_empty() || clause.normalizer.is_some()
                {
                    return Err(format!(
                        "{label} ({:?}) does not accept 'value', 'values', or 'normalizer'",
                        clause.op
                    ));
                }
            }
            BaselineWhereOp::Or => unreachable!(),
        }
    }
    Ok(())
}

fn default_true() -> bool {
    true
}

/// Parsed first-party YAML pack definition (`deploy/baselines-pack/*.yaml` or
/// `baselines.main` content channel bundle files).
///
/// # v1 vs v2 Pack Compatibility
/// - Existing v1 packs use `spec:` and omit `schema_version` (defaults to `1`).
/// - Engine v2 packs set `schema_version: 2` (and optionally `engine_min_version: "2.7.4"`) and
///   MAY use `spec_v2:` in place of `spec:` so older v1 (`<= 2.7.3`) parsers fail closed with
///   `missing field 'spec'` instead of silently dropping v2 fields like `any_of` or `subject.join`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelBaselineYamlDefinition {
    #[serde(
        default = "default_schema_version_v1",
        skip_serializing_if = "is_schema_version_v1"
    )]
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_min_version: Option<String>,
    pub slug: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub family: String,
    pub mode: BaselineDefinitionMode,
    #[serde(default)]
    pub privileged: bool,
    #[serde(default = "default_true")]
    pub default_enabled: bool,
    #[serde(default)]
    pub default_shadow: bool,
    #[serde(alias = "spec_v2")]
    pub spec: BaselineDefinitionSpec,
}

/// Parse and strictly validate a YAML baseline pack file.
pub fn parse_baseline_definition_yaml(
    bytes: &[u8],
) -> Result<ChannelBaselineYamlDefinition, String> {
    let raw_yaml: serde_yaml::Value = serde_yaml::from_slice(bytes)
        .map_err(|e| format!("failed to parse baseline definition YAML: {e}"))?;
    let used_spec_v2 = if let Some(map) = raw_yaml.as_mapping() {
        let has_spec = map.contains_key(serde_yaml::Value::String("spec".to_string()));
        let has_spec_v2 = map.contains_key(serde_yaml::Value::String("spec_v2".to_string()));
        if has_spec && has_spec_v2 {
            return Err("baseline YAML cannot specify both 'spec' and 'spec_v2'".to_string());
        }
        has_spec_v2
    } else {
        return Err("baseline definition YAML root must be a mapping".to_string());
    };

    let mut parsed: ChannelBaselineYamlDefinition = serde_yaml::from_slice(bytes)
        .map_err(|e| format!("failed to parse baseline definition YAML: {e}"))?;

    // Reconcile top-level and spec-level schema_version / engine_min_version.
    if parsed.schema_version == 0 || parsed.schema_version > MAX_SUPPORTED_BASELINE_SCHEMA_VERSION {
        return Err(format!(
            "Unsupported top-level baseline schema_version {}: this engine supports 1..={MAX_SUPPORTED_BASELINE_SCHEMA_VERSION}",
            parsed.schema_version
        ));
    }
    if parsed.schema_version != BASELINE_SPEC_SCHEMA_VERSION_V1
        && parsed.spec.schema_version != BASELINE_SPEC_SCHEMA_VERSION_V1
        && parsed.schema_version != parsed.spec.schema_version
    {
        return Err(format!(
            "Conflicting schema_version between top-level ({}) and spec ({})",
            parsed.schema_version, parsed.spec.schema_version
        ));
    }
    let effective_schema_version = parsed.schema_version.max(parsed.spec.schema_version);
    if used_spec_v2 && effective_schema_version < BASELINE_SPEC_SCHEMA_VERSION_V2 {
        return Err(
            "YAML pack using 'spec_v2' must declare schema_version: 2".to_string(),
        );
    }
    parsed.schema_version = effective_schema_version;
    parsed.spec.schema_version = effective_schema_version;

    match (&parsed.engine_min_version, &parsed.spec.engine_min_version) {
        (Some(top), Some(inner)) if top.trim() != inner.trim() => {
            return Err(format!(
                "Conflicting engine_min_version between top-level ('{top}') and spec ('{inner}')"
            ));
        }
        (Some(top), None) => {
            parsed.spec.engine_min_version = Some(top.clone());
        }
        (None, Some(inner)) => {
            parsed.engine_min_version = Some(inner.clone());
        }
        _ => {}
    }

    validate_definition_metadata(&parsed.name, &parsed.description, &parsed.family)?;
    validate_baseline_definition_spec_for(&parsed.slug, parsed.mode, parsed.privileged, &parsed.spec)?;
    Ok(parsed)
}

// =============================================================================
// Repository Types & `nano-spool` Push Wire Payload
// =============================================================================

/// Typed repository error for baseline definitions persistence & validation.
#[derive(Debug, thiserror::Error)]
pub enum BaselineDefinitionError {
    #[error("{0}")]
    Validation(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    NotFound(String),
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
}

/// Persisted row from `baseline_definitions`.
#[derive(Debug, Clone, PartialEq)]
pub struct BaselineDefinitionRecord {
    pub id: Uuid,
    pub tenant_id: String,
    pub slug: String,
    pub version: i32,
    pub origin: BaselineDefinitionOrigin,
    pub channel_id: Option<String>,
    pub upstream_sha: Option<String>,
    pub name: String,
    pub description: String,
    pub family: String,
    pub mode: BaselineDefinitionMode,
    pub privileged: bool,
    pub enabled: bool,
    pub shadow: bool,
    pub default_enabled: bool,
    pub default_shadow: bool,
    pub spec: Option<BaselineDefinitionSpec>,
    pub updated_by: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Query filters for listing a tenant's baseline definitions.
#[derive(Debug, Clone, Default)]
pub struct BaselineDefinitionsFilter {
    pub origin: Option<BaselineDefinitionOrigin>,
    pub family: Option<String>,
    pub enabled: Option<bool>,
    pub search: Option<String>,
}

/// Listing result with aggregate summary counts.
#[derive(Debug, Clone)]
pub struct BaselineDefinitionsListResult {
    pub items: Vec<BaselineDefinitionRecord>,
    pub total: usize,
    pub enabled_count: usize,
    pub shadow_count: usize,
    pub builtin_count: usize,
    pub channel_count: usize,
    pub custom_count: usize,
}

/// Input for creating a new custom baseline definition.
#[derive(Debug, Clone)]
pub struct CreateBaselineDefinitionInput {
    pub slug: String,
    pub name: String,
    pub description: String,
    pub family: String,
    pub mode: BaselineDefinitionMode,
    pub privileged: bool,
    pub enabled: bool,
    pub shadow: bool,
    pub spec: BaselineDefinitionSpec,
}

/// Input for patching an existing baseline definition.
#[derive(Debug, Clone, Default)]
pub struct UpdateBaselineDefinitionInput {
    pub enabled: Option<bool>,
    pub shadow: Option<bool>,
    pub name: Option<String>,
    pub description: Option<String>,
    pub family: Option<String>,
    pub mode: Option<BaselineDefinitionMode>,
    pub privileged: Option<bool>,
    pub spec: Option<BaselineDefinitionSpec>,
}

/// Summary counters returned by [`BaselineDefinitionRepository::apply_channel_yaml_files`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChannelApplyStats {
    pub added: usize,
    pub updated: usize,
    pub unchanged: usize,
}

/// Built-in relation override entry in `PUT /internal/baseline/definitions`.
///
/// Emitted ONLY when an operator explicitly deviated from the catalog default so untouched
/// built-in lanes never override `nano-spool`'s warmup, bare-IP, or parser-quarantine guards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpoolBuiltinOverride {
    pub relation: String,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shadow: Option<bool>,
}

/// Enabled custom or channel definition entry in `PUT /internal/baseline/definitions`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpoolCustomBaselineDefinition {
    pub slug: String,
    pub version: u32,
    pub name: String,
    pub family: String,
    pub mode: BaselineDefinitionMode,
    pub privileged: bool,
    pub enabled: bool,
    pub shadow: bool,
    pub spec: BaselineDefinitionSpec,
}

/// Hard cap on authoritative Tier-0 crown-jewel subjects synced per tenant to `nano-spool`.
pub const MAX_TIER0_SUBJECTS_PER_TENANT: usize = 2_000;

/// Read an explicit operator override for N-1 (`v2.7.3`) rolling-upgrade compatibility mode from
/// `NANO_BASELINES_V2_COMPAT_MODE` or `NANO_N_MINUS_1_COMPAT`.
///
/// - `Some(true)`: force compatibility mode ON (block `ratio` / `schema_version >= 2` writes and
///   filter v2 definitions out of spool push payloads).
/// - `Some(false)`: force compatibility mode OFF.
/// - `None`: automatic cluster detection — [`BaselineDefinitionRepository`] inspects active
///   `nanostore_ingest_nodes` heartbeats and automatically enables compatibility mode whenever any
///   live pre-`2.7.4` ingest node is detected (safe by default during mixed-version rollouts).
pub fn baselines_v2_n_minus_1_compat_env_override() -> Option<bool> {
    for var in ["NANO_BASELINES_V2_COMPAT_MODE", "NANO_N_MINUS_1_COMPAT"] {
        if let Ok(raw) = std::env::var(var) {
            let trimmed = raw.trim().to_ascii_lowercase();
            if matches!(trimmed.as_str(), "1" | "true" | "yes" | "on") {
                return Some(true);
            }
            if matches!(trimmed.as_str(), "0" | "false" | "no" | "off") {
                return Some(false);
            }
        }
    }
    None
}

/// Returns `true` when N-1 (`v2.7.3`) rolling-upgrade compatibility mode is explicitly enabled via
/// `NANO_BASELINES_V2_COMPAT_MODE` or `NANO_N_MINUS_1_COMPAT`.
pub fn baselines_v2_n_minus_1_compat_mode() -> bool {
    baselines_v2_n_minus_1_compat_env_override().unwrap_or(false)
}

/// Active ingest replica capability row inspected during mixed-version N-1 readiness checks
/// (`P1-4`). Binding `headroom_boot_id` to the node's live `boot_id` guarantees that a rollback
/// reusing the same `node_id` (where v2.7.3 updates `boot_id` without clearing `headroom_json`)
/// is detected immediately and fail-closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestNodeEngineCapability {
    pub boot_id: String,
    pub headroom_boot_id: Option<String>,
    pub headroom_version: Option<String>,
}

/// Returns `true` when `NANO_BASELINES_V2_API_FLEET_READY` affirmatively certifies that all live
/// `nanosiem-api` replicas are running `v2.7.4+`.
pub fn baselines_v2_api_fleet_ready_env() -> bool {
    std::env::var("NANO_BASELINES_V2_API_FLEET_READY")
        .ok()
        .map(|raw| matches!(raw.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or(false)
}

/// Evaluate active `nanostore_ingest_nodes` capability rows AND affirmative API-fleet readiness
/// to decide whether N-1 (`v2.7.3`) compatibility gating MUST remain active (`P1-4`).
///
/// Fail-closed invariants:
/// - Returns `true` whenever `api_fleet_affirmed_v274 == false` (old API replicas may still serve).
/// - Returns `true` whenever `ingest_nodes` is empty (membership unknown -> never unlock blindly).
/// - Returns `true` whenever ANY active ingest node's `headroom_boot_id` does not match its live
///   `boot_id` (catches rollback reusing `node_id` where v2.7.3 left stale `headroom_json`).
/// - Returns `true` whenever ANY active ingest node lacks `headroom_version >= 2.7.4`.
pub fn is_n_minus_1_compat_required(
    ingest_nodes: &[IngestNodeEngineCapability],
    api_fleet_affirmed_v274: bool,
) -> bool {
    if !api_fleet_affirmed_v274 || ingest_nodes.is_empty() {
        return true;
    }
    ingest_nodes.iter().any(|node| {
        let live_boot = node.boot_id.trim();
        let stamped_boot = node
            .headroom_boot_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if live_boot.is_empty() || stamped_boot != Some(live_boot) {
            return true;
        }
        let Some(raw_ver) = node
            .headroom_version
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return true;
        };
        match parse_engine_version(raw_ver) {
            Ok(v) => v < BASELINE_ENGINE_VERSION,
            Err(_) => true,
        }
    })
}

/// Backward-compatible wrapper inspecting raw version strings (treats empty membership as
/// unknown/incompatible fail-closed).
pub fn has_live_pre_v274_engine_version(live_node_versions: &[Option<String>]) -> bool {
    if live_node_versions.is_empty() {
        return true;
    }
    live_node_versions.iter().any(|ver_opt| {
        let Some(raw) = ver_opt.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
            return true;
        };
        match parse_engine_version(raw) {
            Ok(v) => v < BASELINE_ENGINE_VERSION,
            Err(_) => true,
        }
    })
}

/// Returns `true` if persisting or publishing `(mode, spec)` is incompatible with N-1 (`v2.7.3`)
/// API or `nano-spool` binaries.
pub fn is_n_minus_1_incompatible_definition(
    mode: BaselineDefinitionMode,
    spec: &BaselineDefinitionSpec,
) -> bool {
    mode == BaselineDefinitionMode::Ratio
        || spec.schema_version >= BASELINE_SPEC_SCHEMA_VERSION_V2
        || !spec.v2_features_used().is_empty()
}

/// Filter a [`SpoolBaselineDefinitionsPayload`] for safe delivery while N-1 (`v2.7.3`) `nano-spool`
/// nodes are still active in a mixed-version rolling upgrade: omits `mode: ratio` and
/// `schema_version >= 2` definitions while preserving all v1 definitions, built-in overrides,
/// and `tier0_subjects`.
pub fn filter_spool_payload_for_n_minus_1(
    payload: &SpoolBaselineDefinitionsPayload,
) -> SpoolBaselineDefinitionsPayload {
    let tenants = payload
        .tenants
        .iter()
        .map(|t| SpoolTenantBaselineDefinitions {
            tenant_id: t.tenant_id.clone(),
            builtin_overrides: t.builtin_overrides.clone(),
            definitions: t
                .definitions
                .iter()
                .filter(|d| !is_n_minus_1_incompatible_definition(d.mode, &d.spec))
                .cloned()
                .collect(),
            tier0_subjects: t.tier0_subjects.clone(),
        })
        .collect();
    SpoolBaselineDefinitionsPayload {
        revision: payload.revision,
        tenants,
    }
}

/// Per-tenant definition bundle pushed to `nano-spool`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpoolTenantBaselineDefinitions {
    pub tenant_id: String,
    pub builtin_overrides: Vec<SpoolBuiltinOverride>,
    pub definitions: Vec<SpoolCustomBaselineDefinition>,
    /// Authoritative Tier-0 crown-jewel subjects (`baseline_entity_tags.tier = 'tier0'`)
    /// exempted from peer-group novelty damping in `nano-spool`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tier0_subjects: Vec<String>,
}

/// Authoritative payload pushed to `PUT /internal/baseline/definitions` and published
/// into `nanostore_control_state` under `DOMAIN_BASELINE_DEFINITIONS`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpoolBaselineDefinitionsPayload {
    pub revision: u64,
    pub tenants: Vec<SpoolTenantBaselineDefinitions>,
}

/// Validate that a serialized [`SpoolBaselineDefinitionsPayload`] stays within
/// [`MAX_SPOOL_PUSH_PAYLOAD_BYTES`] (`12 MiB`) before pushing to `nano-spool`.
pub fn validate_spool_push_payload_size(
    payload: &SpoolBaselineDefinitionsPayload,
) -> Result<usize, String> {
    let bytes = serde_json::to_vec(payload)
        .map_err(|e| format!("failed to serialize spool baseline definitions payload: {e}"))?;
    if bytes.len() > MAX_SPOOL_PUSH_PAYLOAD_BYTES {
        return Err(format!(
            "Baseline definitions push payload ({} bytes) exceeds maximum of {MAX_SPOOL_PUSH_PAYLOAD_BYTES} bytes",
            bytes.len()
        ));
    }
    Ok(bytes.len())
}

/// Compute the initial version for a newly created custom or channel baseline definition,
/// ensuring delete-then-recreate NEVER reuses a deleted version's ledger namespace (`slug::vN::`).
pub fn compute_next_custom_version(prev_deleted_max: Option<i32>) -> i32 {
    prev_deleted_max
        .filter(|&v| v >= 1)
        .map(|v| v.saturating_add(1))
        .unwrap_or(1)
}

/// Resolve `(initial_enabled, initial_shadow)` for a brand-new channel pack definition.
///
/// When `shadow_new_privileged` is `true` (used by automatic background `baselines.main`
/// channel updates), newly introduced `privileged` pack definitions default to `shadow = true`
/// so upstream pack updates cannot unexpectedly page/escalate without warmup soak, while still
/// respecting `default_enabled: false` and tenant active-definition caps.
pub fn resolve_new_channel_initial_flags(
    default_enabled: bool,
    default_shadow: bool,
    privileged: bool,
    at_active_cap: bool,
    shadow_new_privileged: bool,
) -> (bool, bool) {
    let initial_enabled = default_enabled && !at_active_cap;
    let initial_shadow = if shadow_new_privileged && privileged {
        true
    } else {
        default_shadow
    };
    (initial_enabled, initial_shadow)
}

/// Pure builder converting persisted records into the deterministic `nano-spool`
/// push wire payload.
///
/// - Emits a [`SpoolBuiltinOverride`] ONLY for `origin = 'builtin'` rows where the
///   operator actually changed `enabled != default_enabled || shadow != default_shadow`,
///   setting `shadow: (shadow != default_shadow).then_some(shadow)` so untouched built-ins
///   NEVER clobber `nano-spool`'s warmup/bare-IP/quarantine shadow guards.
/// - Emits ALL `origin IN ('channel', 'custom')` rows with `enabled = true` and a valid
///   spec under `definitions`.
pub fn build_spool_push_payload_from_records(
    revision: u64,
    records: &[BaselineDefinitionRecord],
) -> SpoolBaselineDefinitionsPayload {
    build_spool_push_payload_from_records_with_tier0(revision, records, &BTreeMap::new())
}

/// Pure builder converting persisted records and authoritative Tier-0 subject tags into the
/// deterministic `nano-spool` push wire payload.
pub fn build_spool_push_payload_from_records_with_tier0(
    revision: u64,
    records: &[BaselineDefinitionRecord],
    tier0_by_tenant: &BTreeMap<String, Vec<String>>,
) -> SpoolBaselineDefinitionsPayload {
    let mut by_tenant: BTreeMap<
        String,
        (
            Vec<SpoolBuiltinOverride>,
            Vec<SpoolCustomBaselineDefinition>,
            BTreeSet<String>,
        ),
    > = BTreeMap::new();

    for rec in records {
        let entry = by_tenant
            .entry(rec.tenant_id.clone())
            .or_insert_with(|| (Vec::new(), Vec::new(), BTreeSet::new()));
        match rec.origin {
            BaselineDefinitionOrigin::Builtin => {
                if rec.enabled != rec.default_enabled || rec.shadow != rec.default_shadow {
                    entry.0.push(SpoolBuiltinOverride {
                        relation: rec.slug.clone(),
                        enabled: rec.enabled,
                        shadow: (rec.shadow != rec.default_shadow).then_some(rec.shadow),
                    });
                }
            }
            BaselineDefinitionOrigin::Channel | BaselineDefinitionOrigin::Custom => {
                if !rec.enabled {
                    continue;
                }
                let Some(ref spec) = rec.spec else {
                    tracing::warn!(
                        tenant_id = %rec.tenant_id,
                        slug = %rec.slug,
                        "Skipping enabled channel/custom baseline definition with missing spec_json"
                    );
                    continue;
                };
                entry.1.push(SpoolCustomBaselineDefinition {
                    slug: rec.slug.clone(),
                    version: rec.version.max(1) as u32,
                    name: rec.name.clone(),
                    family: rec.family.clone(),
                    mode: rec.mode,
                    privileged: rec.privileged,
                    enabled: true,
                    shadow: rec.shadow,
                    spec: spec.clone(),
                });
            }
        }
    }

    for (tenant_raw, subjects) in tier0_by_tenant {
        let tenant = normalize_tenant_id(tenant_raw);
        let entry = by_tenant
            .entry(tenant)
            .or_insert_with(|| (Vec::new(), Vec::new(), BTreeSet::new()));
        for subj in subjects {
            let norm = subj.trim().to_ascii_lowercase();
            if !norm.is_empty() && entry.2.len() < MAX_TIER0_SUBJECTS_PER_TENANT {
                entry.2.insert(norm);
            }
        }
    }

    let tenants = by_tenant
        .into_iter()
        .map(
            |(tenant_id, (mut builtin_overrides, mut definitions, tier0_set))| {
                builtin_overrides.sort_by(|a, b| a.relation.cmp(&b.relation));
                definitions.sort_by(|a, b| a.slug.cmp(&b.slug));
                SpoolTenantBaselineDefinitions {
                    tenant_id,
                    builtin_overrides,
                    definitions,
                    tier0_subjects: tier0_set.into_iter().collect(),
                }
            },
        )
        .collect();

    SpoolBaselineDefinitionsPayload { revision, tenants }
}

fn normalize_tenant_id(tenant_id: &str) -> String {
    let trimmed = tenant_id.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        "default".to_string()
    } else {
        trimmed
    }
}

fn tenant_cap_lock_key(tenant_id: &str) -> i64 {
    let mut hasher = Sha256::new();
    hasher.update(b"nano:baseline_definitions:cap:");
    hasher.update(tenant_id.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    i64::from_le_bytes(bytes)
}

fn is_unique_violation(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .and_then(|db| db.code())
        .is_some_and(|code| code == "23505")
}

/// True if `path` is a non-hidden `.yaml` / `.yml` baseline pack file path
/// (skipping hidden files and hidden directories such as `.github/workflows/ci.yml`).
pub fn is_yaml_pack_path(path: &str) -> bool {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.split('/').any(|seg| seg.starts_with('.')) {
        return false;
    }
    let file_name = trimmed.rsplit('/').next().unwrap_or(trimmed);
    let lower = file_name.to_ascii_lowercase();
    lower.ends_with(".yaml") || lower.ends_with(".yml")
}

fn parse_record_row(
    row: &sqlx::postgres::PgRow,
) -> Result<BaselineDefinitionRecord, BaselineDefinitionError> {
    let origin_raw: String = row.try_get("origin")?;
    let origin = BaselineDefinitionOrigin::parse(&origin_raw).ok_or_else(|| {
        BaselineDefinitionError::Validation(format!("Invalid persisted origin '{origin_raw}'"))
    })?;
    let mode_raw: String = row.try_get("mode")?;
    let mode = BaselineDefinitionMode::parse(&mode_raw).ok_or_else(|| {
        BaselineDefinitionError::Validation(format!("Invalid persisted mode '{mode_raw}'"))
    })?;
    let spec_raw: Option<serde_json::Value> = row.try_get("spec_json")?;
    let spec = match spec_raw {
        Some(val) if !val.is_null() => match serde_json::from_value::<BaselineDefinitionSpec>(val) {
            Ok(parsed) => Some(parsed),
            Err(err) => {
                let slug: String = row.try_get("slug").unwrap_or_default();
                tracing::warn!(slug = %slug, error = %err, "Failed decoding persisted baseline spec_json");
                None
            }
        },
        _ => None,
    };

    Ok(BaselineDefinitionRecord {
        id: row.try_get("id")?,
        tenant_id: row.try_get("tenant_id")?,
        slug: row.try_get("slug")?,
        version: row.try_get("version")?,
        origin,
        channel_id: row.try_get("channel_id")?,
        upstream_sha: row.try_get("upstream_sha")?,
        name: row.try_get("name")?,
        description: row.try_get("description")?,
        family: row.try_get("family")?,
        mode,
        privileged: row.try_get("privileged")?,
        enabled: row.try_get("enabled")?,
        shadow: row.try_get("shadow")?,
        default_enabled: row.try_get("default_enabled")?,
        default_shadow: row.try_get("default_shadow")?,
        spec,
        updated_by: row.try_get("updated_by")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

const SELECT_COLUMNS: &str = "\
    id, tenant_id, slug, version, origin, channel_id, upstream_sha, \
    name, description, family, mode, privileged, enabled, shadow, \
    default_enabled, default_shadow, spec_json, updated_by, created_at, updated_at";

/// PostgreSQL repository backing `baseline_definitions`.
#[derive(Clone)]
pub struct BaselineDefinitionRepository {
    pool: PgPool,
    n_minus_1_compat_override: Option<bool>,
}

impl BaselineDefinitionRepository {
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            n_minus_1_compat_override: baselines_v2_n_minus_1_compat_env_override(),
        }
    }

    /// Explicitly override N-1 (`v2.7.3`) rolling-upgrade compatibility gating on this repository
    /// handle (useful for upgrade tests and staged rollout cutovers).
    pub fn with_n_minus_1_compat(mut self, compat: bool) -> Self {
        self.n_minus_1_compat_override = Some(compat);
        self
    }

    /// Determine whether N-1 (`v2.7.3`) rolling-upgrade compatibility gating is active (`P1-4`):
    /// 1. Honors explicit `.with_n_minus_1_compat(bool)` or env override (`NANO_N_MINUS_1_COMPAT` /
    ///    `NANO_BASELINES_V2_COMPAT_MODE`) when set.
    /// 2. Otherwise fails CLOSED into N-1 compatibility mode unless BOTH:
    ///    - The API replica fleet affirmatively certifies `v2.7.4+` readiness (via
    ///      `NANO_BASELINES_V2_API_FLEET_READY=1` or `system_settings.baselines_v2_api_ready = TRUE`), AND
    ///    - `nanostore_ingest_nodes` reports at least one active (`starting`/`ready`/`draining`)
    ///      heartbeat within the last 2 minutes AND EVERY active ingest node carries
    ///      `baselines_engine_version >= 2.7.4` bound to its current `boot_id` (detecting
    ///      rollbacks that reuse `node_id` without clearing `headroom_json`).
    ///    Empty membership, missing tables/columns, or DB errors ALL fail closed (`true`).
    pub async fn is_n_minus_1_compat_active(&self) -> bool {
        if let Some(explicit) = self.n_minus_1_compat_override {
            return explicit;
        }
        let api_ready = if baselines_v2_api_fleet_ready_env() {
            true
        } else {
            match sqlx::query_scalar::<_, bool>(
                "SELECT COALESCE(baselines_v2_api_ready, FALSE) \
                   FROM system_settings \
                  WHERE id = 'default'",
            )
            .fetch_optional(&self.pool)
            .await
            {
                Ok(Some(ready)) => ready,
                Ok(None) => false,
                Err(err) => {
                    tracing::debug!(
                        error = %err,
                        "system_settings.baselines_v2_api_ready unavailable; keeping N-1 compatibility mode active"
                    );
                    false
                }
            }
        };
        if !api_ready {
            return true;
        }
        match sqlx::query_as::<_, (String, Option<String>, Option<String>)>(
            "SELECT boot_id, \
                    headroom_json->>'baselines_engine_boot_id', \
                    headroom_json->>'baselines_engine_version' \
               FROM nanostore_ingest_nodes \
              WHERE state IN ('starting', 'ready', 'draining') \
                AND last_heartbeat_at >= NOW() - INTERVAL '2 minutes'",
        )
        .fetch_all(&self.pool)
        .await
        {
            Ok(rows) => {
                let caps: Vec<IngestNodeEngineCapability> = rows
                    .into_iter()
                    .map(|(boot_id, headroom_boot_id, headroom_version)| {
                        IngestNodeEngineCapability {
                            boot_id,
                            headroom_boot_id,
                            headroom_version,
                        }
                    })
                    .collect();
                is_n_minus_1_compat_required(&caps, api_ready)
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "Failed querying nanostore_ingest_nodes for affirmative v2.7.4 peer readiness; failing closed into N-1 compatibility mode"
                );
                true
            }
        }
    }

    async fn ensure_write_compatible(
        &self,
        mode: BaselineDefinitionMode,
        spec: &BaselineDefinitionSpec,
    ) -> Result<(), BaselineDefinitionError> {
        if is_n_minus_1_incompatible_definition(mode, spec)
            && self.is_n_minus_1_compat_active().await
        {
            return Err(BaselineDefinitionError::Validation(
                "Engine v2 / ratio baseline definitions cannot be persisted while pre-2.7.4 nodes or N-1 compatibility mode are active; finish upgrading all API and nano-spool replicas to v2.7.4+ first".into(),
            ));
        }
        Ok(())
    }

    /// Idempotently seed all 41 built-in relations for `tenant_id` in a single batched
    /// `INSERT ... ON CONFLICT (tenant_id, slug) DO NOTHING` round-trip. Never overwrites
    /// customer toggles. Tolerates PostgreSQL `42P01` gracefully during N-1 rolling upgrades.
    pub async fn ensure_builtins_seeded(
        &self,
        tenant_id: &str,
    ) -> Result<usize, BaselineDefinitionError> {
        let tenant = normalize_tenant_id(tenant_id);
        let slugs: Vec<&str> = BUILTIN_BASELINE_CATALOG.iter().map(|b| b.slug).collect();
        let names: Vec<&str> = BUILTIN_BASELINE_CATALOG.iter().map(|b| b.name).collect();
        let descriptions: Vec<&str> = BUILTIN_BASELINE_CATALOG
            .iter()
            .map(|b| b.description)
            .collect();
        let families: Vec<&str> = BUILTIN_BASELINE_CATALOG.iter().map(|b| b.family).collect();
        let modes: Vec<&str> = BUILTIN_BASELINE_CATALOG
            .iter()
            .map(|b| b.mode.as_str())
            .collect();
        let privilegeds: Vec<bool> = BUILTIN_BASELINE_CATALOG
            .iter()
            .map(|b| b.privileged)
            .collect();
        let default_enableds: Vec<bool> = BUILTIN_BASELINE_CATALOG
            .iter()
            .map(|b| b.default_enabled)
            .collect();
        let default_shadows: Vec<bool> = BUILTIN_BASELINE_CATALOG
            .iter()
            .map(|b| b.default_shadow)
            .collect();

        let res = sqlx::query(
            "INSERT INTO baseline_definitions ( \
                 tenant_id, slug, version, origin, name, description, family, mode, \
                 privileged, enabled, shadow, default_enabled, default_shadow \
             ) \
             SELECT $1, slug, 1, 'builtin', name, description, family, mode, \
                    privileged, default_enabled, default_shadow, default_enabled, default_shadow \
               FROM UNNEST( \
                   $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], \
                   $7::boolean[], $8::boolean[], $9::boolean[] \
               ) AS t(slug, name, description, family, mode, privileged, default_enabled, default_shadow) \
             ON CONFLICT (tenant_id, slug) DO NOTHING",
        )
        .bind(&tenant)
        .bind(&slugs)
        .bind(&names)
        .bind(&descriptions)
        .bind(&families)
        .bind(&modes)
        .bind(&privilegeds)
        .bind(&default_enableds)
        .bind(&default_shadows)
        .execute(&self.pool)
        .await;

        match res {
            Ok(done) => Ok(done.rows_affected() as usize),
            Err(err) if is_undefined_table_error(&err) => {
                tracing::warn!(
                    tenant = %tenant,
                    "baseline_definitions table not yet present (N-1 upgrade); skipping builtin seed"
                );
                Ok(0)
            }
            Err(err) => Err(BaselineDefinitionError::Database(err)),
        }
    }

    /// List baseline definitions for `tenant_id` (seeding built-ins first), applying
    /// optional origin, family, enabled, and case-insensitive substring filters.
    pub async fn list_for_tenant(
        &self,
        tenant_id: &str,
        filter: &BaselineDefinitionsFilter,
    ) -> Result<BaselineDefinitionsListResult, BaselineDefinitionError> {
        let tenant = normalize_tenant_id(tenant_id);
        self.ensure_builtins_seeded(&tenant).await?;

        let rows = match sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {SELECT_COLUMNS} \
               FROM baseline_definitions \
              WHERE tenant_id = $1 \
              ORDER BY CASE origin WHEN 'custom' THEN 0 WHEN 'channel' THEN 1 ELSE 2 END, \
                       family ASC, slug ASC"
        )))
        .bind(&tenant)
        .fetch_all(&self.pool)
        .await
        {
            Ok(rows) => rows,
            Err(err) if is_undefined_table_error(&err) => {
                return Ok(BaselineDefinitionsListResult {
                    items: Vec::new(),
                    total: 0,
                    enabled_count: 0,
                    shadow_count: 0,
                    builtin_count: 0,
                    channel_count: 0,
                    custom_count: 0,
                });
            }
            Err(err) => return Err(BaselineDefinitionError::Database(err)),
        };

        let family_filter = filter
            .family
            .as_deref()
            .map(|f| f.trim().to_ascii_lowercase())
            .filter(|f| !f.is_empty() && f != "all");
        let search_filter = filter
            .search
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());

        let mut items = Vec::with_capacity(rows.len());
        for row in &rows {
            let rec = match parse_record_row(row) {
                Ok(rec) => rec,
                Err(BaselineDefinitionError::Validation(msg)) => {
                    let slug: String = row.try_get("slug").unwrap_or_default();
                    tracing::warn!(
                        tenant = %tenant,
                        slug = %slug,
                        error = %msg,
                        "Skipping unrecognized baseline_definitions row during tenant listing"
                    );
                    continue;
                }
                Err(err) => return Err(err),
            };
            if let Some(origin) = filter.origin {
                if rec.origin != origin {
                    continue;
                }
            }
            if let Some(ref fam) = family_filter {
                if !rec.family.eq_ignore_ascii_case(fam) {
                    continue;
                }
            }
            if let Some(enabled) = filter.enabled {
                if rec.enabled != enabled {
                    continue;
                }
            }
            if let Some(ref q) = search_filter {
                let hay = format!(
                    "{} {} {}",
                    rec.slug.to_ascii_lowercase(),
                    rec.name.to_ascii_lowercase(),
                    rec.description.to_ascii_lowercase()
                );
                if !hay.contains(q.as_str()) {
                    continue;
                }
            }
            items.push(rec);
        }

        let total = items.len();
        let enabled_count = items.iter().filter(|r| r.enabled).count();
        let shadow_count = items.iter().filter(|r| r.shadow).count();
        let builtin_count = items
            .iter()
            .filter(|r| r.origin == BaselineDefinitionOrigin::Builtin)
            .count();
        let channel_count = items
            .iter()
            .filter(|r| r.origin == BaselineDefinitionOrigin::Channel)
            .count();
        let custom_count = items
            .iter()
            .filter(|r| r.origin == BaselineDefinitionOrigin::Custom)
            .count();

        Ok(BaselineDefinitionsListResult {
            items,
            total,
            enabled_count,
            shadow_count,
            builtin_count,
            channel_count,
            custom_count,
        })
    }

    /// Create a new custom baseline definition for `tenant_id`, enforcing validation
    /// and the per-tenant cap of 128 active custom/channel definitions atomically.
    pub async fn create_custom(
        &self,
        tenant_id: &str,
        input: &CreateBaselineDefinitionInput,
        actor: Option<&str>,
    ) -> Result<BaselineDefinitionRecord, BaselineDefinitionError> {
        let tenant = normalize_tenant_id(tenant_id);
        let slug = input.slug.trim();
        let family = input.family.trim().to_ascii_lowercase();
        let name = input.name.trim();
        let description = input.description.trim();

        validate_definition_metadata(name, description, &family)
            .map_err(BaselineDefinitionError::Validation)?;
        validate_baseline_definition_spec_for(slug, input.mode, input.privileged, &input.spec)
            .map_err(BaselineDefinitionError::Validation)?;
        self.ensure_write_compatible(input.mode, &input.spec).await?;

        self.ensure_builtins_seeded(&tenant).await?;

        let spec_json = serde_json::to_value(&input.spec)
            .map_err(|e| BaselineDefinitionError::Validation(format!("serialize spec: {e}")))?;

        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(tenant_cap_lock_key(&tenant))
            .execute(&mut *tx)
            .await?;

        let total_custom: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM baseline_definitions \
              WHERE tenant_id = $1 AND origin = 'custom'",
        )
        .bind(&tenant)
        .fetch_one(&mut *tx)
        .await?;
        if total_custom as usize >= MAX_TOTAL_CUSTOM_DEFINITIONS_PER_TENANT {
            return Err(BaselineDefinitionError::Validation(format!(
                "Tenant has reached the maximum of {MAX_TOTAL_CUSTOM_DEFINITIONS_PER_TENANT} custom baseline definitions"
            )));
        }

        if input.enabled {
            let active_count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM baseline_definitions \
                  WHERE tenant_id = $1 AND origin IN ('custom', 'channel') AND enabled = TRUE",
            )
            .bind(&tenant)
            .fetch_one(&mut *tx)
            .await?;
            if active_count as usize >= MAX_CUSTOM_OR_CHANNEL_DEFINITIONS_PER_TENANT {
                return Err(BaselineDefinitionError::Validation(format!(
                    "Tenant has reached the maximum of {MAX_CUSTOM_OR_CHANNEL_DEFINITIONS_PER_TENANT} active custom/channel baseline definitions"
                )));
            }
        }

        let deleted_max_version: Option<i32> = match sqlx::query_scalar(
            "SELECT max_version FROM baseline_definition_deleted_versions \
              WHERE tenant_id = $1 AND slug = $2",
        )
        .bind(&tenant)
        .bind(slug)
        .fetch_optional(&mut *tx)
        .await
        {
            Ok(v) => v,
            Err(err) if is_undefined_table_error(&err) => None,
            Err(err) => return Err(BaselineDefinitionError::Database(err)),
        };
        let initial_version = compute_next_custom_version(deleted_max_version);

        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO baseline_definitions ( \
                 tenant_id, slug, version, origin, name, description, family, mode, \
                 privileged, enabled, shadow, default_enabled, default_shadow, spec_json, updated_by \
             ) VALUES ( \
                 $1, $2, $12, 'custom', $3, $4, $5, $6, \
                 $7, $8, $9, TRUE, FALSE, $10, $11 \
             ) RETURNING {SELECT_COLUMNS}"
        )))
        .bind(&tenant)
        .bind(slug)
        .bind(name)
        .bind(description)
        .bind(&family)
        .bind(input.mode.as_str())
        .bind(input.privileged)
        .bind(input.enabled)
        .bind(input.shadow)
        .bind(&spec_json)
        .bind(actor)
        .bind(initial_version)
        .fetch_one(&mut *tx)
        .await
        .map_err(|err| {
            if is_unique_violation(&err) {
                BaselineDefinitionError::Conflict(format!(
                    "Baseline definition '{slug}' already exists"
                ))
            } else {
                BaselineDefinitionError::Database(err)
            }
        })?;

        tx.commit().await?;
        parse_record_row(&row)
    }

    /// Update an existing baseline definition by slug, returning the updated record.
    pub async fn update_by_slug(
        &self,
        tenant_id: &str,
        slug: &str,
        input: &UpdateBaselineDefinitionInput,
        actor: Option<&str>,
    ) -> Result<BaselineDefinitionRecord, BaselineDefinitionError> {
        let (_, updated) = self
            .update_by_slug_with_previous(tenant_id, slug, input, actor)
            .await?;
        Ok(updated)
    }

    /// Update an existing baseline definition by slug and return `(before, after)`
    /// atomically from the same `FOR UPDATE` transaction for structured audit logging.
    ///
    /// - On `builtin` or `channel`: permits toggling `enabled` and `shadow` ONLY.
    /// - On `custom`: permits editing toggles + metadata/spec/mode, automatically bumping
    ///   `version = version + 1` whenever `spec` or `mode` changes.
    pub async fn update_by_slug_with_previous(
        &self,
        tenant_id: &str,
        slug: &str,
        input: &UpdateBaselineDefinitionInput,
        actor: Option<&str>,
    ) -> Result<(BaselineDefinitionRecord, BaselineDefinitionRecord), BaselineDefinitionError> {
        let tenant = normalize_tenant_id(tenant_id);
        let slug = slug.trim();
        if slug.is_empty() {
            return Err(BaselineDefinitionError::Validation(
                "Baseline slug must not be empty".into(),
            ));
        }

        self.ensure_builtins_seeded(&tenant).await?;

        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(tenant_cap_lock_key(&tenant))
            .execute(&mut *tx)
            .await?;

        let existing_row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {SELECT_COLUMNS} FROM baseline_definitions \
              WHERE tenant_id = $1 AND slug = $2 FOR UPDATE"
        )))
        .bind(&tenant)
        .bind(slug)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| {
            BaselineDefinitionError::NotFound(format!("Baseline definition '{slug}' not found"))
        })?;

        let existing = parse_record_row(&existing_row)?;

        if existing.origin != BaselineDefinitionOrigin::Custom {
            if input.name.is_some()
                || input.description.is_some()
                || input.family.is_some()
                || input.mode.is_some()
                || input.privileged.is_some()
                || input.spec.is_some()
            {
                return Err(BaselineDefinitionError::Validation(
                    "Only 'enabled' and 'shadow' can be modified on built-in or channel baseline definitions".into(),
                ));
            }
            let next_enabled = input.enabled.unwrap_or(existing.enabled);
            let next_shadow = input.shadow.unwrap_or(existing.shadow);

            if existing.origin == BaselineDefinitionOrigin::Channel
                && !existing.enabled
                && next_enabled
            {
                let active_count: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM baseline_definitions \
                      WHERE tenant_id = $1 AND origin IN ('custom', 'channel') AND enabled = TRUE",
                )
                .bind(&tenant)
                .fetch_one(&mut *tx)
                .await?;
                if active_count as usize >= MAX_CUSTOM_OR_CHANNEL_DEFINITIONS_PER_TENANT {
                    return Err(BaselineDefinitionError::Validation(format!(
                        "Tenant has reached the maximum of {MAX_CUSTOM_OR_CHANNEL_DEFINITIONS_PER_TENANT} active custom/channel baseline definitions"
                    )));
                }
            }

            let updated_row = sqlx::query(sqlx::AssertSqlSafe(format!(
                "UPDATE baseline_definitions \
                    SET enabled = $3, shadow = $4, updated_by = $5, updated_at = NOW() \
                  WHERE tenant_id = $1 AND slug = $2 \
                  RETURNING {SELECT_COLUMNS}"
            )))
            .bind(&tenant)
            .bind(slug)
            .bind(next_enabled)
            .bind(next_shadow)
            .bind(actor)
            .fetch_one(&mut *tx)
            .await?;

            tx.commit().await?;
            let updated = parse_record_row(&updated_row)?;
            return Ok((existing, updated));
        }

        // Custom definition: merge fields and validate.
        let next_name = input
            .name
            .as_deref()
            .map(str::trim)
            .unwrap_or(&existing.name)
            .to_string();
        let next_description = input
            .description
            .as_deref()
            .map(str::trim)
            .unwrap_or(&existing.description)
            .to_string();
        let next_family = input
            .family
            .as_deref()
            .map(|f| f.trim().to_ascii_lowercase())
            .unwrap_or_else(|| existing.family.clone());
        let next_mode = input.mode.unwrap_or(existing.mode);
        let next_privileged = input.privileged.unwrap_or(existing.privileged);
        let next_enabled = input.enabled.unwrap_or(existing.enabled);
        let next_shadow = input.shadow.unwrap_or(existing.shadow);
        let next_spec = input
            .spec
            .clone()
            .or_else(|| existing.spec.clone())
            .ok_or_else(|| {
                BaselineDefinitionError::Validation(
                    "Custom baseline definition requires a valid spec".into(),
                )
            })?;

        validate_definition_metadata(&next_name, &next_description, &next_family)
            .map_err(BaselineDefinitionError::Validation)?;
        validate_baseline_definition_spec_for(slug, next_mode, next_privileged, &next_spec)
            .map_err(BaselineDefinitionError::Validation)?;
        self.ensure_write_compatible(next_mode, &next_spec).await?;

        if !existing.enabled && next_enabled {
            let active_count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM baseline_definitions \
                  WHERE tenant_id = $1 AND origin IN ('custom', 'channel') AND enabled = TRUE",
            )
            .bind(&tenant)
            .fetch_one(&mut *tx)
            .await?;
            if active_count as usize >= MAX_CUSTOM_OR_CHANNEL_DEFINITIONS_PER_TENANT {
                return Err(BaselineDefinitionError::Validation(format!(
                    "Tenant has reached the maximum of {MAX_CUSTOM_OR_CHANNEL_DEFINITIONS_PER_TENANT} active custom/channel baseline definitions"
                )));
            }
        }

        let next_spec_json = serde_json::to_value(&next_spec)
            .map_err(|e| BaselineDefinitionError::Validation(format!("serialize spec: {e}")))?;
        let existing_spec_json: Option<serde_json::Value> = existing_row.try_get("spec_json")?;
        let spec_or_mode_changed =
            next_mode != existing.mode || existing_spec_json.as_ref() != Some(&next_spec_json);
        let next_version = if spec_or_mode_changed {
            existing.version.saturating_add(1)
        } else {
            existing.version
        };

        let updated_row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE baseline_definitions \
                SET version = $3, name = $4, description = $5, family = $6, mode = $7, \
                    privileged = $8, enabled = $9, shadow = $10, spec_json = $11, \
                    updated_by = $12, updated_at = NOW() \
              WHERE tenant_id = $1 AND slug = $2 \
              RETURNING {SELECT_COLUMNS}"
        )))
        .bind(&tenant)
        .bind(slug)
        .bind(next_version)
        .bind(&next_name)
        .bind(&next_description)
        .bind(&next_family)
        .bind(next_mode.as_str())
        .bind(next_privileged)
        .bind(next_enabled)
        .bind(next_shadow)
        .bind(&next_spec_json)
        .bind(actor)
        .fetch_one(&mut *tx)
        .await?;

        tx.commit().await?;
        let updated = parse_record_row(&updated_row)?;
        Ok((existing, updated))
    }

    /// Delete a custom baseline definition by slug. Rejects `builtin` / `channel` with
    /// `Validation` (400) and missing slugs with `NotFound` (404).
    pub async fn delete_custom(
        &self,
        tenant_id: &str,
        slug: &str,
    ) -> Result<(), BaselineDefinitionError> {
        self.delete_custom_returning(tenant_id, slug).await?;
        Ok(())
    }

    /// Delete a custom baseline definition by slug, recording its highest deleted version in
    /// `baseline_definition_deleted_versions` (so recreating the same slug starts at `v + 1`
    /// and NEVER inherits stale `{slug}::v1::` ledger state) and returning the deleted record
    /// for structured before-state audit logging.
    pub async fn delete_custom_returning(
        &self,
        tenant_id: &str,
        slug: &str,
    ) -> Result<BaselineDefinitionRecord, BaselineDefinitionError> {
        let tenant = normalize_tenant_id(tenant_id);
        let slug = slug.trim();
        if slug.is_empty() {
            return Err(BaselineDefinitionError::Validation(
                "Baseline slug must not be empty".into(),
            ));
        }

        self.ensure_builtins_seeded(&tenant).await?;

        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(tenant_cap_lock_key(&tenant))
            .execute(&mut *tx)
            .await?;

        let existing_row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {SELECT_COLUMNS} FROM baseline_definitions \
              WHERE tenant_id = $1 AND slug = $2 FOR UPDATE"
        )))
        .bind(&tenant)
        .bind(slug)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| {
            BaselineDefinitionError::NotFound(format!("Baseline definition '{slug}' not found"))
        })?;

        let deleted = parse_record_row(&existing_row)?;
        if deleted.origin != BaselineDefinitionOrigin::Custom {
            return Err(BaselineDefinitionError::Validation(format!(
                "Cannot delete {} baseline definition '{slug}'; only custom definitions can be deleted",
                deleted.origin.as_str()
            )));
        }

        // Persist the highest deleted version so delete-then-recreate increments past prior
        // ledger namespaces (`{slug}::v{ver}::`). Tolerate `42P01` during N-1 rolling upgrades.
        if let Err(err) = sqlx::query(
            "INSERT INTO baseline_definition_deleted_versions (tenant_id, slug, max_version, deleted_at) \
             VALUES ($1, $2, $3, NOW()) \
             ON CONFLICT (tenant_id, slug) DO UPDATE \
                SET max_version = GREATEST(baseline_definition_deleted_versions.max_version, EXCLUDED.max_version), \
                    deleted_at = NOW()",
        )
        .bind(&tenant)
        .bind(slug)
        .bind(deleted.version.max(1))
        .execute(&mut *tx)
        .await
        {
            if !is_undefined_table_error(&err) {
                return Err(BaselineDefinitionError::Database(err));
            }
        }

        let done = sqlx::query(
            "DELETE FROM baseline_definitions \
              WHERE tenant_id = $1 AND slug = $2 AND origin = 'custom'",
        )
        .bind(&tenant)
        .bind(slug)
        .execute(&mut *tx)
        .await?;

        if done.rows_affected() == 0 {
            return Err(BaselineDefinitionError::NotFound(format!(
                "Baseline definition '{slug}' not found"
            )));
        }
        tx.commit().await?;
        Ok(deleted)
    }

    /// Apply YAML baseline definition files from a signed `baselines.main` snapshot (or the
    /// bundled starter fallback) for `tenant_id`.
    ///
    /// - Non-YAML files (`README.md`, etc.) are silently skipped.
    /// - Malformed or invalid YAML files are logged with `tracing::warn!` and skipped
    ///   without aborting the remaining files.
    /// - New channel slugs initialize `enabled = default_enabled` and `shadow = default_shadow`.
    /// - Existing `origin = 'channel'` slugs update upstream metadata/spec and bump `version`
    ///   on spec/mode change while **preserving customer `enabled` and `shadow` overrides**.
    /// - Never overwrites an existing `builtin` or `custom` row.
    pub async fn apply_channel_yaml_files(
        &self,
        tenant_id: &str,
        channel_id: &str,
        files: &[(String, Vec<u8>)],
    ) -> Result<ChannelApplyStats, BaselineDefinitionError> {
        self.apply_channel_yaml_files_with_policy(tenant_id, channel_id, files, false)
            .await
    }

    /// Apply YAML baseline definition files with an explicit policy flag controlling whether
    /// newly inserted `privileged` channel definitions default to `shadow = true` (used by
    /// automatic background `baselines.main` updates so unreviewed upstream privileged packs
    /// soak in shadow mode first without disturbing existing tenant toggles).
    pub async fn apply_channel_yaml_files_with_policy(
        &self,
        tenant_id: &str,
        channel_id: &str,
        files: &[(String, Vec<u8>)],
        shadow_new_privileged: bool,
    ) -> Result<ChannelApplyStats, BaselineDefinitionError> {
        let tenant = normalize_tenant_id(tenant_id);
        self.ensure_builtins_seeded(&tenant).await?;

        let mut sorted_files: Vec<(&str, &[u8])> = files
            .iter()
            .filter(|(path, _)| is_yaml_pack_path(path))
            .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
            .collect();
        sorted_files.sort_by(|a, b| a.0.cmp(b.0));

        let mut stats = ChannelApplyStats::default();
        if sorted_files.is_empty() {
            return Ok(stats);
        }

        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(tenant_cap_lock_key(&tenant))
            .execute(&mut *tx)
            .await?;

        let mut active_count = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM baseline_definitions \
              WHERE tenant_id = $1 AND origin IN ('custom', 'channel') AND enabled = TRUE",
        )
        .bind(&tenant)
        .fetch_one(&mut *tx)
        .await? as usize;

        let compat_active = self.is_n_minus_1_compat_active().await;
        for (path, bytes) in sorted_files {
            let parsed = match parse_baseline_definition_yaml(bytes) {
                Ok(def) => def,
                Err(err) => {
                    tracing::warn!(
                        tenant = %tenant,
                        channel = channel_id,
                        path,
                        error = %err,
                        "Skipping invalid baseline pack YAML file"
                    );
                    continue;
                }
            };
            if compat_active
                && is_n_minus_1_incompatible_definition(parsed.mode, &parsed.spec)
            {
                tracing::info!(
                    tenant = %tenant,
                    channel = channel_id,
                    path,
                    slug = %parsed.slug,
                    "Skipping Engine v2 / ratio baseline pack while N-1 compatibility mode is active"
                );
                continue;
            }

            let upstream_sha = hex::encode(Sha256::digest(bytes));
            let spec_json = match serde_json::to_value(&parsed.spec) {
                Ok(v) => v,
                Err(err) => {
                    tracing::warn!(
                        tenant = %tenant,
                        channel = channel_id,
                        path,
                        error = %err,
                        "Skipping baseline pack YAML file: failed to serialize spec"
                    );
                    continue;
                }
            };

            let existing_row = sqlx::query(
                "SELECT origin, version, channel_id, upstream_sha, name, description, \
                        family, mode, privileged, default_enabled, default_shadow, spec_json \
                   FROM baseline_definitions \
                  WHERE tenant_id = $1 AND slug = $2 FOR UPDATE",
            )
            .bind(&tenant)
            .bind(&parsed.slug)
            .fetch_optional(&mut *tx)
            .await?;

            match existing_row {
                None => {
                    let at_cap = active_count >= MAX_CUSTOM_OR_CHANNEL_DEFINITIONS_PER_TENANT;
                    if parsed.default_enabled && at_cap {
                        tracing::warn!(
                            tenant = %tenant,
                            channel = channel_id,
                            slug = %parsed.slug,
                            cap = MAX_CUSTOM_OR_CHANNEL_DEFINITIONS_PER_TENANT,
                            "Inserting channel baseline definition disabled because active tenant cap is reached"
                        );
                    }
                    let (initial_enabled, initial_shadow) = resolve_new_channel_initial_flags(
                        parsed.default_enabled,
                        parsed.default_shadow,
                        parsed.privileged,
                        at_cap,
                        shadow_new_privileged,
                    );
                    if initial_enabled {
                        active_count += 1;
                    }
                    let deleted_max_version: Option<i32> = match sqlx::query_scalar(
                        "SELECT max_version FROM baseline_definition_deleted_versions \
                          WHERE tenant_id = $1 AND slug = $2",
                    )
                    .bind(&tenant)
                    .bind(&parsed.slug)
                    .fetch_optional(&mut *tx)
                    .await
                    {
                        Ok(v) => v,
                        Err(err) if is_undefined_table_error(&err) => None,
                        Err(err) => return Err(BaselineDefinitionError::Database(err)),
                    };
                    let initial_version = compute_next_custom_version(deleted_max_version);
                    sqlx::query(
                        "INSERT INTO baseline_definitions ( \
                             tenant_id, slug, version, origin, channel_id, upstream_sha, \
                             name, description, family, mode, privileged, enabled, shadow, \
                             default_enabled, default_shadow, spec_json, updated_by \
                         ) VALUES ( \
                             $1, $2, $15, 'channel', $3, $4, \
                             $5, $6, $7, $8, $9, $10, $11, \
                             $12, $13, $14, 'channel-sync' \
                         )",
                    )
                    .bind(&tenant)
                    .bind(&parsed.slug)
                    .bind(channel_id)
                    .bind(&upstream_sha)
                    .bind(parsed.name.trim())
                    .bind(parsed.description.trim())
                    .bind(parsed.family.trim())
                    .bind(parsed.mode.as_str())
                    .bind(parsed.privileged)
                    .bind(initial_enabled)
                    .bind(initial_shadow)
                    .bind(parsed.default_enabled)
                    .bind(parsed.default_shadow)
                    .bind(&spec_json)
                    .bind(initial_version)
                    .execute(&mut *tx)
                    .await?;
                    stats.added += 1;
                }
                Some(row) => {
                    let origin_raw: String = row.try_get("origin")?;
                    if origin_raw != BaselineDefinitionOrigin::Channel.as_str() {
                        tracing::warn!(
                            tenant = %tenant,
                            channel = channel_id,
                            slug = %parsed.slug,
                            existing_origin = %origin_raw,
                            "Skipping channel baseline definition that collides with existing non-channel row"
                        );
                        stats.unchanged += 1;
                        continue;
                    }

                    let existing_version: i32 = row.try_get("version")?;
                    let existing_channel_id: Option<String> = row.try_get("channel_id")?;
                    let existing_sha: Option<String> = row.try_get("upstream_sha")?;
                    let existing_name: String = row.try_get("name")?;
                    let existing_desc: String = row.try_get("description")?;
                    let existing_family: String = row.try_get("family")?;
                    let existing_mode: String = row.try_get("mode")?;
                    let existing_priv: bool = row.try_get("privileged")?;
                    let existing_def_en: bool = row.try_get("default_enabled")?;
                    let existing_def_sh: bool = row.try_get("default_shadow")?;
                    let existing_spec: Option<serde_json::Value> = row.try_get("spec_json")?;

                    let clean_name = parsed.name.trim();
                    let clean_desc = parsed.description.trim();
                    let clean_family = parsed.family.trim();
                    let clean_mode = parsed.mode.as_str();

                    let identical = existing_channel_id.as_deref() == Some(channel_id)
                        && existing_sha.as_deref() == Some(upstream_sha.as_str())
                        && existing_name == clean_name
                        && existing_desc == clean_desc
                        && existing_family == clean_family
                        && existing_mode == clean_mode
                        && existing_priv == parsed.privileged
                        && existing_def_en == parsed.default_enabled
                        && existing_def_sh == parsed.default_shadow
                        && existing_spec.as_ref() == Some(&spec_json);

                    if identical {
                        stats.unchanged += 1;
                        continue;
                    }

                    let spec_or_mode_changed =
                        existing_mode != clean_mode || existing_spec.as_ref() != Some(&spec_json);
                    let next_version = if spec_or_mode_changed {
                        existing_version.saturating_add(1)
                    } else {
                        existing_version
                    };

                    // Intentionally DOES NOT touch `enabled` or `shadow` — customer toggles win!
                    sqlx::query(
                        "UPDATE baseline_definitions \
                            SET version = $3, channel_id = $4, upstream_sha = $5, \
                                name = $6, description = $7, family = $8, mode = $9, \
                                privileged = $10, default_enabled = $11, default_shadow = $12, \
                                spec_json = $13, updated_by = 'channel-sync', updated_at = NOW() \
                          WHERE tenant_id = $1 AND slug = $2 AND origin = 'channel'",
                    )
                    .bind(&tenant)
                    .bind(&parsed.slug)
                    .bind(next_version)
                    .bind(channel_id)
                    .bind(&upstream_sha)
                    .bind(clean_name)
                    .bind(clean_desc)
                    .bind(clean_family)
                    .bind(clean_mode)
                    .bind(parsed.privileged)
                    .bind(parsed.default_enabled)
                    .bind(parsed.default_shadow)
                    .bind(&spec_json)
                    .execute(&mut *tx)
                    .await?;
                    stats.updated += 1;
                }
            }
        }

        tx.commit().await?;
        Ok(stats)
    }

    /// Return all known tenant IDs (always including the deployment default tenant)
    /// so background `baselines.main` content channel updates apply across every active tenant.
    pub async fn list_known_tenants(&self, default_tenant: &str) -> Result<Vec<String>, BaselineDefinitionError> {
        let mut tenants = BTreeSet::new();
        tenants.insert(normalize_tenant_id(default_tenant));

        match sqlx::query_scalar::<_, String>(
            "SELECT DISTINCT tenant_id FROM baseline_definitions",
        )
        .fetch_all(&self.pool)
        .await
        {
            Ok(rows) => {
                for t in rows {
                    tenants.insert(normalize_tenant_id(&t));
                }
            }
            Err(err) if is_undefined_table_error(&err) => {}
            Err(err) => return Err(BaselineDefinitionError::Database(err)),
        }

        match sqlx::query_scalar::<_, String>(
            "SELECT DISTINCT tenant_id FROM baseline_episodes",
        )
        .fetch_all(&self.pool)
        .await
        {
            Ok(rows) => {
                for t in rows {
                    tenants.insert(normalize_tenant_id(&t));
                }
            }
            Err(err) if is_undefined_table_error(&err) => {}
            Err(err) => {
                tracing::debug!(error = %err, "Could not query baseline_episodes tenants; using baseline_definitions tenants only");
            }
        }

        Ok(tenants.into_iter().collect())
    }

    /// Build the authoritative cross-tenant `PUT /internal/baseline/definitions` payload
    /// from PostgreSQL `baseline_definitions`.
    pub async fn build_spool_push_payload(
        &self,
        revision: u64,
    ) -> Result<SpoolBaselineDefinitionsPayload, BaselineDefinitionError> {
        let rows = match sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {SELECT_COLUMNS} \
               FROM baseline_definitions \
              ORDER BY tenant_id ASC, slug ASC"
        )))
        .fetch_all(&self.pool)
        .await
        {
            Ok(rows) => rows,
            Err(err) if is_undefined_table_error(&err) => {
                tracing::warn!(
                    "baseline_definitions table not yet present (N-1 upgrade); returning empty spool push payload"
                );
                return Ok(SpoolBaselineDefinitionsPayload {
                    revision,
                    tenants: Vec::new(),
                });
            }
            Err(err) => return Err(BaselineDefinitionError::Database(err)),
        };

        let mut records = Vec::with_capacity(rows.len());
        for row in &rows {
            match parse_record_row(row) {
                Ok(rec) => records.push(rec),
                Err(err) => {
                    tracing::warn!(error = %err, "Skipping malformed baseline_definitions row during spool payload build");
                }
            }
        }

        let mut tier0_by_tenant: BTreeMap<String, Vec<String>> = BTreeMap::new();
        // Enforce MAX_TIER0_SUBJECTS_PER_TENANT in SQL via window ranking (`P2-17`) and propagate
        // unexpected DB failures so a transient outage NEVER overwrites valid Tier-0 exemptions
        // with an empty list!
        match sqlx::query(
            "SELECT tenant_id, entity_value \
               FROM ( \
                   SELECT tenant_id, \
                          entity_value, \
                          ROW_NUMBER() OVER ( \
                              PARTITION BY lower(btrim(tenant_id)) \
                              ORDER BY lower(entity_value) ASC \
                          ) AS rn \
                     FROM baseline_entity_tags \
                    WHERE tier = 'tier0' \
               ) ranked \
              WHERE rn <= $1 \
              ORDER BY tenant_id ASC, lower(entity_value) ASC",
        )
        .bind(MAX_TIER0_SUBJECTS_PER_TENANT as i64)
        .fetch_all(&self.pool)
        .await
        {
            Ok(tag_rows) => {
                for row in &tag_rows {
                    if let (Ok(tenant_id), Ok(entity_value)) = (
                        row.try_get::<String, _>("tenant_id"),
                        row.try_get::<String, _>("entity_value"),
                    ) {
                        let norm_tenant = normalize_tenant_id(&tenant_id);
                        let norm_val = entity_value.trim().to_ascii_lowercase();
                        if !norm_val.is_empty() {
                            let bucket = tier0_by_tenant.entry(norm_tenant).or_default();
                            if bucket.len() < MAX_TIER0_SUBJECTS_PER_TENANT {
                                bucket.push(norm_val);
                            }
                        }
                    }
                }
            }
            Err(err) if is_undefined_table_error(&err) => {
                tracing::debug!(
                    "baseline_entity_tags table not yet present (N-1 upgrade); skipping tier0_subjects sync"
                );
            }
            Err(err) => {
                tracing::error!(
                    error = %err,
                    "Aborting baseline definitions spool payload publication because reading baseline_entity_tags tier0 subjects failed"
                );
                return Err(BaselineDefinitionError::Database(err));
            }
        }

        let payload =
            build_spool_push_payload_from_records_with_tier0(revision, &records, &tier0_by_tenant);
        if self.is_n_minus_1_compat_active().await {
            Ok(filter_spool_payload_for_n_minus_1(&payload))
        } else {
            Ok(payload)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf_clause(
        field: &str,
        op: BaselineWhereOp,
        value: Option<&str>,
        values: Vec<&str>,
        case_sensitive: bool,
    ) -> BaselineWhereClause {
        BaselineWhereClause {
            field: field.into(),
            op,
            value: value.map(str::to_string),
            values: values.into_iter().map(str::to_string).collect(),
            case_sensitive,
            normalizer: None,
            any_of: Vec::new(),
        }
    }

    fn sample_categorical_spec() -> BaselineDefinitionSpec {
        BaselineDefinitionSpec {
            schema_version: BASELINE_SPEC_SCHEMA_VERSION_V1,
            engine_min_version: None,
            match_spec: BaselineMatchSpec {
                class_uids: vec![4003],
                source_types: vec!["dns_logs".into()],
                where_clauses: vec![leaf_clause(
                    "query.type",
                    BaselineWhereOp::In,
                    None,
                    vec!["TXT", "NULL"],
                    false,
                )],
                any_of: Vec::new(),
            },
            subject: BaselineSubjectSpec {
                fields: vec!["device.hostname|src_endpoint.ip".into()],
                kind: "host".into(),
                normalizer: BaselineNormalizer::Lower,
                join: None,
                normalizers: Vec::new(),
            },
            object: Some(BaselineObjectSpec {
                fields: vec!["query.hostname".into()],
                join: None,
                normalizer: BaselineNormalizer::RegisteredDomain,
                fan_out: false,
                max_fan_out: None,
            }),
            metric: None,
            ratio: None,
            thresholds: BaselineThresholdsSpec::default(),
            limits: BaselineLimitsSpec::default(),
        }
    }

    #[test]
    fn builtin_catalog_has_47_unique_entries_with_exact_shadow_defaults() {
        assert_eq!(BUILTIN_BASELINE_CATALOG.len(), 47);

        let mut slugs = BTreeSet::new();
        let mut shadow_slugs = BTreeSet::new();
        for entry in BUILTIN_BASELINE_CATALOG {
            assert!(slugs.insert(entry.slug), "duplicate builtin slug {}", entry.slug);
            assert!(!entry.slug.starts_with("custom."));
            assert!(entry.default_enabled, "{} must default enabled", entry.slug);
            assert!(
                ALLOWED_BASELINE_FAMILIES.contains(&entry.family),
                "unexpected family {} on {}",
                entry.family,
                entry.slug
            );
            assert!(!entry.name.trim().is_empty());
            assert!(!entry.description.trim().is_empty());
            if entry.default_shadow {
                shadow_slugs.insert(entry.slug);
            }
        }

        let expected_shadow: BTreeSet<&str> = [
            "web.client_cluster_route",
            "network.host_destination",
            "network.host_bytes_out",
            "network.domain_subdomain_cardinality",
            "sequence.transition_rare",
        ]
        .into_iter()
        .collect();
        assert_eq!(shadow_slugs, expected_shadow);
    }

    #[test]
    fn all_17_bundled_starter_pack_yamls_parse_and_validate_cleanly() {
        assert_eq!(BUNDLED_STARTER_PACK_FILES.len(), 17);
        let mut seen = BTreeSet::new();
        for (filename, content) in BUNDLED_STARTER_PACK_FILES {
            assert!(is_yaml_pack_path(filename), "expected yaml path: {filename}");
            let parsed = parse_baseline_definition_yaml(content.as_bytes())
                .unwrap_or_else(|e| panic!("starter pack {filename} failed validation: {e}"));
            assert!(
                seen.insert(parsed.slug.clone()),
                "duplicate starter pack slug {}",
                parsed.slug
            );
            assert!(
                filename.starts_with(&parsed.slug),
                "filename {filename} should match slug {}",
                parsed.slug
            );
        }

        // Verify key defaults specified for all 10 curated starter packs (8 enabled + 2 opt-in).
        let by_slug: BTreeMap<String, ChannelBaselineYamlDefinition> = BUNDLED_STARTER_PACK_FILES
            .iter()
            .map(|(_, c)| {
                let d = parse_baseline_definition_yaml(c.as_bytes()).unwrap();
                (d.slug.clone(), d)
            })
            .collect();

        let sf = &by_slug["snowflake_schema_fanout"];
        assert_eq!(sf.family, "cloud_iam");
        assert_eq!(sf.mode, BaselineDefinitionMode::Cardinality);
        assert!(!sf.default_enabled && !sf.default_shadow);
        assert!(sf.spec.match_spec.class_uids.contains(&6005));

        let sap = &by_slug["erp_sap_bulk_export"];
        assert_eq!(sap.family, "cloud_iam");
        assert_eq!(sap.mode, BaselineDefinitionMode::Volume);
        assert!(!sap.default_enabled && sap.default_shadow);

        let gh = &by_slug["ci_github_secret_access"];
        assert_eq!(gh.family, "cloud_iam");
        assert_eq!(gh.mode, BaselineDefinitionMode::Categorical);
        assert!(gh.privileged && gh.default_enabled && !gh.default_shadow);
        assert_eq!(gh.spec.thresholds.min_active_days, 0);

        let bg = &by_slug["idp_breakglass_admin_login"];
        assert_eq!(bg.family, "identity");
        assert_eq!(bg.mode, BaselineDefinitionMode::Categorical);
        assert!(bg.privileged && bg.default_enabled && !bg.default_shadow);
        assert_eq!(bg.spec.thresholds.min_active_days, 0);

        let s3 = &by_slug["s3_cross_account_exfil"];
        assert_eq!(s3.family, "cloud_iam");
        assert_eq!(s3.mode, BaselineDefinitionMode::Volume);
        assert!(s3.default_enabled && s3.default_shadow);
        assert!(s3
            .spec
            .metric
            .as_ref()
            .unwrap()
            .field
            .contains("http_response.length"));

        let k8s = &by_slug["k8s_pod_exec_egress"];
        assert_eq!(k8s.family, "process");
        assert_eq!(k8s.mode, BaselineDefinitionMode::Categorical);
        assert!(k8s.privileged && k8s.default_enabled && !k8s.default_shadow);
        assert_eq!(k8s.spec.thresholds.min_active_days, 0);

        let dns = &by_slug["dns_txt_null_tunneling"];
        assert_eq!(dns.family, "network");
        assert_eq!(dns.mode, BaselineDefinitionMode::RateBurst);
        assert!(dns.default_enabled && dns.default_shadow);

        let oauth = &by_slug["saas_oauth_app_consent_rare"];
        assert_eq!(oauth.family, "identity");
        assert_eq!(oauth.mode, BaselineDefinitionMode::Categorical);
        assert!(oauth.privileged && oauth.default_enabled && !oauth.default_shadow);
        assert_eq!(oauth.spec.thresholds.min_active_days, 0);

        let m365 = &by_slug["m365_mailbox_takeover"];
        assert_eq!(m365.family, "identity");
        assert_eq!(m365.mode, BaselineDefinitionMode::Categorical);
        assert!(m365.privileged && m365.default_enabled && !m365.default_shadow);
        assert_eq!(m365.spec.thresholds.min_active_days, 0);

        let saas_files = &by_slug["saas_file_exfil_burst"];
        assert_eq!(saas_files.family, "file");
        assert_eq!(saas_files.mode, BaselineDefinitionMode::RateBurst);
        assert!(!saas_files.privileged && saas_files.default_enabled && saas_files.default_shadow);

        // v2.7.3-rc.5: 7 new parser-verified starter packs (4 enabled + 3 opt-in -> 12 enabled total).
        let ad_lat = &by_slug["ad_workstation_lateral_logon"];
        assert_eq!(ad_lat.family, "identity");
        assert_eq!(ad_lat.mode, BaselineDefinitionMode::Categorical);
        assert!(!ad_lat.privileged && ad_lat.default_enabled && ad_lat.default_shadow);

        let pam = &by_slug["pam_vault_secret_retrieval_burst"];
        assert_eq!(pam.family, "identity");
        assert_eq!(pam.mode, BaselineDefinitionMode::RateBurst);
        assert!(!pam.default_enabled && pam.default_shadow);
        assert_eq!(pam.spec.thresholds.tenure_scope.as_deref(), Some("global_subject"));

        let email = &by_slug["email_outbound_recipient_burst"];
        assert_eq!(email.family, "network");
        assert_eq!(email.mode, BaselineDefinitionMode::Cardinality);
        assert!(email.default_enabled && email.default_shadow);
        assert!(email.spec.object.as_ref().unwrap().fan_out);

        let lsass = &by_slug["edr_lsass_process_access_actor"];
        assert_eq!(lsass.family, "process");
        assert_eq!(lsass.mode, BaselineDefinitionMode::Categorical);
        assert!(lsass.privileged && lsass.default_enabled && lsass.default_shadow);
        assert_eq!(lsass.spec.thresholds.min_active_days, 0);

        let drv = &by_slug["endpoint_driver_module_load_rare"];
        assert_eq!(drv.family, "process");
        assert_eq!(drv.mode, BaselineDefinitionMode::Categorical);
        assert!(drv.default_enabled && drv.default_shadow);
        assert_eq!(drv.spec.object.as_ref().unwrap().normalizer, BaselineNormalizer::FilePath);

        let bq = &by_slug["gcp_bigquery_export_burst"];
        assert_eq!(bq.family, "cloud_iam");
        assert_eq!(bq.mode, BaselineDefinitionMode::RateBurst);
        assert!(!bq.default_enabled && bq.default_shadow);
        assert_eq!(bq.spec.subject.normalizer, BaselineNormalizer::CloudPrincipal);

        let slack = &by_slug["slack_file_export_burst"];
        assert_eq!(slack.family, "file");
        assert_eq!(slack.mode, BaselineDefinitionMode::RateBurst);
        assert!(!slack.default_enabled && slack.default_shadow);

        let enabled_count = by_slug.values().filter(|d| d.default_enabled).count();
        assert_eq!(enabled_count, 12);
    }

    #[test]
    fn validator_enforces_slug_forbidden_class_uids_paths_modes_and_thresholds() {
        let valid = sample_categorical_spec();
        assert!(validate_baseline_definition_spec(
            "dns_txt_custom",
            BaselineDefinitionMode::Categorical,
            &valid
        )
        .is_ok());

        // Slug checks: empty, too long, uppercase, builtin collision, custom. prefix
        assert!(validate_baseline_definition_spec("", BaselineDefinitionMode::Categorical, &valid).is_err());
        assert!(validate_baseline_definition_spec(&"a".repeat(65), BaselineDefinitionMode::Categorical, &valid).is_err());
        assert!(validate_baseline_definition_spec("BadSlug", BaselineDefinitionMode::Categorical, &valid).is_err());
        assert!(validate_baseline_definition_spec("custom.foo", BaselineDefinitionMode::Categorical, &valid).is_err());
        assert!(validate_baseline_definition_spec("cloud.principal_op_family", BaselineDefinitionMode::Categorical, &valid).is_err());

        // Forbidden recursive class UIDs 2004 & 2099
        for forbidden in [2004, 2099] {
            let mut bad = valid.clone();
            bad.match_spec.class_uids = vec![4003, forbidden];
            let err = validate_baseline_definition_spec(
                "ok_slug",
                BaselineDefinitionMode::Categorical,
                &bad,
            )
            .unwrap_err();
            assert!(err.contains(&forbidden.to_string()), "unexpected error: {err}");
        }

        // Empty or >16 class_uids
        let mut empty_uids = valid.clone();
        empty_uids.match_spec.class_uids.clear();
        assert!(validate_baseline_definition_spec("ok_slug", BaselineDefinitionMode::Categorical, &empty_uids).is_err());
        let mut too_many_uids = valid.clone();
        too_many_uids.match_spec.class_uids = (1001..1018).collect();
        assert!(validate_baseline_definition_spec("ok_slug", BaselineDefinitionMode::Categorical, &too_many_uids).is_err());

        // Where clause operator constraints & invalid dot paths
        let mut bad_where = valid.clone();
        bad_where.match_spec.where_clauses = vec![leaf_clause(
            "a.b.c.d.e.f.g.h.i", // 9 segments > 8
            BaselineWhereOp::Exists,
            None,
            vec![],
            false,
        )];
        assert!(validate_baseline_definition_spec("ok_slug", BaselineDefinitionMode::Categorical, &bad_where).is_err());

        let mut eq_missing_val = valid.clone();
        eq_missing_val.match_spec.where_clauses = vec![leaf_clause(
            "status_id",
            BaselineWhereOp::Eq,
            None,
            vec![],
            false,
        )];
        assert!(validate_baseline_definition_spec("ok_slug", BaselineDefinitionMode::Categorical, &eq_missing_val).is_err());

        let mut in_empty = valid.clone();
        in_empty.match_spec.where_clauses = vec![leaf_clause(
            "status_id",
            BaselineWhereOp::In,
            None,
            vec![],
            false,
        )];
        assert!(validate_baseline_definition_spec("ok_slug", BaselineDefinitionMode::Categorical, &in_empty).is_err());

        // Ambiguous where clauses (both value & values, or value on exists) rejected to match spool compiler.
        let mut eq_with_values = valid.clone();
        eq_with_values.match_spec.where_clauses = vec![leaf_clause(
            "status_id",
            BaselineWhereOp::Eq,
            Some("1"),
            vec!["2"],
            false,
        )];
        assert!(validate_baseline_definition_spec("ok_slug", BaselineDefinitionMode::Categorical, &eq_with_values).is_err());

        let mut exists_with_val = valid.clone();
        exists_with_val.match_spec.where_clauses = vec![leaf_clause(
            "status_id",
            BaselineWhereOp::Exists,
            Some("1"),
            vec![],
            false,
        )];
        assert!(validate_baseline_definition_spec("ok_slug", BaselineDefinitionMode::Categorical, &exists_with_val).is_err());

        // Hidden directory YAML files (e.g. .github/workflows/ci.yml) skipped cleanly.
        assert!(!is_yaml_pack_path(".github/workflows/ci.yml"));
        assert!(!is_yaml_pack_path("README.md"));
        assert!(is_yaml_pack_path("packs/snowflake_schema_fanout.yaml"));

        // Categorical/Cardinality require object; Volume requires metric
        let mut no_obj = valid.clone();
        no_obj.object = None;
        assert!(validate_baseline_definition_spec("ok_slug", BaselineDefinitionMode::Categorical, &no_obj).is_err());
        assert!(validate_baseline_definition_spec("ok_slug", BaselineDefinitionMode::Cardinality, &no_obj).is_err());
        assert!(validate_baseline_definition_spec("ok_slug", BaselineDefinitionMode::RateBurst, &no_obj).is_ok());

        let mut vol_no_metric = no_obj.clone();
        assert!(validate_baseline_definition_spec("ok_slug", BaselineDefinitionMode::Volume, &vol_no_metric).is_err());
        vol_no_metric.metric = Some(BaselineMetricSpec {
            field: "traffic.bytes_out".into(),
        });
        vol_no_metric.thresholds.burst_floor = 10_485_760.0; // UI Data Volume Exfil preset (10 MiB)
        assert!(validate_baseline_definition_spec("ok_slug", BaselineDefinitionMode::Volume, &vol_no_metric).is_ok());

        // Aligned threshold bounds (P1-23 / P1-24 + v2.7.3-rc.4 privileged Day-0):
        // non-privileged min_active_days must be 1..=90 (0 rejected!), while privileged
        // definitions allow 0..=90 so first-ever rare privileged events are scored immediately.
        let mut zero_days = valid.clone();
        zero_days.thresholds.min_active_days = 0;
        assert!(validate_baseline_definition_spec("ok_slug", BaselineDefinitionMode::Categorical, &zero_days).is_err());
        assert!(validate_baseline_definition_spec_for("ok_slug", BaselineDefinitionMode::Categorical, true, &zero_days).is_ok());
        // metric.field accepts `|` fallback chains (up to 6 paths).
        let mut vol_chain = no_obj.clone();
        vol_chain.metric = Some(BaselineMetricSpec {
            field: "traffic.bytes_out|http_response.length|unmapped.bytesTransferredOut|unmapped.bytes_sent|unmapped.object_size".into(),
        });
        assert!(validate_baseline_definition_spec("ok_slug", BaselineDefinitionMode::Volume, &vol_chain).is_ok());
        let mut too_many_days = valid.clone();
        too_many_days.thresholds.min_active_days = 91;
        assert!(validate_baseline_definition_spec("ok_slug", BaselineDefinitionMode::Categorical, &too_many_days).is_err());

        let mut bad_fanout_hi = valid.clone();
        bad_fanout_hi.thresholds.fanout_threshold = 513;
        assert!(validate_baseline_definition_spec("ok_slug", BaselineDefinitionMode::Cardinality, &bad_fanout_hi).is_err());
        let mut ok_fanout_512 = valid.clone();
        ok_fanout_512.thresholds.fanout_threshold = 512;
        assert!(validate_baseline_definition_spec("ok_slug", BaselineDefinitionMode::Cardinality, &ok_fanout_512).is_ok());

        let mut ok_rate_floor_high = no_obj.clone();
        ok_rate_floor_high.thresholds.burst_floor = 10_485_760.0;
        assert!(validate_baseline_definition_spec("ok_slug", BaselineDefinitionMode::RateBurst, &ok_rate_floor_high).is_ok());
        let mut bad_burst_floor_over = no_obj.clone();
        bad_burst_floor_over.thresholds.burst_floor = 1_000_000_000_001.0;
        assert!(validate_baseline_definition_spec("ok_slug", BaselineDefinitionMode::RateBurst, &bad_burst_floor_over).is_err());
        let mut bad_burst_floor_zero = no_obj.clone();
        bad_burst_floor_zero.thresholds.burst_floor = 0.0;
        assert!(validate_baseline_definition_spec("ok_slug", BaselineDefinitionMode::RateBurst, &bad_burst_floor_zero).is_err());

        // Serialized spec JSON size cap (<= 16 KiB, P1-20).
        let mut giant_spec = valid.clone();
        giant_spec.match_spec.where_clauses = (0..10)
            .map(|i| BaselineWhereClause {
                field: format!("unmapped.field_{i}"),
                op: BaselineWhereOp::In,
                value: None,
                values: (0..40).map(|j| format!("v{j}_{}", "x".repeat(60))).collect(),
                case_sensitive: false,
                normalizer: None,
                any_of: Vec::new(),
            })
            .collect();
        let size_err = validate_baseline_definition_spec(
            "ok_slug",
            BaselineDefinitionMode::Categorical,
            &giant_spec,
        )
        .unwrap_err();
        assert!(
            size_err.contains("exceeds maximum"),
            "expected spec size cap error, got: {size_err}"
        );

        let mut nan_surprise = valid.clone();
        nan_surprise.thresholds.surprise_floor_bits = f64::NAN;
        assert!(validate_baseline_definition_spec("ok_slug", BaselineDefinitionMode::Categorical, &nan_surprise).is_err());

        let mut bad_edges = valid.clone();
        bad_edges.limits.max_edges_per_tenant = 50;
        assert!(validate_baseline_definition_spec("ok_slug", BaselineDefinitionMode::Categorical, &bad_edges).is_err());

        // Delete-then-recreate version continuity + channel auto-apply privileged shadow policy.
        assert_eq!(compute_next_custom_version(None), 1);
        assert_eq!(compute_next_custom_version(Some(1)), 2);
        assert_eq!(compute_next_custom_version(Some(4)), 5);
        assert_eq!(
            resolve_new_channel_initial_flags(true, false, true, false, true),
            (true, true),
            "background channel sync must default new privileged packs to shadow=true"
        );
        assert_eq!(
            resolve_new_channel_initial_flags(true, false, true, false, false),
            (true, false),
            "interactive sync preserves YAML default_shadow"
        );
        assert_eq!(
            resolve_new_channel_initial_flags(false, false, true, false, true),
            (false, true),
            "default_enabled=false must stay disabled"
        );
        assert_eq!(
            resolve_new_channel_initial_flags(true, false, false, true, true),
            (false, false),
            "active cap forces disabled without forcing shadow on non-privileged"
        );
    }

    #[test]
    fn spec_wire_serialization_matches_snake_case_contract_with_match_and_where_keys() {
        let spec = sample_categorical_spec();
        let val = serde_json::to_value(&spec).unwrap();
        assert_eq!(val["match"]["class_uids"], serde_json::json!([4003]));
        assert_eq!(val["match"]["source_types"], serde_json::json!(["dns_logs"]));
        assert_eq!(val["match"]["where"][0]["field"], "query.type");
        assert_eq!(val["match"]["where"][0]["op"], "in");
        assert_eq!(val["subject"]["normalizer"], "lower");
        assert_eq!(val["object"]["normalizer"], "registered_domain");
        assert_eq!(val["thresholds"]["min_active_days"], 3);
        assert_eq!(val["limits"]["max_edges_per_tenant"], 50_000);

        // Minimal UI payload omitting optional fields deserializes cleanly with defaults.
        let minimal = serde_json::json!({
            "match": { "class_uids": [4003] },
            "subject": { "fields": ["device.hostname"] },
            "object": { "fields": ["query.hostname"] }
        });
        let parsed: BaselineDefinitionSpec = serde_json::from_value(minimal).unwrap();
        assert_eq!(parsed.subject.kind, "entity");
        assert_eq!(parsed.subject.normalizer, BaselineNormalizer::Lower);
        assert_eq!(parsed.thresholds.min_active_days, 3);
        assert_eq!(parsed.limits.max_edges_per_tenant, 50_000);
        assert!(validate_baseline_definition_spec("minimal_dns", BaselineDefinitionMode::Categorical, &parsed).is_ok());
    }

    #[test]
    fn spool_push_payload_emits_only_overridden_builtins_and_enabled_custom_and_channel_defs() {
        let now = Utc::now();
        let records = vec![
            // Untouched default built-in -> MUST emit ZERO overrides so spool's warmup/bare-IP/quarantine guards are never clobbered!
            BaselineDefinitionRecord {
                id: Uuid::new_v4(),
                tenant_id: "default".into(),
                slug: "network.host_destination".into(),
                version: 1,
                origin: BaselineDefinitionOrigin::Builtin,
                channel_id: None,
                upstream_sha: None,
                name: "Host outbound destination".into(),
                description: String::new(),
                family: "network".into(),
                mode: BaselineDefinitionMode::Categorical,
                privileged: false,
                enabled: true,
                shadow: true,
                default_enabled: true,
                default_shadow: true,
                spec: None,
                updated_by: None,
                created_at: now,
                updated_at: now,
            },
            // Built-in whose `enabled` was disabled while `shadow` stayed default -> emits override with `shadow` OMITTED (`None`)!
            BaselineDefinitionRecord {
                id: Uuid::new_v4(),
                tenant_id: "default".into(),
                slug: "process.host_process".into(),
                version: 1,
                origin: BaselineDefinitionOrigin::Builtin,
                channel_id: None,
                upstream_sha: None,
                name: "Host process execution".into(),
                description: String::new(),
                family: "process".into(),
                mode: BaselineDefinitionMode::Categorical,
                privileged: false,
                enabled: false,
                shadow: false,
                default_enabled: true,
                default_shadow: false,
                spec: None,
                updated_by: Some("admin".into()),
                created_at: now,
                updated_at: now,
            },
            // Built-in whose `shadow` was explicitly changed from default `true` -> `false` -> emits override with `shadow: Some(false)`!
            BaselineDefinitionRecord {
                id: Uuid::new_v4(),
                tenant_id: "default".into(),
                slug: "web.client_cluster_route".into(),
                version: 1,
                origin: BaselineDefinitionOrigin::Builtin,
                channel_id: None,
                upstream_sha: None,
                name: "Client cluster route access".into(),
                description: String::new(),
                family: "web_api".into(),
                mode: BaselineDefinitionMode::Categorical,
                privileged: false,
                enabled: true,
                shadow: false,
                default_enabled: true,
                default_shadow: true,
                spec: None,
                updated_by: Some("admin".into()),
                created_at: now,
                updated_at: now,
            },
            BaselineDefinitionRecord {
                id: Uuid::new_v4(),
                tenant_id: "default".into(),
                slug: "snowflake_schema_fanout".into(),
                version: 2,
                origin: BaselineDefinitionOrigin::Channel,
                channel_id: Some(BASELINES_CONTENT_CHANNEL_ID.into()),
                upstream_sha: Some("abc".into()),
                name: "Snowflake schema fan-out".into(),
                description: String::new(),
                family: "cloud_iam".into(),
                mode: BaselineDefinitionMode::Cardinality,
                privileged: false,
                enabled: true,
                shadow: false,
                default_enabled: true,
                default_shadow: false,
                spec: Some(sample_categorical_spec()),
                updated_by: Some("channel-sync".into()),
                created_at: now,
                updated_at: now,
            },
            BaselineDefinitionRecord {
                id: Uuid::new_v4(),
                tenant_id: "default".into(),
                slug: "disabled_custom".into(),
                version: 1,
                origin: BaselineDefinitionOrigin::Custom,
                channel_id: None,
                upstream_sha: None,
                name: "Disabled custom".into(),
                description: String::new(),
                family: "custom".into(),
                mode: BaselineDefinitionMode::Categorical,
                privileged: false,
                enabled: false,
                shadow: false,
                default_enabled: true,
                default_shadow: false,
                spec: Some(sample_categorical_spec()),
                updated_by: None,
                created_at: now,
                updated_at: now,
            },
        ];

        let payload = build_spool_push_payload_from_records(7, &records);
        assert!(validate_spool_push_payload_size(&payload).is_ok());
        let wire = serde_json::to_value(&payload).unwrap();
        assert_eq!(wire["revision"], 7);
        assert_eq!(wire["tenants"].as_array().unwrap().len(), 1);
        assert_eq!(wire["tenants"][0]["tenant_id"], "default");
        assert_eq!(
            wire["tenants"][0]["builtin_overrides"],
            serde_json::json!([
                {
                    "relation": "process.host_process",
                    "enabled": false,
                },
                {
                    "relation": "web.client_cluster_route",
                    "enabled": true,
                    "shadow": false,
                },
            ])
        );
        let defs = wire["tenants"][0]["definitions"].as_array().unwrap();
        assert_eq!(defs.len(), 1, "disabled custom definition must be omitted");
        assert_eq!(defs[0]["slug"], "snowflake_schema_fanout");
        assert_eq!(defs[0]["version"], 2);
        assert_eq!(defs[0]["mode"], "cardinality");
        assert_eq!(defs[0]["spec"]["match"]["class_uids"], serde_json::json!([4003]));
    }

    #[test]
    fn dynamic_engine_v2_where_ops_normalizers_tenure_scope_and_fan_out_validate() {
        let mut spec = sample_categorical_spec();
        spec.match_spec.where_clauses = vec![
            leaf_clause(
                "api.operation",
                BaselineWhereOp::ContainsAny,
                None,
                vec!["export", "extract"],
                false,
            ),
            leaf_clause("file.name", BaselineWhereOp::Suffix, Some(".exe"), vec![], false),
            leaf_clause("traffic.bytes_out", BaselineWhereOp::Gte, Some("1024.5"), vec![], false),
            leaf_clause("email.from", BaselineWhereOp::NeqField, Some("email.to"), vec![], false),
        ];
        spec.subject.normalizer = BaselineNormalizer::CloudPrincipal;
        let obj = spec.object.as_mut().unwrap();
        obj.normalizer = BaselineNormalizer::FilePath;
        obj.fan_out = true;
        spec.thresholds.tenure_scope = Some("global_subject".into());
        assert!(validate_baseline_definition_spec(
            "v2_valid_spec",
            BaselineDefinitionMode::Categorical,
            &spec
        )
        .is_ok());

        // Non-numeric gt/gte/lt/lte rejected.
        let mut bad_num = spec.clone();
        bad_num.match_spec.where_clauses = vec![leaf_clause(
            "traffic.bytes_out",
            BaselineWhereOp::Gt,
            Some("not_a_number"),
            vec![],
            false,
        )];
        assert!(validate_baseline_definition_spec("v2_bad_num", BaselineDefinitionMode::Categorical, &bad_num).is_err());

        // Invalid dot-path on eq_field/neq_field rejected.
        let mut bad_field = spec.clone();
        bad_field.match_spec.where_clauses = vec![leaf_clause(
            "email.from",
            BaselineWhereOp::EqField,
            Some("not a valid path!"),
            vec![],
            false,
        )];
        assert!(validate_baseline_definition_spec("v2_bad_field", BaselineDefinitionMode::Categorical, &bad_field).is_err());

        // Invalid tenure_scope rejected.
        let mut bad_scope = spec.clone();
        bad_scope.thresholds.tenure_scope = Some("invalid_scope".into());
        assert!(validate_baseline_definition_spec("v2_bad_scope", BaselineDefinitionMode::Categorical, &bad_scope).is_err());
    }

    #[test]
    fn engine_v2_version_gating_regex_bounds_or_composite_subjects_and_fan_out_cap() {
        // 1. Valid Engine v2 YAML pack using `spec_v2:` (fail-closed on older v1 engines!),
        //    OR (`any_of`), bounded `regex`, `suffix_any`, `field_ne` with `email_domain`,
        //    composite subject (`user + app`), and configurable `max_fan_out: 32`.
        let v2_yaml = r#"
schema_version: 2
engine_min_version: "2.7.4"
slug: v2_composite_external_mail
name: External sensitive attachment burst per user+app
description: Engine v2 pack testing OR, regex, suffix_any, normalized field_ne, composite subject, and max_fan_out.
family: network
mode: cardinality
privileged: false
default_enabled: true
default_shadow: true
spec_v2:
  match:
    class_uids: [4009]
    source_types: [microsoft_365]
    where:
      - field: email.from
        op: field_ne
        value: email.to
        normalizer: email_domain
      - field: email.size
        op: gte
        value: 2048
      - any_of:
          - field: email.subject
            op: regex
            value: "(?i)(wire|invoice)[-_ ]?[0-9]{2,6}"
          - field: email.files.name
            op: suffix_any
            values: [".zip", ".7z", ".rar"]
  subject:
    fields:
      - email.from
      - app_name|metadata.product.name
    join: "+"
    normalizers: [lower, lower]
    kind: user
  object:
    fields:
      - email.to
    normalizer: email_domain
    fan_out: true
    max_fan_out: 32
  thresholds:
    min_active_days: 3
    fanout_threshold: 10
"#;
        let parsed = parse_baseline_definition_yaml(v2_yaml.as_bytes())
            .expect("valid v2 pack must parse and validate");
        assert_eq!(parsed.schema_version, 2);
        assert_eq!(parsed.spec.schema_version, 2);
        assert_eq!(parsed.engine_min_version.as_deref(), Some("2.7.4"));
        assert_eq!(parsed.spec.subject.join.as_deref(), Some("+"));
        assert_eq!(parsed.spec.object.as_ref().unwrap().max_fan_out, Some(32));
        assert!(!parsed.spec.v2_features_used().is_empty());

        // 2. Older v1 engine simulation: a struct lacking `spec_v2` alias MUST reject `v2_yaml`!
        #[derive(Deserialize)]
        #[allow(dead_code)]
        struct LegacyV1YamlHeader {
            slug: String,
            spec: serde_yaml::Value,
        }
        assert!(
            serde_yaml::from_slice::<LegacyV1YamlHeader>(v2_yaml.as_bytes()).is_err(),
            "older v1 parser MUST fail closed on spec_v2 pack instead of silently misreading it"
        );

        // 3. Using v2 features with schema_version: 1 MUST be rejected with a clear error.
        let v1_with_v2_feature = r#"
slug: bad_unversioned_v2
name: Unversioned v2 feature
family: network
mode: categorical
spec:
  match:
    class_uids: [4003]
    where:
      - field: query.hostname
        op: regex
        value: "^[a-z0-9]{16}\\.evil\\.com$"
  subject:
    fields: [device.hostname]
  object:
    fields: [query.hostname]
"#;
        let err = parse_baseline_definition_yaml(v1_with_v2_feature.as_bytes()).unwrap_err();
        assert!(
            err.contains("schema_version: 2"),
            "expected version-gating error, got: {err}"
        );

        // 4. Future schema_version (> 2), future engine_min_version (> 2.7.4), and unknown fields rejected.
        let future_schema = v2_yaml.replace("schema_version: 2", "schema_version: 3");
        let err = parse_baseline_definition_yaml(future_schema.as_bytes()).unwrap_err();
        assert!(err.contains("schema_version"), "got: {err}");

        let future_engine = v2_yaml.replace("\"2.7.4\"", "\"2.9.0\"");
        let err = parse_baseline_definition_yaml(future_engine.as_bytes()).unwrap_err();
        assert!(err.contains("engine_min_version"), "got: {err}");

        let unknown_field = format!("{v2_yaml}\nfuture_unrecognized_flag: true\n");
        assert!(
            parse_baseline_definition_yaml(unknown_field.as_bytes()).is_err(),
            "unknown fields must be rejected via deny_unknown_fields"
        );

        // 5. Regex cost caps: invalid syntax, >256 bytes, oversized compiled NFA, and >4 regex clauses rejected.
        let mut rx_spec = sample_categorical_spec();
        rx_spec.schema_version = 2;
        rx_spec.match_spec.where_clauses = vec![leaf_clause(
            "query.hostname",
            BaselineWhereOp::Regex,
            Some("[unterminated"),
            vec![],
            false,
        )];
        assert!(validate_baseline_definition_spec("rx_syntax", BaselineDefinitionMode::Categorical, &rx_spec).is_err());

        let long_pat = "a".repeat(MAX_REGEX_PATTERN_LEN + 1);
        rx_spec.match_spec.where_clauses = vec![leaf_clause(
            "query.hostname",
            BaselineWhereOp::Regex,
            Some(&long_pat),
            vec![],
            false,
        )];
        assert!(validate_baseline_definition_spec("rx_len", BaselineDefinitionMode::Categorical, &rx_spec).is_err());

        // Oversized compiled NFA (`[a-z]{5000}` exceeds 64 KiB RegexBuilder::size_limit).
        rx_spec.match_spec.where_clauses = vec![leaf_clause(
            "query.hostname",
            BaselineWhereOp::Regex,
            Some("[a-z]{5000}"),
            vec![],
            false,
        )];
        assert!(validate_baseline_definition_spec("rx_nfa_cap", BaselineDefinitionMode::Categorical, &rx_spec).is_err());

        // > 4 regex clauses per definition rejected.
        rx_spec.match_spec.where_clauses = (0..=MAX_REGEX_CLAUSES_PER_DEFINITION)
            .map(|i| {
                leaf_clause(
                    &format!("unmapped.f{i}"),
                    BaselineWhereOp::Regex,
                    Some("^foo[0-9]+$"),
                    vec![],
                    false,
                )
            })
            .collect();
        let err = validate_baseline_definition_spec("rx_count", BaselineDefinitionMode::Categorical, &rx_spec)
            .unwrap_err();
        assert!(err.contains("regex clauses"), "got: {err}");

        // 6. Composite subject & max_fan_out validation errors.
        let mut bad_comp = sample_categorical_spec();
        bad_comp.schema_version = 2;
        bad_comp.subject.join = Some("+".into()); // only 1 field -> invalid
        assert!(validate_baseline_definition_spec("comp_one", BaselineDefinitionMode::Categorical, &bad_comp).is_err());

        bad_comp.subject.fields = vec!["actor.user.name".into(), "app_name".into()];
        bad_comp.subject.normalizers = vec![BaselineNormalizer::Lower]; // length mismatch
        assert!(validate_baseline_definition_spec("comp_norm_len", BaselineDefinitionMode::Categorical, &bad_comp).is_err());

        let mut bad_fan = sample_categorical_spec();
        bad_fan.schema_version = 2;
        bad_fan.object.as_mut().unwrap().max_fan_out = Some(32); // fan_out=false -> invalid
        assert!(validate_baseline_definition_spec("fan_no_flag", BaselineDefinitionMode::Categorical, &bad_fan).is_err());
        bad_fan.object.as_mut().unwrap().fan_out = true;
        bad_fan.object.as_mut().unwrap().max_fan_out = Some(MAX_OBJECT_FAN_OUT_CAP + 1); // >64 -> invalid
        assert!(validate_baseline_definition_spec("fan_over_cap", BaselineDefinitionMode::Categorical, &bad_fan).is_err());
    }

    #[test]
    fn ratio_mode_and_rolling_window_days_validation_and_v2_gating() {
        let mut ratio_spec = sample_categorical_spec();
        ratio_spec.object = None;
        ratio_spec.ratio = Some(BaselineRatioSpec {
            numerator_where: vec![leaf_clause(
                "api.operation",
                BaselineWhereOp::In,
                None,
                vec!["DeleteObject", "DeleteObjects"],
                false,
            )],
            denominator_where: vec![leaf_clause(
                "api.operation",
                BaselineWhereOp::In,
                None,
                vec!["GetObject", "ListObjects"],
                false,
            )],
            numerator_field: None,
            denominator_field: None,
            min_denominator: 20.0,
            laplace_alpha: 1.0,
            min_ratio_multiplier: 3.0,
            window_secs: 3600,
        });
        // v1 schema_version must reject ratio mode!
        assert!(validate_baseline_definition_spec(
            "s3_delete_read_ratio",
            BaselineDefinitionMode::Ratio,
            &ratio_spec
        )
        .is_err());
        ratio_spec.schema_version = 2;
        assert!(validate_baseline_definition_spec(
            "s3_delete_read_ratio",
            BaselineDefinitionMode::Ratio,
            &ratio_spec
        )
        .is_ok());

        // Rolling 7d / 30d window requires volume mode & schema_version 2.
        let mut roll_spec = sample_categorical_spec();
        roll_spec.object = None;
        roll_spec.metric = Some(BaselineMetricSpec {
            field: "traffic.bytes_out".into(),
        });
        roll_spec.thresholds.rolling_window_days = Some(7);
        assert!(validate_baseline_definition_spec(
            "slow_exfil_7d",
            BaselineDefinitionMode::Volume,
            &roll_spec
        )
        .is_err());
        roll_spec.schema_version = 2;
        assert!(validate_baseline_definition_spec(
            "slow_exfil_7d",
            BaselineDefinitionMode::Volume,
            &roll_spec
        )
        .is_ok());
        roll_spec.thresholds.rolling_window_days = Some(14);
        assert!(validate_baseline_definition_spec(
            "slow_exfil_bad",
            BaselineDefinitionMode::Volume,
            &roll_spec
        )
        .is_err());
    }

    #[test]
    fn fable_p2_16_where_op_ordinals_preserve_v273_layout() {
        assert_eq!(BaselineWhereOp::Eq as usize, 0);
        assert_eq!(BaselineWhereOp::Neq as usize, 1);
        assert_eq!(BaselineWhereOp::In as usize, 2);
        assert_eq!(BaselineWhereOp::NotIn as usize, 3);
        assert_eq!(BaselineWhereOp::Prefix as usize, 4);
        assert_eq!(BaselineWhereOp::Suffix as usize, 5);
        assert_eq!(BaselineWhereOp::Contains as usize, 6);
        assert_eq!(BaselineWhereOp::ContainsAny as usize, 7);
        assert_eq!(BaselineWhereOp::Gt as usize, 8);
        assert_eq!(BaselineWhereOp::Gte as usize, 9);
        assert_eq!(BaselineWhereOp::Lt as usize, 10);
        assert_eq!(BaselineWhereOp::Lte as usize, 11);
        assert_eq!(BaselineWhereOp::EqField as usize, 12);
        assert_eq!(BaselineWhereOp::NeqField as usize, 13);
        assert_eq!(BaselineWhereOp::Exists as usize, 14);
        assert_eq!(BaselineWhereOp::NotExists as usize, 15);
        // Engine v2 additions strictly appended after v2.7.3 variants:
        assert_eq!(BaselineWhereOp::Or as usize, 16);
        assert_eq!(BaselineWhereOp::SuffixAny as usize, 17);
        assert_eq!(BaselineWhereOp::Regex as usize, 18);
    }

    #[test]
    fn fable_p1_9_p1_14_p1_4_p2_17_p2_20_validation_and_compat_regressions() {
        // P2-20: Legacy UDM paths and unknown root paths must be rejected; OCSF + unmapped accepted.
        assert!(!is_valid_ocsf_dot_path("principal.user.userid"));
        assert!(!is_valid_ocsf_dot_path("target.hostname"));
        assert!(!is_valid_ocsf_dot_path("security_result.action"));
        assert!(!is_valid_ocsf_dot_path("udm.metadata.event_type"));
        assert!(!is_valid_ocsf_dot_path("totally_bogus_root.field"));
        assert!(!is_valid_ocsf_dot_path("unmapped")); // requires subpath under unmapped.*
        assert!(is_valid_ocsf_dot_path("user.name"));
        assert!(is_valid_ocsf_dot_path("actor.user.name"));
        assert!(is_valid_ocsf_dot_path("traffic.bytes_out"));
        assert!(is_valid_ocsf_dot_path("unmapped.custom_attr"));
        assert!(!is_valid_ocsf_dot_path("source_type"));
        assert!(!is_valid_ocsf_dot_path("ext.custom_attr"));

        // P1-9: Ratio mode MUST reject object.fan_out / object.max_fan_out.
        let mut ratio_fan = sample_categorical_spec();
        ratio_fan.schema_version = 2;
        ratio_fan.object = Some(BaselineObjectSpec {
            fields: vec!["resources.name".into()],
            join: None,
            normalizer: BaselineNormalizer::Lower,
            fan_out: true,
            max_fan_out: Some(16),
        });
        ratio_fan.ratio = Some(BaselineRatioSpec {
            numerator_where: vec![leaf_clause(
                "api.operation",
                BaselineWhereOp::Eq,
                Some("DeleteObject"),
                vec![],
                false,
            )],
            denominator_where: vec![],
            numerator_field: None,
            denominator_field: None,
            min_denominator: 20.0,
            laplace_alpha: 1.0,
            min_ratio_multiplier: 3.0,
            window_secs: 3600,
        });
        let err = validate_baseline_definition_spec(
            "ratio_fanout_bad",
            BaselineDefinitionMode::Ratio,
            &ratio_fan,
        )
        .unwrap_err();
        assert!(err.contains("fan_out"), "expected fan_out rejection, got: {err}");

        // P1-14: Shared leaf (<= 16) and regex (<= 4) budget across match.where + ratio.*_where.
        let mut shared_rx = ratio_fan.clone();
        shared_rx.object = None;
        shared_rx.match_spec.where_clauses = (0..3)
            .map(|i| {
                leaf_clause(
                    &format!("unmapped.m{i}"),
                    BaselineWhereOp::Regex,
                    Some("^abc[0-9]+$"),
                    vec![],
                    false,
                )
            })
            .collect();
        shared_rx.ratio.as_mut().unwrap().numerator_where = vec![
            leaf_clause("unmapped.r0", BaselineWhereOp::Regex, Some("^del$"), vec![], false),
            leaf_clause("unmapped.r1", BaselineWhereOp::Regex, Some("^rm$"), vec![], false),
        ];
        // 3 match regexes + 2 ratio regexes = 5 > 4 -> rejected!
        let err = validate_baseline_definition_spec(
            "ratio_rx_budget",
            BaselineDefinitionMode::Ratio,
            &shared_rx,
        )
        .unwrap_err();
        assert!(err.contains("regex clauses"), "got: {err}");

        let mut shared_leaves = ratio_fan.clone();
        shared_leaves.object = None;
        shared_leaves.match_spec.where_clauses = (0..10)
            .map(|i| {
                leaf_clause(
                    &format!("unmapped.m{i}"),
                    BaselineWhereOp::Eq,
                    Some("x"),
                    vec![],
                    false,
                )
            })
            .collect();
        shared_leaves.ratio.as_mut().unwrap().numerator_where = (0..7)
            .map(|i| {
                leaf_clause(
                    &format!("unmapped.n{i}"),
                    BaselineWhereOp::Eq,
                    Some("y"),
                    vec![],
                    false,
                )
            })
            .collect();
        // 10 + 7 = 17 > 16 -> rejected!
        let err = validate_baseline_definition_spec(
            "ratio_leaf_budget",
            BaselineDefinitionMode::Ratio,
            &shared_leaves,
        )
        .unwrap_err();
        assert!(err.contains("16 leaf clauses"), "got: {err}");

        // P1-4 + P2-17: N-1 spool payload filtering omits ratio/v2 definitions while preserving
        // v1 definitions and authoritative tier0_subjects!
        let v1_spec = sample_categorical_spec();
        let mut v2_ratio_spec = ratio_fan;
        v2_ratio_spec.object = None;
        let now = Utc::now();
        let records = vec![
            BaselineDefinitionRecord {
                id: Uuid::now_v7(),
                tenant_id: "acme".into(),
                slug: "v1_dns".into(),
                version: 1,
                origin: BaselineDefinitionOrigin::Custom,
                channel_id: None,
                upstream_sha: None,
                name: "V1 DNS".into(),
                description: String::new(),
                family: "network".into(),
                mode: BaselineDefinitionMode::Categorical,
                privileged: false,
                enabled: true,
                shadow: false,
                default_enabled: true,
                default_shadow: false,
                spec: Some(v1_spec.clone()),
                updated_by: None,
                created_at: now,
                updated_at: now,
            },
            BaselineDefinitionRecord {
                id: Uuid::now_v7(),
                tenant_id: "acme".into(),
                slug: "v2_ratio".into(),
                version: 1,
                origin: BaselineDefinitionOrigin::Custom,
                channel_id: None,
                upstream_sha: None,
                name: "V2 Ratio".into(),
                description: String::new(),
                family: "cloud_iam".into(),
                mode: BaselineDefinitionMode::Ratio,
                privileged: false,
                enabled: true,
                shadow: false,
                default_enabled: true,
                default_shadow: false,
                spec: Some(v2_ratio_spec.clone()),
                updated_by: None,
                created_at: now,
                updated_at: now,
            },
        ];
        let mut tier0 = BTreeMap::new();
        tier0.insert(
            "acme".to_string(),
            vec!["CEO@Acme.com".to_string(), "dc01.acme.local".to_string()],
        );
        let full = build_spool_push_payload_from_records_with_tier0(42, &records, &tier0);
        assert_eq!(full.tenants.len(), 1);
        assert_eq!(full.tenants[0].definitions.len(), 2);
        assert_eq!(
            full.tenants[0].tier0_subjects,
            vec!["ceo@acme.com", "dc01.acme.local"]
        );

        assert!(!is_n_minus_1_incompatible_definition(
            BaselineDefinitionMode::Categorical,
            &v1_spec
        ));
        assert!(is_n_minus_1_incompatible_definition(
            BaselineDefinitionMode::Ratio,
            &v2_ratio_spec
        ));

        let filtered = filter_spool_payload_for_n_minus_1(&full);
        assert_eq!(filtered.tenants[0].definitions.len(), 1);
        assert_eq!(filtered.tenants[0].definitions[0].slug, "v1_dns");
        assert_eq!(
            filtered.tenants[0].tier0_subjects,
            vec!["ceo@acme.com", "dc01.acme.local"]
        );

        // P2-20: Strict OCSF-only validation rejects legacy `ext.*` and `source_type` AND enforces
        // array-aware numeric index semantics (identical to nano-spool!).
        assert!(
            !is_valid_ocsf_dot_path("ext.custom_field"),
            "ext.* must be rejected; only unmapped.* vendor extensions are permitted"
        );
        assert!(
            !is_valid_ocsf_dot_path("source_type"),
            "non-OCSF root `source_type` must be rejected"
        );
        assert!(is_valid_ocsf_dot_path("unmapped.custom_field"));
        assert!(is_valid_ocsf_dot_path("resources.0.name"));
        assert!(is_valid_ocsf_dot_path("email.to.0"));
        assert!(!is_valid_ocsf_dot_path("user.name.0"));
        assert!(!is_valid_ocsf_dot_path("0.user.name"));
        assert!(!is_valid_ocsf_dot_path("actor.0.user.name"));
        assert!(!is_valid_ocsf_dot_path("resources.0.0.name"));
        // P2-20: Overflowing / out-of-range array indices MUST be rejected explicitly
        // across BOTH standard OCSF paths AND `unmapped.*` in 1:1 parity with spool!
        assert!(!is_valid_ocsf_dot_path("resources.18446744073709551616.name"));
        assert!(!is_valid_ocsf_dot_path("resources.99999999999999999999999.name"));
        assert!(!is_valid_ocsf_dot_path("resources.10001.name"));
        assert!(is_valid_ocsf_dot_path("resources.10000.name"));
        assert!(is_valid_ocsf_dot_path("unmapped.items.10000.name"));
        assert!(!is_valid_ocsf_dot_path("unmapped.items.10001.name"));
        assert!(!is_valid_ocsf_dot_path("unmapped.items.18446744073709551616.name"));
        assert!(!is_valid_ocsf_dot_path("unmapped.items.99999999999999999999999.name"));

        // P1-4: Affirmative mixed-version readiness fails closed when membership is empty, when
        // API fleet is not affirmed ready, when any ingest node lacks v2.7.4+, OR when a rolled-back
        // ingest node reuses `node_id` with a new `boot_id` leaving stale `headroom_json`!
        let cap_ready = |boot: &str, ver: &str| IngestNodeEngineCapability {
            boot_id: boot.to_string(),
            headroom_boot_id: Some(boot.to_string()),
            headroom_version: Some(ver.to_string()),
        };
        assert!(
            is_n_minus_1_compat_required(&[], true),
            "empty ingest membership MUST fail closed"
        );
        assert!(
            is_n_minus_1_compat_required(&[cap_ready("boot-a", "2.7.4")], false),
            "unaffirmed API fleet MUST keep N-1 compat active even when ingest nodes are v2.7.4"
        );
        assert!(
            is_n_minus_1_compat_required(
                &[IngestNodeEngineCapability {
                    boot_id: "boot-rollback-v273".to_string(),
                    headroom_boot_id: Some("boot-old-v274".to_string()),
                    headroom_version: Some("2.7.4".to_string()),
                }],
                true
            ),
            "rolled-back ingest node with mismatched boot_id MUST immediately re-engage N-1 compat"
        );
        assert!(is_n_minus_1_compat_required(
            &[cap_ready("boot-a", "2.7.4"), cap_ready("boot-b", "2.7.3")],
            true
        ));
        assert!(!is_n_minus_1_compat_required(
            &[cap_ready("boot-a", "2.7.4"), cap_ready("boot-b", "2.8.0")],
            true
        ));
        assert!(has_live_pre_v274_engine_version(&[]));
        assert!(has_live_pre_v274_engine_version(&[None]));
        assert!(has_live_pre_v274_engine_version(&[
            Some("2.7.4".to_string()),
            Some("2.7.3".to_string())
        ]));
        assert!(!has_live_pre_v274_engine_version(&[
            Some("2.7.4".to_string()),
            Some("2.8.0".to_string())
        ]));

        // P1-4: Filtered N-1 spool payload parses strictly under the v2.7.3 4-mode enum!
        #[derive(Debug, Deserialize)]
        #[serde(rename_all = "snake_case")]
        enum V273BaselineDefinitionMode {
            Categorical,
            RateBurst,
            Volume,
            Cardinality,
        }
        #[derive(Debug, Deserialize)]
        struct V273SpoolDef {
            slug: String,
            mode: V273BaselineDefinitionMode,
        }
        let wire = serde_json::to_value(&filtered.tenants[0].definitions).unwrap();
        let v273_defs: Vec<V273SpoolDef> = serde_json::from_value(wire)
            .expect("N-1 filtered definitions must parse strictly under v2.7.3 4-mode enum");
        assert_eq!(v273_defs.len(), 1);
        assert_eq!(v273_defs[0].slug, "v1_dns");
        assert!(matches!(
            v273_defs[0].mode,
            V273BaselineDefinitionMode::Categorical
        ));
    }
}
