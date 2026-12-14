// SPDX-License-Identifier: AGPL-3.0-or-later

//! Typed Declarative Mapping IR (`OcsfParserIr`) lowered deterministically to VRL 0.38.
//! Owned by Worker 3 (`NAN-6005`).

use crate::types::{DetectedFormat, EnvelopeKind};
use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Maximum allowed character/byte length for regex patterns embedded in IR.
const MAX_REGEX_PATTERN_LEN: usize = 1024;

/// Maximum nesting depth allowed for recursive [`TransformOp`] trees.
const MAX_TRANSFORM_DEPTH: usize = 16;

/// Maximum dotted-segment depth allowed for OCSF target attribute paths.
const MAX_TARGET_PATH_DEPTH: usize = 10;

/// Maximum character length allowed for string literals inside [`TransformOp::Constant`].
pub const MAX_CONSTANT_STRING_LEN: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostPortPart {
    Host,
    Port,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HashAlgo {
    Md5,
    Sha1,
    Sha256,
    Sha512,
}

impl HashAlgo {
    /// OCSF 1.9.0 `fingerprint.algorithm_id` and sibling `algorithm` label.
    pub fn ocsf_algorithm(&self) -> (u32, &'static str) {
        match self {
            Self::Md5 => (1, "MD5"),
            Self::Sha1 => (2, "SHA-1"),
            Self::Sha256 => (3, "SHA-256"),
            Self::Sha512 => (4, "SHA-512"),
        }
    }
}

/// Safe, typed micro-transform applied to extracted source values before assigning to an OCSF path.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum TransformOp {
    /// Extract a field from parsed object `p` by exact path segments.
    Path { segments: Vec<String> },
    /// First non-empty string/value across multiple source paths.
    Coalesce { paths: Vec<Vec<String>> },
    /// Constant literal string, integer, or boolean.
    Constant { value: Value },
    /// Lowercase string.
    Lowercase { input: Box<TransformOp> },
    /// Uppercase string.
    Uppercase { input: Box<TransformOp> },
    /// Coerce to integer (optional default if missing/invalid).
    ToInt { input: Box<TransformOp> },
    /// Coerce to float.
    ToFloat { input: Box<TransformOp> },
    /// Coerce to boolean.
    ToBool { input: Box<TransformOp> },
    /// Split `host:port` or `[ipv6]:port` safely into host or integer port.
    SplitHostPort {
        input: Box<TransformOp>,
        part: HostPortPart,
    },
    /// Split string by delimiter and take zero-based index (negative index counts from end).
    SplitIndex {
        input: Box<TransformOp>,
        delim: String,
        index: i32,
    },
    /// Extract filename basename from Windows (`\`) or POSIX (`/`) path.
    Basename { input: Box<TransformOp> },
    /// Extract named capture group from a `regex_syntax`-validated regex.
    RegexExtract {
        input: Box<TransformOp>,
        pattern: String,
        group: String,
    },
    /// Parse RFC3339, space-separated UTC (`%Y-%m-%d %H:%M:%S%.f`), Apache CLF, or epoch sec/ms into epoch ms.
    ParseTimestamp {
        input: Box<TransformOp>,
        #[serde(default)]
        format_hint: Option<String>,
    },
    /// Extract hash value from Sysmon/EDR `MD5=...,SHA256=...` lists or raw hex hash.
    KvHashExtract {
        input: Box<TransformOp>,
        algo: HashAlgo,
    },
    /// Map string value (case-insensitive) via explicit lookup table to integer or string enum.
    EnumMap {
        input: Box<TransformOp>,
        table: BTreeMap<String, Value>,
        default: Value,
    },
    /// Emit value ONLY if it matches IPv4/IPv6 syntax (prevents hostnames violating OCSF `ip_t`).
    IpGuard { input: Box<TransformOp> },
    /// Emit value ONLY if it is NOT an IP address (for `hostname` sibling of `IpGuard`).
    HostnameGuard { input: Box<TransformOp> },
    /// Wrap non-empty scalar string into OCSF `file.hashes` array entry `[{"algorithm_id": id, "algorithm": name, "value": v}]`.
    HashEntryArray {
        input: Box<TransformOp>,
        algo: HashAlgo,
    },
    /// Concatenate multiple evaluated non-empty parts with `separator` (e.g. FortiGate `date` + `"T"` + `time`).
    Concat {
        parts: Vec<TransformOp>,
        #[serde(default)]
        separator: String,
    },
    /// Coerce any scalar value (integer, float, boolean, string) to string.
    ToString { input: Box<TransformOp> },
    /// Wrap a non-null scalar/object value into a single-element array `[val]` (passes existing arrays through).
    WrapArray { input: Box<TransformOp> },
    /// Construct a single JSON object `{ k1: v1, ... }` (for nested OCSF objects such as `device`, `file`, `os`).
    Object {
        fields: BTreeMap<String, TransformOp>,
    },
    /// Construct a single-element array of one object `[{ k1: v1, ... }]` (for OCSF `answers`, `resources`, `observables`).
    ObjectArray {
        fields: BTreeMap<String, TransformOp>,
    },
    /// Extract a value from an array of key-value objects (e.g. Windows Event XML
    /// `<EventData><Data Name="TargetUserName">V</Data>` -> `[{"@Name":"TargetUserName","#text":"V"}]`).
    KvArrayLookup {
        array_path: Vec<String>,
        key_field: String,
        key_value: String,
        value_field: String,
    },
}

impl TransformOp {
    /// Return the primary source path segments referenced by this transform, if any.
    pub fn primary_source_path(&self) -> Option<&[String]> {
        match self {
            Self::Path { segments } => Some(segments.as_slice()),
            Self::Coalesce { paths } => paths.first().map(Vec::as_slice),
            Self::KvArrayLookup { array_path, .. } => Some(array_path.as_slice()),
            Self::Constant { .. } => None,
            Self::Concat { parts, .. } => parts.iter().find_map(Self::primary_source_path),
            Self::Object { fields } | Self::ObjectArray { fields } => {
                fields.values().find_map(Self::primary_source_path)
            }
            Self::Lowercase { input }
            | Self::Uppercase { input }
            | Self::ToInt { input }
            | Self::ToFloat { input }
            | Self::ToBool { input }
            | Self::ToString { input }
            | Self::WrapArray { input }
            | Self::SplitHostPort { input, .. }
            | Self::SplitIndex { input, .. }
            | Self::Basename { input }
            | Self::RegexExtract { input, .. }
            | Self::ParseTimestamp { input, .. }
            | Self::KvHashExtract { input, .. }
            | Self::EnumMap { input, .. }
            | Self::IpGuard { input }
            | Self::HostnameGuard { input }
            | Self::HashEntryArray { input, .. } => input.primary_source_path(),
        }
    }

    /// Return all source path segment lists referenced anywhere in this transform tree.
    pub fn all_source_paths(&self) -> Vec<Vec<String>> {
        let mut out = Vec::new();
        self.collect_source_paths(&mut out);
        out
    }

    fn collect_source_paths(&self, out: &mut Vec<Vec<String>>) {
        match self {
            Self::Path { segments } => out.push(segments.clone()),
            Self::Coalesce { paths } => out.extend(paths.iter().cloned()),
            Self::KvArrayLookup { array_path, .. } => out.push(array_path.clone()),
            Self::Constant { .. } => {}
            Self::Concat { parts, .. } => {
                for p in parts {
                    p.collect_source_paths(out);
                }
            }
            Self::Object { fields } | Self::ObjectArray { fields } => {
                for op in fields.values() {
                    op.collect_source_paths(out);
                }
            }
            Self::Lowercase { input }
            | Self::Uppercase { input }
            | Self::ToInt { input }
            | Self::ToFloat { input }
            | Self::ToBool { input }
            | Self::ToString { input }
            | Self::WrapArray { input }
            | Self::SplitHostPort { input, .. }
            | Self::SplitIndex { input, .. }
            | Self::Basename { input }
            | Self::RegexExtract { input, .. }
            | Self::ParseTimestamp { input, .. }
            | Self::KvHashExtract { input, .. }
            | Self::EnumMap { input, .. }
            | Self::IpGuard { input }
            | Self::HostnameGuard { input }
            | Self::HashEntryArray { input, .. } => input.collect_source_paths(out),
        }
    }
}

/// Maps one computed transform expression to one exact dotted OCSF 1.9 attribute path.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FieldBinding {
    /// Target OCSF 1.9 dotted path (e.g. `src_endpoint.ip`, `http_request.url.hostname`, `process.cmd_line`).
    pub target_path: String,
    /// Transform expression producing the value.
    pub transform: TransformOp,
    /// Skip assigning if the evaluated value is empty string, `"-"` sentinel, null, or 0 (for optional ints).
    #[serde(default = "default_true")]
    pub omit_if_empty: bool,
}

fn default_true() -> bool {
    true
}

/// Activity ID + sibling name resolution for a branch.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ActivityRule {
    Constant {
        activity_id: u32,
        activity_name: String,
    },
    Mapped {
        source: TransformOp,
        /// Lowercased source token -> `(activity_id, activity_name)`.
        cases: BTreeMap<String, (u32, String)>,
        default_id: u32,
        default_name: String,
    },
}

/// Optional status / disposition mapping for a branch.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StatusRule {
    pub source: TransformOp,
    /// Lowercased values indicating failure (`status_id = 2`, `disposition_id = 2`).
    #[serde(default)]
    pub failure_values: Vec<String>,
    /// Lowercased values indicating success (`status_id = 1`, `disposition_id = 1`).
    #[serde(default)]
    pub success_values: Vec<String>,
    /// Whether to emit `disposition_id` / `disposition` (auto-adds `security_control` profile).
    #[serde(default)]
    pub emit_disposition: bool,
}

/// Named-capture regex rule for unstructured text templates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedRegexRule {
    pub name: String,
    pub pattern: String,
}

/// Wire framing specification executed before routing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FramingSpec {
    #[serde(default)]
    pub envelope: EnvelopeKind,
    pub format: DetectedFormat,
    /// Optional ordered regex templates used when `format == DetectedFormat::UnstructuredText`.
    #[serde(default)]
    pub regex_templates: Vec<NamedRegexRule>,
}

/// Rich branch routing predicate evaluated against optional `field_path` override
/// (or `router.discriminator_path` when `field_path` is `None`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BranchMatch {
    /// Exact match against a single string value.
    Equals {
        value: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        field_path: Option<Vec<String>>,
    },
    /// Exact match against any value in the list (e.g. CrowdStrike `event_simpleName`).
    EqualsAny {
        values: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        field_path: Option<Vec<String>>,
    },
    /// Prefix match (e.g. Okta `eventType` starting with `"user.authentication."`).
    StartsWith {
        prefix: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        field_path: Option<Vec<String>>,
    },
    /// Linear-time regular expression match (e.g. Cisco ASA `%ASA-\d-11300\d`).
    RegexMatch {
        pattern: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        field_path: Option<Vec<String>>,
    },
}

impl BranchMatch {
    /// Optional per-condition source field path override (e.g. `["message"]` or `["subtype"]`).
    pub fn field_path(&self) -> Option<&[String]> {
        match self {
            Self::Equals { field_path, .. }
            | Self::EqualsAny { field_path, .. }
            | Self::StartsWith { field_path, .. }
            | Self::RegexMatch { field_path, .. } => field_path.as_deref(),
        }
    }

    /// Evaluate this condition against a candidate string value (used by linter & synthesizer).
    pub fn matches_value(&self, candidate: &str) -> bool {
        match self {
            Self::Equals { value, .. } => candidate == value,
            Self::EqualsAny { values, .. } => values.iter().any(|v| v == candidate),
            Self::StartsWith { prefix, .. } => candidate.starts_with(prefix.as_str()),
            Self::RegexMatch { pattern, .. } => regex::RegexBuilder::new(pattern)
                .size_limit(1 << 20)
                .dfa_size_limit(1 << 20)
                .build()
                .is_ok_and(|re| re.is_match(candidate)),
        }
    }
}

/// One routed OCSF class branch (e.g. Sysmon `event_id == "1"` -> `1007 Process Activity`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BranchSpec {
    pub name: String,
    /// Exact values of `router.discriminator_path` selecting this branch (empty for single-branch / default).
    #[serde(default)]
    pub match_values: Vec<String>,
    /// Rich routing conditions (any matching condition selects this branch; optional `field_path` override).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub match_conditions: Vec<BranchMatch>,
    pub class_uid: u32,
    pub class_name: String,
    pub category_uid: u32,
    pub category_name: String,
    pub activity: ActivityRule,
    #[serde(default)]
    pub time: Option<TransformOp>,
    #[serde(default)]
    pub status: Option<StatusRule>,
    #[serde(default)]
    pub severity_source: Option<TransformOp>,
    #[serde(default)]
    pub bindings: Vec<FieldBinding>,
    /// Optional explicit OCSF 1.9 profiles (additional required profiles are auto-inferred by the compiler!).
    #[serde(default)]
    pub explicit_profiles: Vec<String>,
}

impl BranchSpec {
    /// Whether this branch specifies any explicit routing criteria (`match_values` or `match_conditions`).
    pub fn has_match_criteria(&self) -> bool {
        !self.match_values.is_empty() || !self.match_conditions.is_empty()
    }
}

/// Multi-branch event router (supports single-class feeds AND multiplexed Sysmon/WinEvent/Okta feeds).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouterSpec {
    /// Path in parsed object `p` used to select branch (e.g. `["event_id"]`), or `None` for single-class.
    #[serde(default)]
    pub discriminator_path: Option<Vec<String>>,
    pub branches: Vec<BranchSpec>,
}

/// Stratified golden regression sample embedded into generated `parser.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenSample {
    pub raw: String,
    pub expect_class_uid: u32,
    #[serde(default)]
    pub expect_activity_id: Option<u32>,
}

/// Complete declarative OCSF 1.9 parser specification compiled deterministically into VRL 0.38.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OcsfParserIr {
    pub parser_name: String,
    pub source_type: String,
    pub vendor_name: String,
    pub product_name: String,
    pub ocsf_version: String,
    pub framing: FramingSpec,
    pub router: RouterSpec,
    #[serde(default)]
    pub golden_samples: Vec<GoldenSample>,
}

impl OcsfParserIr {
    /// Export JSON Schema Draft 2020-12 describing `OcsfParserIr` for LLM constrained decoding
    /// (Ollama, `llama.cpp`, OpenAI Structured Outputs, Anthropic tool schema, Gemini responseSchema).
    pub fn json_schema() -> Value {
        let mut defs = serde_json::Map::new();
        insert_framing_defs(&mut defs);
        insert_transform_defs(&mut defs);
        insert_router_defs(&mut defs);

        json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "OcsfParserIr",
            "description": "Declarative OCSF parser intermediate representation compiled deterministically to strict VRL 0.38.",
            "type": "object",
            "additionalProperties": false,
            "required": [
                "parser_name",
                "source_type",
                "vendor_name",
                "product_name",
                "ocsf_version",
                "framing",
                "router"
            ],
            "properties": {
                "parser_name": { "type": "string", "minLength": 1 },
                "source_type": { "type": "string", "minLength": 1 },
                "vendor_name": { "type": "string", "minLength": 1 },
                "product_name": { "type": "string", "minLength": 1 },
                "ocsf_version": { "type": "string", "minLength": 1 },
                "framing": { "$ref": "#/$defs/FramingSpec" },
                "router": { "$ref": "#/$defs/RouterSpec" },
                "golden_samples": {
                    "type": "array",
                    "items": { "$ref": "#/$defs/GoldenSample" }
                }
            },
            "$defs": Value::Object(defs)
        })
    }

    /// Deterministically rewrite common weak-model transform mistakes before static validation:
    /// - Single unnamed capture group `(...)` inside `TransformOp::RegexExtract` -> `(?P<{group}>...)`
    ///   when the pattern does not already define `(?P<{group}>...)` or `(?<{group}>...)`.
    pub fn normalize_weak_model_transforms(&mut self) {
        for branch in &mut self.router.branches {
            if let ActivityRule::Mapped { source, .. } = &mut branch.activity {
                normalize_transform_weak_model(source);
            }
            if let Some(time_op) = &mut branch.time {
                normalize_transform_weak_model(time_op);
            }
            if let Some(status_rule) = &mut branch.status {
                normalize_transform_weak_model(&mut status_rule.source);
            }
            if let Some(sev_op) = &mut branch.severity_source {
                normalize_transform_weak_model(sev_op);
            }
            for binding in &mut branch.bindings {
                normalize_transform_weak_model(&mut binding.transform);
            }
        }
    }

    /// Static validation of IR structure (regex syntax safety, non-empty branches, valid OCSF paths).
    pub fn validate_static(&self) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();

        if self.parser_name.trim().is_empty() {
            errors.push("parser_name must not be empty".to_string());
        }
        if self.source_type.trim().is_empty() {
            errors.push("source_type must not be empty".to_string());
        }
        if self.ocsf_version.trim().is_empty() {
            errors.push("ocsf_version must not be empty".to_string());
        }

        // Validate framing specification
        if let DetectedFormat::Csv { headers } = &self.framing.format {
            if headers.is_empty() {
                errors.push("framing.format.csv.headers must not be empty".to_string());
            } else {
                for (i, hdr) in headers.iter().enumerate() {
                    if hdr.trim().is_empty() {
                        errors.push(format!(
                            "framing.format.csv.headers[{i}] must not be empty"
                        ));
                    }
                }
            }
        }

        for (i, rule) in self.framing.regex_templates.iter().enumerate() {
            let ctx = format!("framing.regex_templates[{i}]");
            if rule.name.trim().is_empty() {
                errors.push(format!("{ctx}.name must not be empty"));
            }
            validate_regex_pattern(&rule.pattern, RegexGroupReq::AnyNamed, &ctx, &mut errors);
        }

        // Validate router and branches
        if let Some(disc) = &self.router.discriminator_path {
            if disc.is_empty() {
                errors.push("router.discriminator_path must not be empty when Some".to_string());
            } else {
                for (i, seg) in disc.iter().enumerate() {
                    if seg.is_empty() {
                        errors.push(format!(
                            "router.discriminator_path[{i}] must not be empty"
                        ));
                    }
                }
            }
        }

        if self.router.branches.is_empty() {
            errors.push("router.branches must not be empty".to_string());
        }

        for (b_idx, branch) in self.router.branches.iter().enumerate() {
            let b_ctx = format!("router.branches[{b_idx}]");
            if branch.name.trim().is_empty() {
                errors.push(format!("{b_ctx}.name must not be empty"));
            }
            if branch.class_name.trim().is_empty() {
                errors.push(format!("{b_ctx}.class_name must not be empty"));
            }
            if branch.category_name.trim().is_empty() {
                errors.push(format!("{b_ctx}.category_name must not be empty"));
            }

            for (c_idx, cond) in branch.match_conditions.iter().enumerate() {
                validate_branch_match(cond, &format!("{b_ctx}.match_conditions[{c_idx}]"), &mut errors);
            }

            if let ActivityRule::Mapped { source, .. } = &branch.activity {
                validate_transform(source, &format!("{b_ctx}.activity.source"), 0, &mut errors);
            }
            if let Some(time_op) = &branch.time {
                validate_transform(time_op, &format!("{b_ctx}.time"), 0, &mut errors);
            }
            if let Some(status_rule) = &branch.status {
                validate_transform(
                    &status_rule.source,
                    &format!("{b_ctx}.status.source"),
                    0,
                    &mut errors,
                );
            }
            if let Some(sev_op) = &branch.severity_source {
                validate_transform(sev_op, &format!("{b_ctx}.severity_source"), 0, &mut errors);
            }

            for (idx, binding) in branch.bindings.iter().enumerate() {
                let bind_ctx = format!("{b_ctx}.bindings[{idx}]");
                validate_target_path(&binding.target_path, &bind_ctx, &mut errors);
                validate_transform(
                    &binding.transform,
                    &format!("{bind_ctx}.transform"),
                    0,
                    &mut errors,
                );
            }
            for (p_idx, prof) in branch.explicit_profiles.iter().enumerate() {
                if prof.trim().is_empty() {
                    errors.push(format!(
                        "{b_ctx}.explicit_profiles[{p_idx}] must not be empty"
                    ));
                }
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }
}

/// Extract all exact discriminator match values declared directly on `branch`
/// (`match_values` plus un-overridden `BranchMatch::Equals` / `BranchMatch::EqualsAny`).
pub(crate) fn branch_exact_discriminator_values(branch: &BranchSpec) -> Vec<String> {
    let mut vals = Vec::new();
    let mut seen = BTreeSet::new();
    for v in &branch.match_values {
        if !v.is_empty() && seen.insert(v.clone()) {
            vals.push(v.clone());
        }
    }
    for cond in &branch.match_conditions {
        if cond.field_path().is_some() {
            continue;
        }
        match cond {
            BranchMatch::Equals { value, .. } => {
                if !value.is_empty() && seen.insert(value.clone()) {
                    vals.push(value.clone());
                }
            }
            BranchMatch::EqualsAny { values, .. } => {
                for v in values {
                    if !v.is_empty() && seen.insert(v.clone()) {
                        vals.push(v.clone());
                    }
                }
            }
            BranchMatch::StartsWith { .. } | BranchMatch::RegexMatch { .. } => {}
        }
    }
    vals
}

/// Whether `branch` uses ONLY exact discriminator matching (no `field_path` overrides, no
/// `StartsWith`, and no `RegexMatch`) so multiple branches with identical bodies can be compacted.
fn is_pure_exact_discriminator_branch(branch: &BranchSpec) -> bool {
    branch.has_match_criteria()
        && branch.match_conditions.iter().all(|c| {
            c.field_path().is_none()
                && matches!(c, BranchMatch::Equals { .. } | BranchMatch::EqualsAny { .. })
        })
}

/// Strip any exact discriminator values already present in `claimed` from `branch`.
/// Returns `true` if `branch` still has at least one remaining match criterion.
fn strip_claimed_discriminator_values(
    branch: &mut BranchSpec,
    claimed: &BTreeSet<String>,
) -> bool {
    if claimed.is_empty() {
        return branch.has_match_criteria();
    }
    branch.match_values.retain(|v| !claimed.contains(v));

    let mut kept_conditions = Vec::with_capacity(branch.match_conditions.len());
    for cond in branch.match_conditions.drain(..) {
        if cond.field_path().is_some() {
            kept_conditions.push(cond);
            continue;
        }
        match cond {
            BranchMatch::Equals { value, field_path } => {
                if !claimed.contains(&value) {
                    kept_conditions.push(BranchMatch::Equals { value, field_path });
                }
            }
            BranchMatch::EqualsAny {
                mut values,
                field_path,
            } => {
                values.retain(|v| !claimed.contains(v));
                if values.len() == 1 {
                    kept_conditions.push(BranchMatch::Equals {
                        value: values.remove(0),
                        field_path,
                    });
                } else if !values.is_empty() {
                    kept_conditions.push(BranchMatch::EqualsAny { values, field_path });
                }
            }
            BranchMatch::StartsWith { .. } | BranchMatch::RegexMatch { .. } => {
                if !claimed.iter().any(|v| cond.matches_value(v)) {
                    kept_conditions.push(cond);
                }
            }
        }
    }
    branch.match_conditions = kept_conditions;
    branch.has_match_criteria()
}

fn normalize_branch_internals(branch: &mut BranchSpec) {
    // Deduplicate & sort explicit_profiles deterministically.
    let profs: BTreeSet<String> = branch
        .explicit_profiles
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    branch.explicit_profiles = profs.into_iter().collect();

    // Deduplicate identical bindings while preserving order.
    let mut dedup_bindings: Vec<FieldBinding> = Vec::with_capacity(branch.bindings.len());
    for b in branch.bindings.drain(..) {
        if !dedup_bindings.contains(&b) {
            dedup_bindings.push(b);
        }
    }
    branch.bindings = dedup_bindings;

    // Normalize exact discriminator values on pure-exact branches.
    if is_pure_exact_discriminator_branch(branch) {
        let mut exact = branch_exact_discriminator_values(branch);
        exact.sort();
        exact.dedup();
        branch.match_values = exact.clone();
        if exact.len() >= 2 {
            branch.match_conditions = vec![BranchMatch::EqualsAny {
                values: exact,
                field_path: None,
            }];
        } else {
            branch.match_conditions.clear();
        }
    }
}

fn ensure_unique_branch_name(name: &mut String, used_names: &mut BTreeSet<String>, fallback_idx: usize) {
    if name.trim().is_empty() {
        *name = format!("branch_{fallback_idx}");
    }
    if used_names.insert(name.clone()) {
        return;
    }
    let base = name.clone();
    let mut suffix = 2usize;
    loop {
        let candidate = format!("{base}_{suffix}");
        if used_names.insert(candidate.clone()) {
            *name = candidate;
            return;
        }
        suffix += 1;
    }
}

pub(crate) fn bindings_compatible_for_compaction(lhs: &[FieldBinding], rhs: &[FieldBinding]) -> bool {
    for rb in rhs {
        if let Some(lb) = lhs.iter().find(|b| b.target_path == rb.target_path) {
            if lb.transform != rb.transform {
                return false;
            }
        } else if !rb.omit_if_empty || matches!(rb.transform, TransformOp::Constant { .. }) {
            return false;
        }
    }
    for lb in lhs {
        if !rhs.iter().any(|b| b.target_path == lb.target_path)
            && (!lb.omit_if_empty || matches!(lb.transform, TransformOp::Constant { .. }))
        {
            return false;
        }
    }
    true
}

fn can_compact_explicit_branches(a: &BranchSpec, b: &BranchSpec) -> bool {
    let time_compatible = a.time == b.time || a.time.is_none() || b.time.is_none();
    // On network/HTTP/DNS classes, never union `device.hostname` onto a shard branch that
    // intentionally omitted it to avoid SEM001 external-domain pollution.
    let net_dev_host_compat = !matches!(a.class_uid, 4001 | 4002 | 4003)
        || (a.bindings.iter().any(|x| x.target_path == "device.hostname")
            == b.bindings.iter().any(|x| x.target_path == "device.hostname"));
    is_pure_exact_discriminator_branch(a)
        && is_pure_exact_discriminator_branch(b)
        && a.class_uid == b.class_uid
        && a.category_uid == b.category_uid
        && a.activity == b.activity
        && time_compatible
        && a.status == b.status
        && a.severity_source == b.severity_source
        && net_dev_host_compat
        && bindings_compatible_for_compaction(&a.bindings, &b.bindings)
}

/// Deterministically merge multiple sharded [`OcsfParserIr`] artifacts into ONE unified parser IR:
/// - Unifies envelope, wire format, regex templates, and parser identity from the primary shard.
/// - Deduplicates & preserves deterministic ordering of explicit routing rules (`match_values` /
///   `match_conditions` first, compacting identical pure-exact branch bodies via `EqualsAny`).
/// - Unions `explicit_profiles`, `framing.regex_templates`, and `golden_samples`.
/// - Keeps at most ONE Base Event fallback branch placed strictly LAST.
pub fn merge_sharded_irs(shards: &[OcsfParserIr]) -> Result<OcsfParserIr> {
    if shards.is_empty() {
        bail!("cannot merge empty shard IR slice");
    }
    if shards.len() == 1 {
        let mut single = shards[0].clone();
        for b in &mut single.router.branches {
            normalize_branch_internals(b);
        }
        single.normalize_weak_model_transforms();
        if let Err(errs) = single.validate_static() {
            bail!("merged single-shard IR failed static validation: {}", errs.join("; "));
        }
        return Ok(single);
    }

    let first = &shards[0];
    let pick_identity = |extract: fn(&OcsfParserIr) -> &str, fallback: &str| -> String {
        shards
            .iter()
            .map(|s| extract(s).trim())
            .find(|v| !v.is_empty() && !v.eq_ignore_ascii_case("unknown"))
            .or_else(|| shards.iter().map(|s| extract(s).trim()).find(|v| !v.is_empty()))
            .unwrap_or(fallback)
            .to_string()
    };

    let parser_name = pick_identity(|s| &s.parser_name, "merged_ocsf");
    let source_type = pick_identity(|s| &s.source_type, "merged");
    let vendor_name = pick_identity(|s| &s.vendor_name, "Unknown");
    let product_name = pick_identity(|s| &s.product_name, &source_type);
    let ocsf_version = pick_identity(|s| &s.ocsf_version, "1.10.0");

    // Unify framing: preserve envelope/format from first shard and union regex templates.
    let mut regex_templates: Vec<NamedRegexRule> = Vec::new();
    let mut seen_regex: BTreeSet<(String, String)> = BTreeSet::new();
    for shard in shards {
        for rule in &shard.framing.regex_templates {
            if seen_regex.insert((rule.name.clone(), rule.pattern.clone())) {
                regex_templates.push(rule.clone());
            }
        }
    }

    let discriminator_path = shards
        .iter()
        .find_map(|s| s.router.discriminator_path.clone());

    let mut explicit_branches: Vec<BranchSpec> = Vec::new();
    let mut fallback_base: Option<BranchSpec> = None;
    let mut fallback_other: Option<BranchSpec> = None;
    let mut claimed_values: BTreeSet<String> = BTreeSet::new();
    let mut used_names: BTreeSet<String> = BTreeSet::new();

    for shard in shards {
        for orig in &shard.router.branches {
            let mut branch = orig.clone();
            normalize_branch_internals(&mut branch);

            if !branch.has_match_criteria() {
                if branch.class_uid == 0 {
                    if fallback_base.is_none() {
                        fallback_base = Some(branch);
                    }
                } else if fallback_other.is_none() {
                    fallback_other = Some(branch);
                }
                continue;
            }

            if !strip_claimed_discriminator_values(&mut branch, &claimed_values) {
                continue;
            }
            for v in branch_exact_discriminator_values(&branch) {
                claimed_values.insert(v);
            }

            if let Some(existing) = explicit_branches
                .iter_mut()
                .find(|eb| can_compact_explicit_branches(eb, &branch))
            {
                let mut merged_vals = branch_exact_discriminator_values(existing);
                merged_vals.extend(branch_exact_discriminator_values(&branch));
                merged_vals.sort();
                merged_vals.dedup();
                existing.match_values = merged_vals.clone();
                if merged_vals.len() >= 2 {
                    existing.match_conditions = vec![BranchMatch::EqualsAny {
                        values: merged_vals,
                        field_path: None,
                    }];
                } else {
                    existing.match_conditions.clear();
                }
                if existing.time.is_none() && branch.time.is_some() {
                    existing.time = branch.time;
                }
                for bind in branch.bindings {
                    if !existing
                        .bindings
                        .iter()
                        .any(|b| b.target_path == bind.target_path)
                    {
                        existing.bindings.push(bind);
                    }
                }
                let mut profs: BTreeSet<String> =
                    existing.explicit_profiles.iter().cloned().collect();
                profs.extend(branch.explicit_profiles);
                existing.explicit_profiles = profs.into_iter().collect();
            } else {
                let idx = explicit_branches.len();
                ensure_unique_branch_name(&mut branch.name, &mut used_names, idx);
                explicit_branches.push(branch);
            }
        }
    }

    // Place pure-exact discriminator rules before any broad (StartsWith/RegexMatch/field_path)
    // rules so exact branches from later shards can never be hijacked and O(1) VRL dispatch stays
    // intact, and keep at most ONE fallback branch strictly LAST.
    let (mut exact_branches, non_exact_branches): (Vec<BranchSpec>, Vec<BranchSpec>) =
        explicit_branches
            .into_iter()
            .partition(is_pure_exact_discriminator_branch);
    exact_branches.extend(non_exact_branches);
    let mut final_branches = exact_branches;
    if let Some(mut other) = fallback_other {
        let idx = final_branches.len();
        ensure_unique_branch_name(&mut other.name, &mut used_names, idx);
        final_branches.push(other);
    } else if let Some(mut base) = fallback_base {
        let idx = final_branches.len();
        ensure_unique_branch_name(&mut base.name, &mut used_names, idx);
        final_branches.push(base);
    }

    if final_branches.is_empty() {
        return Err(anyhow!("merging shards produced zero router branches"));
    }

    // Union golden_samples deduplicated by raw string.
    let mut golden_samples = Vec::new();
    let mut seen_goldens = BTreeSet::new();
    for shard in shards {
        for g in &shard.golden_samples {
            if seen_goldens.insert(g.raw.clone()) {
                golden_samples.push(g.clone());
            }
        }
    }

    let mut merged = OcsfParserIr {
        parser_name,
        source_type,
        vendor_name,
        product_name,
        ocsf_version,
        framing: FramingSpec {
            envelope: first.framing.envelope,
            format: first.framing.format.clone(),
            regex_templates,
        },
        router: RouterSpec {
            discriminator_path,
            branches: final_branches,
        },
        golden_samples,
    };

    merged.normalize_weak_model_transforms();

    if let Err(errs) = merged.validate_static() {
        bail!(
            "merged sharded OcsfParserIr failed static validation: {}",
            errs.join("; ")
        );
    }

    Ok(merged)
}

/// Deterministically merge newly synthesized delta routing rules (`delta_ir`) onto an existing
/// verified `prior_ir`, leaving EVERY existing v1 rule in `prior_ir.router.branches` 100%
/// untouched (mathematically guaranteeing zero v1 discriminator hijacking or field regression).
pub fn merge_delta_rules_into_prior_ir(
    prior_ir: &OcsfParserIr,
    delta_ir: &OcsfParserIr,
) -> Result<OcsfParserIr> {
    let mut merged = prior_ir.clone();

    // Partition prior branches into existing explicit rules (untouched!) and fallback/default rules.
    let mut prior_explicit: Vec<BranchSpec> = Vec::new();
    let mut prior_defaults: Vec<BranchSpec> = Vec::new();
    let mut claimed_values: BTreeSet<String> = BTreeSet::new();
    let mut used_names: BTreeSet<String> = BTreeSet::new();

    for branch in merged.router.branches.drain(..) {
        used_names.insert(branch.name.clone());
        if branch.has_match_criteria() {
            for v in branch_exact_discriminator_values(&branch) {
                claimed_values.insert(v);
            }
            prior_explicit.push(branch);
        } else {
            prior_defaults.push(branch);
        }
    }

    // Append ONLY newly unseen explicit delta rules (stripping any overlap with v1 rules).
    for orig_delta in &delta_ir.router.branches {
        if !orig_delta.has_match_criteria() {
            continue;
        }
        let mut delta_branch = orig_delta.clone();
        normalize_branch_internals(&mut delta_branch);

        // Also strip values matched by any existing v1 StartsWith/RegexMatch condition.
        let v1_pred_matches = |val: &str| -> bool {
            prior_explicit.iter().any(|pb| {
                pb.match_conditions
                    .iter()
                    .filter(|c| c.field_path().is_none())
                    .any(|c| c.matches_value(val))
            })
        };
        delta_branch
            .match_values
            .retain(|v| !claimed_values.contains(v) && !v1_pred_matches(v));

        if !strip_claimed_discriminator_values(&mut delta_branch, &claimed_values) {
            continue;
        }

        // Remove any residual values matched by v1 predicates inside Equals / EqualsAny conditions.
        let mut pred_filtered = Vec::with_capacity(delta_branch.match_conditions.len());
        for cond in delta_branch.match_conditions.drain(..) {
            if cond.field_path().is_some() {
                pred_filtered.push(cond);
                continue;
            }
            match cond {
                BranchMatch::Equals { value, field_path } => {
                    if !v1_pred_matches(&value) {
                        pred_filtered.push(BranchMatch::Equals { value, field_path });
                    }
                }
                BranchMatch::EqualsAny {
                    mut values,
                    field_path,
                } => {
                    values.retain(|v| !v1_pred_matches(v));
                    if values.len() == 1 {
                        pred_filtered.push(BranchMatch::Equals {
                            value: values.remove(0),
                            field_path,
                        });
                    } else if !values.is_empty() {
                        pred_filtered.push(BranchMatch::EqualsAny { values, field_path });
                    }
                }
                other => pred_filtered.push(other),
            }
        }
        delta_branch.match_conditions = pred_filtered;
        if !delta_branch.has_match_criteria() {
            continue;
        }
        normalize_branch_internals(&mut delta_branch);

        for v in branch_exact_discriminator_values(&delta_branch) {
            claimed_values.insert(v);
        }

        let idx = prior_explicit.len();
        ensure_unique_branch_name(&mut delta_branch.name, &mut used_names, idx);
        prior_explicit.push(delta_branch);
    }

    // Reassemble: untouched v1 explicit rules -> new delta explicit rules -> v1 fallback last.
    prior_explicit.extend(prior_defaults);
    merged.router.branches = prior_explicit;

    if merged.router.discriminator_path.is_none() {
        merged.router.discriminator_path = delta_ir.router.discriminator_path.clone();
    }

    // Union any new regex templates and golden samples.
    let mut seen_regex: BTreeSet<(String, String)> = merged
        .framing
        .regex_templates
        .iter()
        .map(|r| (r.name.clone(), r.pattern.clone()))
        .collect();
    for rule in &delta_ir.framing.regex_templates {
        if seen_regex.insert((rule.name.clone(), rule.pattern.clone())) {
            merged.framing.regex_templates.push(rule.clone());
        }
    }

    let mut seen_goldens: BTreeSet<String> =
        merged.golden_samples.iter().map(|g| g.raw.clone()).collect();
    for g in &delta_ir.golden_samples {
        if seen_goldens.insert(g.raw.clone()) {
            merged.golden_samples.push(g.clone());
        }
    }

    merged.normalize_weak_model_transforms();

    if let Err(errs) = merged.validate_static() {
        bail!(
            "delta-merged OcsfParserIr failed static validation: {}",
            errs.join("; ")
        );
    }

    Ok(merged)
}

fn insert_framing_defs(defs: &mut serde_json::Map<String, Value>) {
    defs.insert(
        "EnvelopeKind".to_string(),
        json!({
            "type": "string",
            "enum": [
                "none",
                "aws_event_bridge",
                "azure_event_hub",
                "splunk_hec",
                "syslog_prefix",
                "single_message_json"
            ]
        }),
    );
    defs.insert(
        "DetectedFormat".to_string(),
        json!({
            "oneOf": [
                {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["kind"],
                    "properties": {
                        "kind": {
                            "type": "string",
                            "enum": [
                                "json",
                                "json_or_kv",
                                "xml",
                                "apache_combined",
                                "apache_common",
                                "apache_error",
                                "nginx_combined",
                                "syslog",
                                "cef",
                                "leef",
                                "key_value",
                                "section_kv",
                                "unstructured_text"
                            ]
                        }
                    }
                },
                {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["kind", "headers"],
                    "properties": {
                        "kind": { "type": "string", "const": "csv" },
                        "headers": {
                            "type": "array",
                            "minItems": 1,
                            "items": { "type": "string", "minLength": 1 }
                        }
                    }
                }
            ]
        }),
    );
    defs.insert(
        "NamedRegexRule".to_string(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["name", "pattern"],
            "properties": {
                "name": { "type": "string", "minLength": 1 },
                "pattern": { "type": "string", "minLength": 1, "maxLength": MAX_REGEX_PATTERN_LEN }
            }
        }),
    );
    defs.insert(
        "FramingSpec".to_string(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["format"],
            "properties": {
                "envelope": { "$ref": "#/$defs/EnvelopeKind" },
                "format": { "$ref": "#/$defs/DetectedFormat" },
                "regex_templates": {
                    "type": "array",
                    "items": { "$ref": "#/$defs/NamedRegexRule" }
                }
            }
        }),
    );
}

fn unary_transform_schema(op_name: &str) -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["op", "input"],
        "properties": {
            "op": { "type": "string", "const": op_name },
            "input": { "$ref": "#/$defs/TransformOp" }
        }
    })
}

fn insert_transform_defs(defs: &mut serde_json::Map<String, Value>) {
    defs.insert(
        "HostPortPart".to_string(),
        json!({ "type": "string", "enum": ["host", "port"] }),
    );
    defs.insert(
        "HashAlgo".to_string(),
        json!({ "type": "string", "enum": ["md5", "sha1", "sha256", "sha512"] }),
    );

    let variants: Vec<Value> = vec![
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["op", "segments"],
            "properties": {
                "op": { "type": "string", "const": "path" },
                "segments": {
                    "type": "array",
                    "minItems": 1,
                    "items": { "type": "string", "minLength": 1 }
                }
            }
        }),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["op", "paths"],
            "properties": {
                "op": { "type": "string", "const": "coalesce" },
                "paths": {
                    "type": "array",
                    "minItems": 1,
                    "items": {
                        "type": "array",
                        "minItems": 1,
                        "items": { "type": "string", "minLength": 1 }
                    }
                }
            }
        }),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["op", "value"],
            "properties": {
                "op": { "type": "string", "const": "constant" },
                "value": {}
            }
        }),
        unary_transform_schema("lowercase"),
        unary_transform_schema("uppercase"),
        unary_transform_schema("to_int"),
        unary_transform_schema("to_float"),
        unary_transform_schema("to_bool"),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["op", "input", "part"],
            "properties": {
                "op": { "type": "string", "const": "split_host_port" },
                "input": { "$ref": "#/$defs/TransformOp" },
                "part": { "$ref": "#/$defs/HostPortPart" }
            }
        }),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["op", "input", "delim", "index"],
            "properties": {
                "op": { "type": "string", "const": "split_index" },
                "input": { "$ref": "#/$defs/TransformOp" },
                "delim": { "type": "string", "minLength": 1 },
                "index": { "type": "integer" }
            }
        }),
        unary_transform_schema("basename"),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["op", "input", "pattern", "group"],
            "properties": {
                "op": { "type": "string", "const": "regex_extract" },
                "input": { "$ref": "#/$defs/TransformOp" },
                "pattern": { "type": "string", "minLength": 1, "maxLength": MAX_REGEX_PATTERN_LEN },
                "group": { "type": "string", "pattern": "^[A-Za-z_][A-Za-z0-9_]*$" }
            }
        }),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["op", "input"],
            "properties": {
                "op": { "type": "string", "const": "parse_timestamp" },
                "input": { "$ref": "#/$defs/TransformOp" },
                "format_hint": { "type": ["string", "null"] }
            }
        }),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["op", "input", "algo"],
            "properties": {
                "op": { "type": "string", "const": "kv_hash_extract" },
                "input": { "$ref": "#/$defs/TransformOp" },
                "algo": { "$ref": "#/$defs/HashAlgo" }
            }
        }),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["op", "input", "table", "default"],
            "properties": {
                "op": { "type": "string", "const": "enum_map" },
                "input": { "$ref": "#/$defs/TransformOp" },
                "table": { "type": "object", "additionalProperties": true },
                "default": {}
            }
        }),
        unary_transform_schema("ip_guard"),
        unary_transform_schema("hostname_guard"),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["op", "input", "algo"],
            "properties": {
                "op": { "type": "string", "const": "hash_entry_array" },
                "input": { "$ref": "#/$defs/TransformOp" },
                "algo": { "$ref": "#/$defs/HashAlgo" }
            }
        }),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["op", "parts"],
            "properties": {
                "op": { "type": "string", "const": "concat" },
                "parts": {
                    "type": "array",
                    "minItems": 1,
                    "items": { "$ref": "#/$defs/TransformOp" }
                },
                "separator": { "type": "string", "default": "" }
            }
        }),
        unary_transform_schema("to_string"),
        unary_transform_schema("wrap_array"),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["op", "fields"],
            "properties": {
                "op": { "type": "string", "const": "object" },
                "fields": {
                    "type": "object",
                    "minProperties": 1,
                    "additionalProperties": { "$ref": "#/$defs/TransformOp" }
                }
            }
        }),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["op", "fields"],
            "properties": {
                "op": { "type": "string", "const": "object_array" },
                "fields": {
                    "type": "object",
                    "minProperties": 1,
                    "additionalProperties": { "$ref": "#/$defs/TransformOp" }
                }
            }
        }),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["op", "array_path", "key_field", "key_value", "value_field"],
            "properties": {
                "op": { "type": "string", "const": "kv_array_lookup" },
                "array_path": {
                    "type": "array",
                    "minItems": 1,
                    "items": { "type": "string", "minLength": 1 }
                },
                "key_field": { "type": "string", "minLength": 1 },
                "key_value": { "type": "string", "minLength": 1 },
                "value_field": { "type": "string", "minLength": 1 }
            }
        }),
    ];

    defs.insert("TransformOp".to_string(), json!({ "oneOf": variants }));
}

fn insert_router_defs(defs: &mut serde_json::Map<String, Value>) {
    defs.insert(
        "FieldBinding".to_string(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["target_path", "transform"],
            "properties": {
                "target_path": {
                    "type": "string",
                    "pattern": "^[a-z0-9_]+(\\.[a-z0-9_]+)*$"
                },
                "transform": { "$ref": "#/$defs/TransformOp" },
                "omit_if_empty": { "type": "boolean", "default": true }
            }
        }),
    );
    defs.insert(
        "ActivityRule".to_string(),
        json!({
            "oneOf": [
                {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["kind", "activity_id", "activity_name"],
                    "properties": {
                        "kind": { "type": "string", "const": "constant" },
                        "activity_id": { "type": "integer", "minimum": 0 },
                        "activity_name": { "type": "string", "minLength": 1 }
                    }
                },
                {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["kind", "source", "cases", "default_id", "default_name"],
                    "properties": {
                        "kind": { "type": "string", "const": "mapped" },
                        "source": { "$ref": "#/$defs/TransformOp" },
                        "cases": {
                            "type": "object",
                            "additionalProperties": {
                                "type": "array",
                                "prefixItems": [
                                    { "type": "integer", "minimum": 0 },
                                    { "type": "string", "minLength": 1 }
                                ],
                                "minItems": 2,
                                "maxItems": 2
                            }
                        },
                        "default_id": { "type": "integer", "minimum": 0 },
                        "default_name": { "type": "string", "minLength": 1 }
                    }
                }
            ]
        }),
    );
    defs.insert(
        "StatusRule".to_string(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["source"],
            "properties": {
                "source": { "$ref": "#/$defs/TransformOp" },
                "failure_values": { "type": "array", "items": { "type": "string" } },
                "success_values": { "type": "array", "items": { "type": "string" } },
                "emit_disposition": { "type": "boolean", "default": false }
            }
        }),
    );
    let opt_field_path_schema = json!({
        "oneOf": [
            {
                "type": "array",
                "minItems": 1,
                "items": { "type": "string", "minLength": 1 }
            },
            { "type": "null" }
        ]
    });
    defs.insert(
        "BranchMatch".to_string(),
        json!({
            "oneOf": [
                {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["kind", "value"],
                    "properties": {
                        "kind": { "type": "string", "const": "equals" },
                        "value": { "type": "string", "minLength": 1 },
                        "field_path": opt_field_path_schema.clone()
                    }
                },
                {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["kind", "values"],
                    "properties": {
                        "kind": { "type": "string", "const": "equals_any" },
                        "values": {
                            "type": "array",
                            "minItems": 1,
                            "items": { "type": "string", "minLength": 1 }
                        },
                        "field_path": opt_field_path_schema.clone()
                    }
                },
                {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["kind", "prefix"],
                    "properties": {
                        "kind": { "type": "string", "const": "starts_with" },
                        "prefix": { "type": "string", "minLength": 1 },
                        "field_path": opt_field_path_schema.clone()
                    }
                },
                {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["kind", "pattern"],
                    "properties": {
                        "kind": { "type": "string", "const": "regex_match" },
                        "pattern": { "type": "string", "minLength": 1, "maxLength": MAX_REGEX_PATTERN_LEN },
                        "field_path": opt_field_path_schema
                    }
                }
            ]
        }),
    );
    defs.insert(
        "BranchSpec".to_string(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": [
                "name",
                "class_uid",
                "class_name",
                "category_uid",
                "category_name",
                "activity"
            ],
            "properties": {
                "name": { "type": "string", "minLength": 1 },
                "match_values": { "type": "array", "items": { "type": "string" } },
                "match_conditions": { "type": "array", "items": { "$ref": "#/$defs/BranchMatch" } },
                "class_uid": {
                    "type": "integer",
                    "enum": crate::contract::OcsfContract::global().class_uids()
                },
                "class_name": { "type": "string", "minLength": 1 },
                "category_uid": { "type": "integer", "minimum": 0 },
                "category_name": { "type": "string", "minLength": 1 },
                "activity": { "$ref": "#/$defs/ActivityRule" },
                "time": { "oneOf": [{ "$ref": "#/$defs/TransformOp" }, { "type": "null" }] },
                "status": { "oneOf": [{ "$ref": "#/$defs/StatusRule" }, { "type": "null" }] },
                "severity_source": { "oneOf": [{ "$ref": "#/$defs/TransformOp" }, { "type": "null" }] },
                "bindings": { "type": "array", "items": { "$ref": "#/$defs/FieldBinding" } },
                "explicit_profiles": { "type": "array", "items": { "type": "string", "minLength": 1 } }
            }
        }),
    );
    defs.insert(
        "RouterSpec".to_string(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["branches"],
            "properties": {
                "discriminator_path": {
                    "oneOf": [
                        {
                            "type": "array",
                            "minItems": 1,
                            "items": { "type": "string", "minLength": 1 }
                        },
                        { "type": "null" }
                    ]
                },
                "branches": {
                    "type": "array",
                    "minItems": 1,
                    "items": { "$ref": "#/$defs/BranchSpec" }
                }
            }
        }),
    );
    defs.insert(
        "GoldenSample".to_string(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["raw", "expect_class_uid"],
            "properties": {
                "raw": { "type": "string" },
                "expect_class_uid": { "type": "integer", "minimum": 0 },
                "expect_activity_id": { "type": ["integer", "null"], "minimum": 0 }
            }
        }),
    );
}

fn validate_target_path(path: &str, ctx: &str, errors: &mut Vec<String>) {
    if path.is_empty() {
        errors.push(format!("{ctx}.target_path must not be empty"));
        return;
    }
    let segments: Vec<&str> = path.split('.').collect();
    if segments.len() > MAX_TARGET_PATH_DEPTH {
        errors.push(format!(
            "{ctx}.target_path {path:?} exceeds max nesting depth {MAX_TARGET_PATH_DEPTH}"
        ));
    }
    let under_unmapped = segments.first().copied() == Some("unmapped");
    for (i, seg) in segments.iter().enumerate() {
        let valid = if under_unmapped && i > 0 {
            !seg.is_empty() && !seg.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        } else {
            !seg.is_empty()
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        };
        if !valid {
            errors.push(format!(
                "{ctx}.target_path segment[{i}] {seg:?} in {path:?} must match [a-z0-9_]+"
            ));
        }
    }
}

enum RegexGroupReq<'a> {
    None,
    AnyNamed,
    Specific(&'a str),
}

fn validate_branch_match(cond: &BranchMatch, ctx: &str, errors: &mut Vec<String>) {
    if let Some(fp) = cond.field_path() {
        if fp.is_empty() {
            errors.push(format!("{ctx}.field_path must not be empty when Some"));
        } else {
            for (i, seg) in fp.iter().enumerate() {
                if seg.is_empty() {
                    errors.push(format!("{ctx}.field_path[{i}] must not be empty"));
                }
            }
        }
    }
    match cond {
        BranchMatch::Equals { value, .. } => {
            if value.is_empty() {
                errors.push(format!("{ctx}.value must not be empty"));
            }
        }
        BranchMatch::EqualsAny { values, .. } => {
            if values.is_empty() {
                errors.push(format!("{ctx}.values must not be empty"));
            }
            for (i, v) in values.iter().enumerate() {
                if v.is_empty() {
                    errors.push(format!("{ctx}.values[{i}] must not be empty"));
                }
            }
        }
        BranchMatch::StartsWith { prefix, .. } => {
            if prefix.is_empty() {
                errors.push(format!("{ctx}.prefix must not be empty"));
            }
        }
        BranchMatch::RegexMatch { pattern, .. } => {
            validate_regex_pattern(pattern, RegexGroupReq::None, ctx, errors);
        }
    }
}

/// Weak-model regex auto-fixer: if `pattern` has a single unnamed capture group `(...)` and does
/// NOT already define `(?P<{group}>...)` or `(?<{group}>...)`, rewrite that unnamed `(` cleanly to
/// `(?P<{group}>` and return `Some(rewritten)`. Returns `None` if already named, invalid, or
/// ambiguous (0 or >= 2 unnamed capture groups).
pub fn auto_fix_regex_extract_pattern(pattern: &str, group: &str) -> Option<String> {
    if pattern.is_empty()
        || group.is_empty()
        || !group
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        || group.as_bytes()[0].is_ascii_digit()
    {
        return None;
    }

    let named_p = format!("(?P<{group}>");
    let named_std = format!("(?<{group}>");
    if pattern.contains(&named_p) || pattern.contains(&named_std) {
        return None;
    }

    let bytes = pattern.as_bytes();
    let mut unnamed_positions: Vec<usize> = Vec::new();
    let mut i = 0usize;
    let mut in_char_class = false;
    let mut char_class_start = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            i = i.saturating_add(2);
            continue;
        }
        if in_char_class {
            if b == b']'
                && i > char_class_start + 1
                && !(i == char_class_start + 2 && bytes.get(char_class_start + 1) == Some(&b'^'))
            {
                in_char_class = false;
            }
            i += 1;
            continue;
        }
        if b == b'[' {
            in_char_class = true;
            char_class_start = i;
            i += 1;
            continue;
        }
        if b == b'(' {
            if bytes.get(i + 1) != Some(&b'?') {
                unnamed_positions.push(i);
            }
        }
        i += 1;
    }

    if unnamed_positions.len() != 1 {
        return None;
    }

    let pos = unnamed_positions[0];
    let mut rewritten = String::with_capacity(pattern.len() + group.len() + 4);
    rewritten.push_str(&pattern[..pos]);
    rewritten.push_str(&named_p);
    rewritten.push_str(&pattern[pos + 1..]);

    if rewritten.len() > MAX_REGEX_PATTERN_LEN {
        return None;
    }
    if regex_syntax::Parser::new().parse(&rewritten).is_err() {
        return None;
    }
    Some(rewritten)
}

fn normalize_transform_weak_model(op: &mut TransformOp) {
    match op {
        TransformOp::RegexExtract {
            input,
            pattern,
            group,
        } => {
            if let Some(fixed) = auto_fix_regex_extract_pattern(pattern, group) {
                *pattern = fixed;
            }
            normalize_transform_weak_model(input);
        }
        TransformOp::Concat { parts, .. } => {
            for part in parts {
                normalize_transform_weak_model(part);
            }
        }
        TransformOp::Object { fields } | TransformOp::ObjectArray { fields } => {
            for sub in fields.values_mut() {
                normalize_transform_weak_model(sub);
            }
        }
        TransformOp::Lowercase { input }
        | TransformOp::Uppercase { input }
        | TransformOp::ToInt { input }
        | TransformOp::ToFloat { input }
        | TransformOp::ToBool { input }
        | TransformOp::ToString { input }
        | TransformOp::WrapArray { input }
        | TransformOp::SplitHostPort { input, .. }
        | TransformOp::SplitIndex { input, .. }
        | TransformOp::Basename { input }
        | TransformOp::ParseTimestamp { input, .. }
        | TransformOp::KvHashExtract { input, .. }
        | TransformOp::EnumMap { input, .. }
        | TransformOp::IpGuard { input }
        | TransformOp::HostnameGuard { input }
        | TransformOp::HashEntryArray { input, .. } => {
            normalize_transform_weak_model(input);
        }
        TransformOp::Path { .. }
        | TransformOp::Coalesce { .. }
        | TransformOp::Constant { .. }
        | TransformOp::KvArrayLookup { .. } => {}
    }
}

/// Normalize single-element scalar `TransformOp::Constant { value: Value::Array([scalar]) }`
/// nodes (such as Layer-2 `malware.classification_ids = [0]`) into
/// `TransformOp::WrapArray { input: Box::new(TransformOp::Constant { value: scalar }) }`
/// so internally synthesized IR always obeys the B10 scalar-only `Constant` invariant.
pub(crate) fn rewrite_single_scalar_constant_arrays_branch(branch: &mut BranchSpec) {
    for binding in &mut branch.bindings {
        rewrite_single_scalar_constant_arrays_op(&mut binding.transform);
    }
}

fn rewrite_single_scalar_constant_arrays_op(op: &mut TransformOp) {
    match op {
        TransformOp::Constant { value } => {
            if let Value::Array(items) = value {
                if items.len() == 1
                    && matches!(
                        items[0],
                        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_)
                    )
                {
                    let scalar = items.remove(0);
                    *op = TransformOp::WrapArray {
                        input: Box::new(TransformOp::Constant { value: scalar }),
                    };
                }
            }
        }
        TransformOp::Object { fields } | TransformOp::ObjectArray { fields } => {
            for sub in fields.values_mut() {
                rewrite_single_scalar_constant_arrays_op(sub);
            }
        }
        TransformOp::Concat { parts, .. } => {
            for part in parts {
                rewrite_single_scalar_constant_arrays_op(part);
            }
        }
        TransformOp::Lowercase { input }
        | TransformOp::Uppercase { input }
        | TransformOp::ToInt { input }
        | TransformOp::ToFloat { input }
        | TransformOp::ToBool { input }
        | TransformOp::ToString { input }
        | TransformOp::WrapArray { input }
        | TransformOp::SplitHostPort { input, .. }
        | TransformOp::SplitIndex { input, .. }
        | TransformOp::Basename { input }
        | TransformOp::RegexExtract { input, .. }
        | TransformOp::ParseTimestamp { input, .. }
        | TransformOp::KvHashExtract { input, .. }
        | TransformOp::EnumMap { input, .. }
        | TransformOp::IpGuard { input }
        | TransformOp::HostnameGuard { input }
        | TransformOp::HashEntryArray { input, .. } => {
            rewrite_single_scalar_constant_arrays_op(input);
        }
        TransformOp::Path { .. }
        | TransformOp::Coalesce { .. }
        | TransformOp::KvArrayLookup { .. } => {}
    }
}

fn validate_regex_pattern(
    pattern: &str,
    group_req: RegexGroupReq<'_>,
    ctx: &str,
    errors: &mut Vec<String>,
) {
    if pattern.is_empty() {
        errors.push(format!("{ctx}.pattern must not be empty"));
        return;
    }
    if pattern.len() > MAX_REGEX_PATTERN_LEN {
        errors.push(format!(
            "{ctx}.pattern exceeds max length {MAX_REGEX_PATTERN_LEN} bytes (got {})",
            pattern.len()
        ));
        return;
    }

    // Parse via `regex_syntax::Parser` first to reject invalid/unsafe syntax constructs
    // (such as backreferences, lookarounds, or broken escapes).
    if let Err(err) = regex_syntax::Parser::new().parse(pattern) {
        errors.push(format!("{ctx}.pattern failed regex_syntax check: {err}"));
        return;
    }

    // Enforce bounded NFA/DFA compilation size to prevent ReDoS/compilation DoS.
    let compiled = match regex::RegexBuilder::new(pattern)
        .size_limit(1 << 20)
        .dfa_size_limit(1 << 20)
        .build()
    {
        Ok(re) => re,
        Err(err) => {
            errors.push(format!("{ctx}.pattern failed regex compilation: {err}"));
            return;
        }
    };

    let capture_names: Vec<&str> = compiled.capture_names().flatten().collect();
    match group_req {
        RegexGroupReq::None => {}
        RegexGroupReq::Specific(group) => {
            if group.is_empty()
                || !group
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                || group.as_bytes()[0].is_ascii_digit()
            {
                errors.push(format!(
                    "{ctx}.group {group:?} must be a valid capture identifier [A-Za-z_][A-Za-z0-9_]*"
                ));
            } else if !capture_names.contains(&group) {
                errors.push(format!(
                    "{ctx}.pattern does not contain named capture group (?P<{group}>...)"
                ));
            }
        }
        RegexGroupReq::AnyNamed => {
            if capture_names.is_empty() {
                errors.push(format!(
                    "{ctx}.pattern must define at least one named capture group (?P<name>...)"
                ));
            }
        }
    }
}

fn validate_transform(op: &TransformOp, ctx: &str, depth: usize, errors: &mut Vec<String>) {
    if depth > MAX_TRANSFORM_DEPTH {
        errors.push(format!(
            "{ctx} exceeds max transform nesting depth {MAX_TRANSFORM_DEPTH}"
        ));
        return;
    }

    match op {
        TransformOp::Path { segments } => {
            if segments.is_empty() {
                errors.push(format!("{ctx}.segments must not be empty"));
            }
            for (i, seg) in segments.iter().enumerate() {
                if seg.is_empty() {
                    errors.push(format!("{ctx}.segments[{i}] must not be empty"));
                }
            }
        }
        TransformOp::Coalesce { paths } => {
            if paths.is_empty() {
                errors.push(format!("{ctx}.paths must not be empty"));
            }
            for (p_idx, segs) in paths.iter().enumerate() {
                if segs.is_empty() {
                    errors.push(format!("{ctx}.paths[{p_idx}] must not be empty"));
                }
                for (s_idx, seg) in segs.iter().enumerate() {
                    if seg.is_empty() {
                        errors.push(format!("{ctx}.paths[{p_idx}][{s_idx}] must not be empty"));
                    }
                }
            }
        }
        TransformOp::Constant { value } => match value {
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
            Value::String(s) => {
                let len = s.chars().count();
                if len > MAX_CONSTANT_STRING_LEN {
                    errors.push(format!(
                        "{ctx}.value string exceeds max length {MAX_CONSTANT_STRING_LEN} chars (got {len})"
                    ));
                }
            }
            Value::Array(_) | Value::Object(_) => {
                errors.push(format!(
                    "{ctx}.value must be a scalar primitive (string <= {MAX_CONSTANT_STRING_LEN} chars, number, bool, or null); nested objects and arrays are disallowed"
                ));
            }
        },
        TransformOp::SplitIndex { input, delim, .. } => {
            if delim.is_empty() {
                errors.push(format!("{ctx}.delim must not be empty"));
            }
            validate_transform(input, &format!("{ctx}.input"), depth + 1, errors);
        }
        TransformOp::RegexExtract {
            input,
            pattern,
            group,
        } => {
            validate_regex_pattern(pattern, RegexGroupReq::Specific(group), ctx, errors);
            validate_transform(input, &format!("{ctx}.input"), depth + 1, errors);
        }
        TransformOp::ParseTimestamp { input, format_hint } => {
            if let Some(fmt) = format_hint {
                if fmt.trim().is_empty() {
                    errors.push(format!("{ctx}.format_hint must not be empty when Some"));
                } else if fmt.len() > 128 {
                    errors.push(format!("{ctx}.format_hint exceeds 128 bytes"));
                }
            }
            validate_transform(input, &format!("{ctx}.input"), depth + 1, errors);
        }
        TransformOp::Concat { parts, .. } => {
            if parts.is_empty() {
                errors.push(format!("{ctx}.parts must not be empty"));
            }
            for (i, part) in parts.iter().enumerate() {
                validate_transform(part, &format!("{ctx}.parts[{i}]"), depth + 1, errors);
            }
        }
        TransformOp::Object { fields } | TransformOp::ObjectArray { fields } => {
            if fields.is_empty() {
                errors.push(format!("{ctx}.fields must not be empty"));
            }
            for (k, op) in fields {
                let segs: Vec<&str> = k.split('.').collect();
                let valid_key = !k.is_empty()
                    && segs.len() <= 6
                    && segs.iter().all(|seg| {
                        !seg.is_empty()
                            && seg
                                .bytes()
                                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                    });
                if !valid_key {
                    errors.push(format!(
                        "{ctx}.fields key {k:?} must match [a-z0-9_]+(\\.[a-z0-9_]+)*"
                    ));
                }
                validate_transform(op, &format!("{ctx}.fields.{k}"), depth + 1, errors);
            }
        }
        TransformOp::KvArrayLookup {
            array_path,
            key_field,
            key_value,
            value_field,
        } => {
            if array_path.is_empty() {
                errors.push(format!("{ctx}.array_path must not be empty"));
            }
            for (i, seg) in array_path.iter().enumerate() {
                if seg.is_empty() {
                    errors.push(format!("{ctx}.array_path[{i}] must not be empty"));
                }
            }
            if key_field.trim().is_empty() {
                errors.push(format!("{ctx}.key_field must not be empty"));
            }
            if key_value.trim().is_empty() {
                errors.push(format!("{ctx}.key_value must not be empty"));
            }
            if value_field.trim().is_empty() {
                errors.push(format!("{ctx}.value_field must not be empty"));
            }
        }
        TransformOp::Lowercase { input }
        | TransformOp::Uppercase { input }
        | TransformOp::ToInt { input }
        | TransformOp::ToFloat { input }
        | TransformOp::ToBool { input }
        | TransformOp::ToString { input }
        | TransformOp::WrapArray { input }
        | TransformOp::SplitHostPort { input, .. }
        | TransformOp::Basename { input }
        | TransformOp::KvHashExtract { input, .. }
        | TransformOp::EnumMap { input, .. }
        | TransformOp::IpGuard { input }
        | TransformOp::HostnameGuard { input }
        | TransformOp::HashEntryArray { input, .. } => {
            validate_transform(input, &format!("{ctx}.input"), depth + 1, errors);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_valid_ir() -> OcsfParserIr {
        OcsfParserIr {
            parser_name: "test_ocsf".to_string(),
            source_type: "test_src".to_string(),
            vendor_name: "TestVendor".to_string(),
            product_name: "TestProduct".to_string(),
            ocsf_version: "1.9.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                branches: vec![BranchSpec {
                    name: "http".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 4002,
                    class_name: "HTTP Activity".to_string(),
                    category_uid: 4,
                    category_name: "Network Activity".to_string(),
                    activity: ActivityRule::Constant {
                        activity_id: 3,
                        activity_name: "Get".to_string(),
                    },
                    time: Some(TransformOp::ParseTimestamp {
                        input: Box::new(TransformOp::Path {
                            segments: vec!["timestamp".to_string()],
                        }),
                        format_hint: None,
                    }),
                    status: None,
                    severity_source: None,
                    bindings: vec![FieldBinding {
                        target_path: "src_endpoint.ip".to_string(),
                        transform: TransformOp::IpGuard {
                            input: Box::new(TransformOp::Path {
                                segments: vec!["client_ip".to_string()],
                            }),
                        },
                        omit_if_empty: true,
                    }],
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        }
    }

    #[test]
    fn json_schema_contains_all_ir_defs_and_transform_ops() {
        let schema = OcsfParserIr::json_schema();
        assert_eq!(
            schema["$schema"],
            "https://json-schema.org/draft/2020-12/schema"
        );
        let defs = schema["$defs"].as_object().expect("$defs object");
        for expected in [
            "EnvelopeKind",
            "DetectedFormat",
            "NamedRegexRule",
            "FramingSpec",
            "HostPortPart",
            "HashAlgo",
            "TransformOp",
            "FieldBinding",
            "ActivityRule",
            "StatusRule",
            "BranchMatch",
            "BranchSpec",
            "RouterSpec",
            "GoldenSample",
        ] {
            assert!(defs.contains_key(expected), "missing $defs.{expected}");
        }
        let ops = defs["TransformOp"]["oneOf"]
            .as_array()
            .expect("TransformOp oneOf array");
        assert_eq!(ops.len(), 24, "all 24 TransformOp variants must be in schema");
        assert!(
            ops.iter().any(|v| v["properties"]["op"]["const"] == "object"),
            "TransformOp::Object must be present in JSON schema"
        );

        // Round-trip serialize/deserialize valid IR
        let ir = minimal_valid_ir();
        let raw = serde_json::to_string(&ir).expect("serialize IR");
        let parsed: OcsfParserIr = serde_json::from_str(&raw).expect("deserialize IR");
        assert_eq!(ir, parsed);
    }

    #[test]
    fn validate_static_accepts_valid_ir() {
        let ir = minimal_valid_ir();
        assert!(ir.validate_static().is_ok());
    }

    #[test]
    fn validate_static_rejects_empty_branches_and_bad_target_paths() {
        let mut ir = minimal_valid_ir();
        ir.router.branches.clear();
        let errs = ir.validate_static().unwrap_err();
        assert!(errs.iter().any(|e| e.contains("router.branches")));

        let mut ir2 = minimal_valid_ir();
        ir2.router.branches[0].bindings.push(FieldBinding {
            target_path: "src_endpoint.Bad-Field!".to_string(),
            transform: TransformOp::Constant {
                value: Value::String("x".to_string()),
            },
            omit_if_empty: true,
        });
        ir2.router.branches[0].bindings.push(FieldBinding {
            target_path: "src_endpoint..ip".to_string(),
            transform: TransformOp::Constant {
                value: Value::String("x".to_string()),
            },
            omit_if_empty: true,
        });
        let errs2 = ir2.validate_static().unwrap_err();
        assert!(errs2.len() >= 2, "expected >= 2 path errors, got: {errs2:?}");
    }

    #[test]
    fn validate_static_rejects_bad_missing_group_and_huge_regexes() {
        // Uncompilable regex in RegexExtract
        let mut ir = minimal_valid_ir();
        ir.router.branches[0].bindings.push(FieldBinding {
            target_path: "message".to_string(),
            transform: TransformOp::RegexExtract {
                input: Box::new(TransformOp::Path {
                    segments: vec!["msg".to_string()],
                }),
                pattern: "(?P<unclosed".to_string(),
                group: "unclosed".to_string(),
            },
            omit_if_empty: true,
        });
        let errs = ir.validate_static().unwrap_err();
        assert!(errs.iter().any(|e| e.contains("regex_syntax")));

        // Valid regex but missing requested named capture group
        let mut ir_missing_group = minimal_valid_ir();
        ir_missing_group.router.branches[0]
            .bindings
            .push(FieldBinding {
                target_path: "message".to_string(),
                transform: TransformOp::RegexExtract {
                    input: Box::new(TransformOp::Path {
                        segments: vec!["msg".to_string()],
                    }),
                    pattern: r"(?P<other>\w+)".to_string(),
                    group: "expected_grp".to_string(),
                },
                omit_if_empty: true,
            });
        let errs = ir_missing_group.validate_static().unwrap_err();
        assert!(
            errs.iter().any(|e| e.contains("named capture group")),
            "got: {errs:?}"
        );

        // Huge regex > 1024 bytes in regex_templates
        let mut ir_huge = minimal_valid_ir();
        ir_huge.framing.format = DetectedFormat::UnstructuredText;
        ir_huge.framing.regex_templates.push(NamedRegexRule {
            name: "too_big".to_string(),
            pattern: format!("(?P<x>{})", "a".repeat(1025)),
        });
        let errs = ir_huge.validate_static().unwrap_err();
        assert!(errs.iter().any(|e| e.contains("max length")));

        // Regex template with no named capture group
        let mut ir_unnamed = minimal_valid_ir();
        ir_unnamed.framing.format = DetectedFormat::UnstructuredText;
        ir_unnamed.framing.regex_templates.push(NamedRegexRule {
            name: "no_groups".to_string(),
            pattern: r"^foo (\d+)$".to_string(),
        });
        let errs = ir_unnamed.validate_static().unwrap_err();
        assert!(errs.iter().any(|e| e.contains("named capture group")));

        // Backreference rejected by regex_syntax
        let mut ir_backref = minimal_valid_ir();
        ir_backref.router.branches[0].bindings.push(FieldBinding {
            target_path: "message".to_string(),
            transform: TransformOp::RegexExtract {
                input: Box::new(TransformOp::Path {
                    segments: vec!["msg".to_string()],
                }),
                pattern: r"(?P<g>\w+)\1".to_string(),
                group: "g".to_string(),
            },
            omit_if_empty: true,
        });
        assert!(ir_backref.validate_static().is_err());
    }

    #[test]
    fn branch_match_and_new_transform_ops_serde_backwards_compat_and_validation() {
        // 1. Legacy IR JSON without `match_conditions` still deserializes cleanly.
        let legacy_json = serde_json::json!({
            "parser_name": "legacy_ocsf",
            "source_type": "legacy",
            "vendor_name": "Legacy",
            "product_name": "Legacy",
            "ocsf_version": "1.9.0",
            "framing": { "envelope": "none", "format": { "kind": "json" } },
            "router": {
                "discriminator_path": ["event_id"],
                "branches": [{
                    "name": "b1",
                    "match_values": ["1"],
                    "class_uid": 1007,
                    "class_name": "Process Activity",
                    "category_uid": 1,
                    "category_name": "System Activity",
                    "activity": { "kind": "constant", "activity_id": 1, "activity_name": "Launch" },
                    "bindings": []
                }]
            }
        });
        let parsed_legacy: OcsfParserIr =
            serde_json::from_value(legacy_json).expect("legacy IR without match_conditions");
        assert!(parsed_legacy.router.branches[0].match_conditions.is_empty());
        assert_eq!(parsed_legacy.router.branches[0].match_values, vec!["1"]);
        assert!(parsed_legacy.validate_static().is_ok());

        // 2. All 4 BranchMatch variants + new TransformOps round-trip and pass static validation.
        let mut ir = minimal_valid_ir();
        ir.router.branches[0].match_conditions = vec![
            BranchMatch::Equals {
                value: "foo".to_string(),
                field_path: None,
            },
            BranchMatch::EqualsAny {
                values: vec!["ProcessRollup2".to_string(), "SyntheticProcessRollup2".to_string()],
                field_path: Some(vec!["event_simpleName".to_string()]),
            },
            BranchMatch::StartsWith {
                prefix: "user.authentication.".to_string(),
                field_path: Some(vec!["eventType".to_string()]),
            },
            BranchMatch::RegexMatch {
                pattern: r"%ASA-\d-11300\d".to_string(),
                field_path: Some(vec!["message".to_string()]),
            },
        ];
        let mut obj_fields = BTreeMap::new();
        obj_fields.insert(
            "rdata".to_string(),
            TransformOp::Path {
                segments: vec!["rdata".to_string()],
            },
        );
        ir.router.branches[0].time = Some(TransformOp::ParseTimestamp {
            input: Box::new(TransformOp::Concat {
                parts: vec![
                    TransformOp::Path {
                        segments: vec!["date".to_string()],
                    },
                    TransformOp::Path {
                        segments: vec!["time".to_string()],
                    },
                ],
                separator: "T".to_string(),
            }),
            format_hint: None,
        });
        ir.router.branches[0].bindings.push(FieldBinding {
            target_path: "firewall_rule.uid".to_string(),
            transform: TransformOp::ToString {
                input: Box::new(TransformOp::Path {
                    segments: vec!["policyid".to_string()],
                }),
            },
            omit_if_empty: true,
        });
        ir.router.branches[0].bindings.push(FieldBinding {
            target_path: "observables".to_string(),
            transform: TransformOp::WrapArray {
                input: Box::new(TransformOp::Path {
                    segments: vec!["ip".to_string()],
                }),
            },
            omit_if_empty: true,
        });
        ir.router.branches[0].bindings.push(FieldBinding {
            target_path: "answers".to_string(),
            transform: TransformOp::ObjectArray { fields: obj_fields },
            omit_if_empty: true,
        });
        assert!(ir.validate_static().is_ok(), "{:?}", ir.validate_static());
        let rt: OcsfParserIr = serde_json::from_str(&serde_json::to_string(&ir).unwrap()).unwrap();
        assert_eq!(ir, rt);

        // 3. Invalid RegexMatch (backref/unclosed) and empty Concat/ObjectArray rejected cleanly.
        let mut bad_regex = minimal_valid_ir();
        bad_regex.router.branches[0].match_conditions = vec![BranchMatch::RegexMatch {
            pattern: r"(foo)\1".to_string(),
            field_path: None,
        }];
        assert!(bad_regex.validate_static().is_err());

        let mut bad_ops = minimal_valid_ir();
        bad_ops.router.branches[0].bindings = vec![
            FieldBinding {
                target_path: "message".to_string(),
                transform: TransformOp::Concat {
                    parts: Vec::new(),
                    separator: " ".to_string(),
                },
                omit_if_empty: true,
            },
            FieldBinding {
                target_path: "answers".to_string(),
                transform: TransformOp::ObjectArray {
                    fields: BTreeMap::new(),
                },
                omit_if_empty: true,
            },
        ];
        let errs = bad_ops.validate_static().unwrap_err();
        assert!(errs.len() >= 2, "expected errors for empty Concat and ObjectArray: {errs:?}");
    }

    struct TestClassSpec {
        uid: u32,
        class_name: &'static str,
        category_uid: u32,
        category_name: &'static str,
        activity_id: u32,
        activity_name: &'static str,
        target: &'static str,
        src_key: &'static str,
    }

    fn make_disc_branch(
        name: &str,
        disc_val: &str,
        spec: &TestClassSpec,
        bindings: Vec<FieldBinding>,
        profiles: Vec<String>,
    ) -> BranchSpec {
        BranchSpec {
            name: name.to_string(),
            match_values: vec![disc_val.to_string()],
            match_conditions: Vec::new(),
            class_uid: spec.uid,
            class_name: spec.class_name.to_string(),
            category_uid: spec.category_uid,
            category_name: spec.category_name.to_string(),
            activity: ActivityRule::Constant {
                activity_id: spec.activity_id,
                activity_name: spec.activity_name.to_string(),
            },
            time: Some(TransformOp::ParseTimestamp {
                input: Box::new(TransformOp::Path {
                    segments: vec!["ts".to_string()],
                }),
                format_hint: None,
            }),
            status: None,
            severity_source: None,
            bindings,
            explicit_profiles: profiles,
        }
    }

    #[test]
    fn merge_sharded_irs_combines_32_event_types_across_classes_and_compiles_cleanly() {
        use crate::contract::OcsfContract;
        use crate::verifier::{compile_vrl_safe, execute_vrl_on_sample};
        use crate::vrl_compiler::compile_ir_to_vrl_with_contract;

        let class_specs = [
            TestClassSpec {
                uid: 1007,
                class_name: "Process Activity",
                category_uid: 1,
                category_name: "System Activity",
                activity_id: 1,
                activity_name: "Launch",
                target: "process.name",
                src_key: "proc",
            },
            TestClassSpec {
                uid: 1001,
                class_name: "File System Activity",
                category_uid: 1,
                category_name: "System Activity",
                activity_id: 1,
                activity_name: "Create",
                target: "file.name",
                src_key: "fname",
            },
            TestClassSpec {
                uid: 3002,
                class_name: "Authentication",
                category_uid: 3,
                category_name: "Identity & Access Management",
                activity_id: 1,
                activity_name: "Logon",
                target: "user.name",
                src_key: "user",
            },
            TestClassSpec {
                uid: 4001,
                class_name: "Network Activity",
                category_uid: 4,
                category_name: "Network Activity",
                activity_id: 6,
                activity_name: "Traffic",
                target: "src_endpoint.ip",
                src_key: "src_ip",
            },
            TestClassSpec {
                uid: 4002,
                class_name: "HTTP Activity",
                category_uid: 4,
                category_name: "Network Activity",
                activity_id: 3,
                activity_name: "Get",
                target: "http_request.http_method",
                src_key: "method",
            },
            TestClassSpec {
                uid: 4003,
                class_name: "DNS Activity",
                category_uid: 4,
                category_name: "Network Activity",
                activity_id: 1,
                activity_name: "Query",
                target: "query.hostname",
                src_key: "qname",
            },
            TestClassSpec {
                uid: 6003,
                class_name: "API Activity",
                category_uid: 6,
                category_name: "Application Activity",
                activity_id: 1,
                activity_name: "Create",
                target: "api.operation",
                src_key: "op",
            },
            TestClassSpec {
                uid: 2004,
                class_name: "Detection Finding",
                category_uid: 2,
                category_name: "Findings",
                activity_id: 1,
                activity_name: "Create",
                target: "finding_info.title",
                src_key: "title",
            },
        ];

        // Build 8 shards * 4 event types = 32 distinct event types across 8 OCSF classes!
        let mut shards = Vec::new();
        for (s_idx, spec) in class_specs.iter().enumerate() {
            let uid = spec.uid;
            let mut branches = Vec::new();
            for j in 0..4usize {
                let ev = format!("evt_{uid}_{j}");
                let mut bindings = vec![FieldBinding {
                    target_path: spec.target.to_string(),
                    transform: if spec.target.ends_with(".ip") {
                        TransformOp::IpGuard {
                            input: Box::new(TransformOp::Path {
                                segments: vec![spec.src_key.to_string()],
                            }),
                        }
                    } else {
                        TransformOp::Path {
                            segments: vec![spec.src_key.to_string()],
                        }
                    },
                    omit_if_empty: true,
                }];
                if uid == 4003 {
                    bindings.push(FieldBinding {
                        target_path: "src_endpoint.ip".to_string(),
                        transform: TransformOp::IpGuard {
                            input: Box::new(TransformOp::Path {
                                segments: vec!["src_ip".to_string()],
                            }),
                        },
                        omit_if_empty: true,
                    });
                } else if uid == 6003 {
                    bindings.push(FieldBinding {
                        target_path: "actor.user.name".to_string(),
                        transform: TransformOp::Path {
                            segments: vec!["user".to_string()],
                        },
                        omit_if_empty: true,
                    });
                    bindings.push(FieldBinding {
                        target_path: "src_endpoint.ip".to_string(),
                        transform: TransformOp::IpGuard {
                            input: Box::new(TransformOp::Path {
                                segments: vec!["src_ip".to_string()],
                            }),
                        },
                        omit_if_empty: true,
                    });
                } else if uid == 2004 {
                    bindings.push(FieldBinding {
                        target_path: "finding_info.uid".to_string(),
                        transform: TransformOp::Path {
                            segments: vec!["fid".to_string()],
                        },
                        omit_if_empty: true,
                    });
                } else if uid == 1007 || uid == 1001 {
                    bindings.push(FieldBinding {
                        target_path: "device.hostname".to_string(),
                        transform: TransformOp::Path {
                            segments: vec!["host".to_string()],
                        },
                        omit_if_empty: true,
                    });
                    bindings.push(FieldBinding {
                        target_path: "actor.user.name".to_string(),
                        transform: TransformOp::Path {
                            segments: vec!["user".to_string()],
                        },
                        omit_if_empty: true,
                    });
                }
                branches.push(make_disc_branch(
                    &format!("shard_branch_{j}"),
                    &ev,
                    spec,
                    bindings,
                    if uid == 4001 {
                        vec!["security_control".to_string()]
                    } else {
                        Vec::new()
                    },
                ));
            }
            // Add a Base Event fallback in every shard to verify merge keeps ONLY ONE last!
            branches.push(BranchSpec {
                name: "base_fallback".to_string(),
                match_values: Vec::new(),
                match_conditions: Vec::new(),
                class_uid: 0,
                class_name: "Base Event".to_string(),
                category_uid: 0,
                category_name: "Uncategorized".to_string(),
                activity: ActivityRule::Constant {
                    activity_id: 0,
                    activity_name: "Unknown".to_string(),
                },
                time: None,
                status: None,
                severity_source: None,
                bindings: Vec::new(),
                explicit_profiles: Vec::new(),
            });

            shards.push(OcsfParserIr {
                parser_name: "enterprise_edr_ocsf".to_string(),
                source_type: "enterprise_edr".to_string(),
                vendor_name: "Acme".to_string(),
                product_name: format!("Shard{s_idx}"),
                ocsf_version: "1.10.0".to_string(),
                framing: FramingSpec {
                    envelope: EnvelopeKind::None,
                    format: DetectedFormat::Json,
                    regex_templates: Vec::new(),
                },
                router: RouterSpec {
                    discriminator_path: Some(vec!["event_kind".to_string()]),
                    branches,
                },
                golden_samples: Vec::new(),
            });
        }

        let merged = merge_sharded_irs(&shards).expect("merge 8 shards (32 event types)");
        // Exactly one fallback branch, strictly LAST!
        assert!(!merged.router.branches.last().unwrap().has_match_criteria());
        assert_eq!(
            merged
                .router
                .branches
                .iter()
                .filter(|b| !b.has_match_criteria())
                .count(),
            1
        );
        // All 32 event types accounted for across compacted branches!
        let total_disc_vals: usize = merged
            .router
            .branches
            .iter()
            .map(|b| branch_exact_discriminator_values(b).len())
            .sum();
        assert_eq!(total_disc_vals, 32);

        let contract = OcsfContract::v1_10_0();
        let vrl = compile_ir_to_vrl_with_contract(&merged, contract).expect("compile merged VRL");
        let compiled = compile_vrl_safe(&vrl).expect("safe VRL 0.38 compile");

        for spec in &class_specs {
            let uid = spec.uid;
            for j in 0..4usize {
                let raw = format!(
                    r#"{{"event_kind":"evt_{uid}_{j}","ts":"2026-11-27T12:00:00Z","proc":"sh","fname":"a.txt","user":"alice","src_ip":"10.0.0.5","method":"GET","qname":"a.example","op":"CreateKey","title":"Alert","fid":"f-1","host":"node-1"}}"#
                );
                let out = execute_vrl_on_sample(&compiled.program, &raw).expect("exec merged VRL");
                assert_eq!(out["class_uid"], uid, "wrong class_uid for evt_{uid}_{j}");
                let val = contract.validate_event(&out);
                assert!(val.valid, "evt_{uid}_{j} failed Gate 3: {:?}", val.errors);
            }
        }
    }

    #[test]
    fn merge_delta_rules_into_prior_ir_preserves_all_v1_rules_and_appends_new_types() {
        let net_spec = TestClassSpec {
            uid: 4001,
            class_name: "Network Activity",
            category_uid: 4,
            category_name: "Network Activity",
            activity_id: 6,
            activity_name: "Traffic",
            target: "src_endpoint.ip",
            src_key: "src_ip",
        };
        let auth_spec = TestClassSpec {
            uid: 3002,
            class_name: "Authentication",
            category_uid: 3,
            category_name: "Identity & Access Management",
            activity_id: 1,
            activity_name: "Logon",
            target: "user.name",
            src_key: "user",
        };
        let proc_spec = TestClassSpec {
            uid: 1007,
            class_name: "Process Activity",
            category_uid: 1,
            category_name: "System Activity",
            activity_id: 1,
            activity_name: "Launch",
            target: "process.name",
            src_key: "proc",
        };

        let mut v1 = minimal_valid_ir();
        v1.ocsf_version = "1.10.0".to_string();
        v1.router.discriminator_path = Some(vec!["event_kind".to_string()]);
        v1.router.branches.clear();
        for i in 0..25usize {
            v1.router.branches.push(make_disc_branch(
                &format!("v1_rule_{i:02}"),
                &format!("v1_evt_{i:02}"),
                &net_spec,
                vec![FieldBinding {
                    target_path: "src_endpoint.ip".to_string(),
                    transform: TransformOp::IpGuard {
                        input: Box::new(TransformOp::Path {
                            segments: vec!["src_ip".to_string()],
                        }),
                    },
                    omit_if_empty: true,
                }],
                Vec::new(),
            ));
        }

        let mut delta = minimal_valid_ir();
        delta.ocsf_version = "1.10.0".to_string();
        delta.router.discriminator_path = Some(vec!["event_kind".to_string()]);
        delta.router.branches.clear();
        // Attempt an overlapping v1 event type (MUST be ignored/stripped!) + 10 brand-new types
        delta.router.branches.push(make_disc_branch(
            "hijack_attempt",
            "v1_evt_00",
            &auth_spec,
            Vec::new(),
            Vec::new(),
        ));
        for i in 0..10usize {
            delta.router.branches.push(make_disc_branch(
                &format!("v2_delta_{i:02}"),
                &format!("v2_new_evt_{i:02}"),
                &proc_spec,
                vec![FieldBinding {
                    target_path: "process.name".to_string(),
                    transform: TransformOp::Path {
                        segments: vec!["proc".to_string()],
                    },
                    omit_if_empty: true,
                }],
                Vec::new(),
            ));
        }

        let merged = merge_delta_rules_into_prior_ir(&v1, &delta).expect("delta merge");
        assert_eq!(merged.router.branches.len(), 35, "25 untouched v1 + 10 new delta");
        // Verify first 25 branches are byte-for-byte identical to v1!
        assert_eq!(&merged.router.branches[..25], &v1.router.branches[..]);
        // Verify hijack attempt on v1_evt_00 was stripped and never became class 3002!
        assert!(merged.router.branches[25..].iter().all(|b| b.class_uid == 1007));
    }

    #[test]
    fn f05_strip_claimed_drops_overlapping_broad_conditions_and_exact_precedes_broad() {
        let ts_op = Some(TransformOp::ParseTimestamp {
            input: Box::new(TransformOp::Path {
                segments: vec!["ts".to_string()],
            }),
            format_hint: None,
        });

        let mut shard0 = minimal_valid_ir();
        shard0.ocsf_version = "1.10.0".to_string();
        shard0.router.discriminator_path = Some(vec!["event_type".to_string()]);
        shard0.router.branches = vec![BranchSpec {
            name: "s0_exact".to_string(),
            match_values: vec!["auth_login".to_string()],
            match_conditions: Vec::new(),
            class_uid: 3002,
            class_name: "Authentication".to_string(),
            category_uid: 3,
            category_name: "Identity & Access Management".to_string(),
            activity: ActivityRule::Constant {
                activity_id: 1,
                activity_name: "Logon".to_string(),
            },
            time: ts_op.clone(),
            status: None,
            severity_source: None,
            bindings: Vec::new(),
            explicit_profiles: Vec::new(),
        }];

        let mut shard1 = minimal_valid_ir();
        shard1.ocsf_version = "1.10.0".to_string();
        shard1.router.discriminator_path = Some(vec!["event_type".to_string()]);
        shard1.router.branches = vec![
            BranchSpec {
                name: "s1_overlapping_prefix".to_string(),
                match_values: Vec::new(),
                match_conditions: vec![BranchMatch::StartsWith {
                    prefix: "auth_".to_string(),
                    field_path: None,
                }],
                class_uid: 4001,
                class_name: "Network Activity".to_string(),
                category_uid: 4,
                category_name: "Network Activity".to_string(),
                activity: ActivityRule::Constant {
                    activity_id: 1,
                    activity_name: "Open".to_string(),
                },
                time: ts_op.clone(),
                status: None,
                severity_source: None,
                bindings: Vec::new(),
                explicit_profiles: Vec::new(),
            },
            BranchSpec {
                name: "s1_exact".to_string(),
                match_values: vec!["net_flow".to_string()],
                match_conditions: Vec::new(),
                class_uid: 4001,
                class_name: "Network Activity".to_string(),
                category_uid: 4,
                category_name: "Network Activity".to_string(),
                activity: ActivityRule::Constant {
                    activity_id: 1,
                    activity_name: "Open".to_string(),
                },
                time: ts_op,
                status: None,
                severity_source: None,
                bindings: Vec::new(),
                explicit_profiles: Vec::new(),
            },
        ];

        let merged = merge_sharded_irs(&[shard0, shard1]).expect("merge shards");
        assert!(
            merged
                .router
                .branches
                .iter()
                .all(|b| b.name != "s1_overlapping_prefix"),
            "broad StartsWith overlapping claimed exact value must be stripped: {:?}",
            merged.router.branches
        );
        assert_eq!(merged.router.branches.len(), 2);
        assert!(merged
            .router
            .branches
            .iter()
            .all(is_pure_exact_discriminator_branch));

        // JsonOrKv framing must be listed in OcsfParserIr JSON schema and pass static validation
        let mut dual = minimal_valid_ir();
        dual.framing.format = DetectedFormat::JsonOrKv;
        dual.validate_static().expect("JsonOrKv IR static valid");
        let schema = OcsfParserIr::json_schema();
        let kinds = schema["$defs"]["DetectedFormat"]["oneOf"][0]["properties"]["kind"]["enum"]
            .as_array()
            .expect("DetectedFormat kind enum");
        assert!(
            kinds.iter().any(|v| v == "json_or_kv"),
            "schema enum must include json_or_kv: {kinds:?}"
        );
        let val = serde_json::to_value(&dual).expect("serialize dual IR");
        assert_eq!(val["framing"]["format"]["kind"], "json_or_kv");
    }

    #[test]
    fn w14_regex_extract_auto_fixes_single_unnamed_capture_group_safely() {
        // Single unnamed group rewritten cleanly to (?P<{group}>...)
        assert_eq!(
            auto_fix_regex_extract_pattern(r"user=([A-Za-z0-9_.-]+)", "user").as_deref(),
            Some(r"user=(?P<user>[A-Za-z0-9_.-]+)")
        );
        // Handles escaped parens, char classes containing `(`, and non-capturing `(?:...)`
        assert_eq!(
            auto_fix_regex_extract_pattern(r"(?:src|client)\(([0-9.]+)\)[(]?", "ip").as_deref(),
            Some(r"(?:src|client)\((?P<ip>[0-9.]+)\)[(]?")
        );
        // Leaves already-named `(?P<group>...)` and `(?<group>...)` untouched
        assert_eq!(auto_fix_regex_extract_pattern(r"user=(?P<user>\w+)", "user"), None);
        assert_eq!(auto_fix_regex_extract_pattern(r"user=(?<user>\w+)", "user"), None);
        // Ambiguous >= 2 unnamed groups or 0 groups not rewritten
        assert_eq!(auto_fix_regex_extract_pattern(r"(\w+):(\d+)", "host"), None);
        assert_eq!(auto_fix_regex_extract_pattern(r"\w+", "host"), None);

        // Full IR normalization passes `validate_static()`
        let mut ir = minimal_valid_ir();
        ir.router.branches[0].bindings.push(FieldBinding {
            target_path: "user.name".to_string(),
            transform: TransformOp::RegexExtract {
                input: Box::new(TransformOp::Path {
                    segments: vec!["msg".to_string()],
                }),
                pattern: r"User\s+([A-Za-z0-9_.-]+)\s+logged".to_string(),
                group: "uname".to_string(),
            },
            omit_if_empty: true,
        });
        assert!(
            ir.validate_static().is_err(),
            "before normalization, unnamed capture group must fail validate_static"
        );
        ir.normalize_weak_model_transforms();
        assert!(
            ir.validate_static().is_ok(),
            "after normalization, single unnamed group must pass validate_static: {:?}",
            ir.validate_static()
        );
    }

    #[test]
    fn w16_json_schema_constrains_branch_class_uid_with_contract_enum() {
        let schema = OcsfParserIr::json_schema();
        let class_uid_schema = &schema["$defs"]["BranchSpec"]["properties"]["class_uid"];
        let enum_vals: Vec<u32> = class_uid_schema["enum"]
            .as_array()
            .expect("BranchSpec.class_uid must carry a JSON Schema enum constraint")
            .iter()
            .map(|v| v.as_u64().expect("numeric class_uid enum value") as u32)
            .collect();

        let expected = crate::contract::OcsfContract::global().class_uids();
        assert_eq!(enum_vals, expected);
        assert!(enum_vals.contains(&0));
        assert!(enum_vals.contains(&3002));
        assert!(enum_vals.contains(&4001));
        assert!(enum_vals.contains(&4002));
        assert!(enum_vals.contains(&4003));
        assert!(enum_vals.contains(&4009));
        assert!(enum_vals.contains(&6003));
        assert!(
            !enum_vals.contains(&99999),
            "hallucinated nonexistent class UIDs must not be permitted in schema enum"
        );
    }

    #[test]
    fn merge_sharded_irs_compacts_compatible_optional_bindings_and_inherits_time() {
        let mut shard_a = minimal_valid_ir();
        shard_a.router.discriminator_path = Some(vec!["name".to_string()]);
        shard_a.router.branches[0].name = "ev_a".to_string();
        shard_a.router.branches[0].match_values = vec!["create".to_string()];
        shard_a.router.branches[0].class_uid = 6003;
        shard_a.router.branches[0].class_name = "API Activity".to_string();
        shard_a.router.branches[0].category_uid = 6;
        shard_a.router.branches[0].category_name = "Application Activity".to_string();
        shard_a.router.branches[0].time = Some(TransformOp::ParseTimestamp {
            input: Box::new(TransformOp::Path {
                segments: vec!["id".to_string(), "time".to_string()],
            }),
            format_hint: None,
        });
        shard_a.router.branches[0].bindings = vec![FieldBinding {
            target_path: "actor.user.name".to_string(),
            transform: TransformOp::Path {
                segments: vec!["actor".to_string(), "email".to_string()],
            },
            omit_if_empty: true,
        }];

        let mut shard_b = shard_a.clone();
        shard_b.router.branches[0].name = "ev_b".to_string();
        shard_b.router.branches[0].match_values = vec!["download".to_string()];
        // Partial-timestamp shard omitted `time` and carries an extra optional binding.
        shard_b.router.branches[0].time = None;
        shard_b.router.branches[0].bindings.push(FieldBinding {
            target_path: "resources.name".to_string(),
            transform: TransformOp::Path {
                segments: vec!["parameters".to_string(), "doc_title".to_string()],
            },
            omit_if_empty: true,
        });

        let merged = merge_sharded_irs(&[shard_a, shard_b]).expect("merge compatible shards");
        assert_eq!(
            merged.router.branches.len(),
            1,
            "compatible same-class branches across shards must compact into 1 branch"
        );
        let b = &merged.router.branches[0];
        assert_eq!(b.match_values, vec!["create", "download"]);
        assert!(b.time.is_some(), "compacted branch must retain non-None time");
        assert_eq!(
            b.bindings.len(),
            2,
            "compacted branch must union non-conflicting optional bindings"
        );
    }

    #[test]
    fn b10_validate_static_bounds_constant_op_to_scalar_primitives() {
        // Valid scalars: null, bool, number, string <= 256 chars
        for val in [
            Value::Null,
            Value::Bool(true),
            json!(42),
            json!(3.14),
            Value::String("a".repeat(MAX_CONSTANT_STRING_LEN)),
        ] {
            let mut ir = minimal_valid_ir();
            ir.router.branches[0].bindings.push(FieldBinding {
                target_path: "message".to_string(),
                transform: TransformOp::Constant { value: val },
                omit_if_empty: true,
            });
            assert!(
                ir.validate_static().is_ok(),
                "valid scalar constant must pass validate_static: {:?}",
                ir.validate_static()
            );
        }

        // Overlong string (> 256 chars) MUST be rejected
        let mut ir_long = minimal_valid_ir();
        ir_long.router.branches[0].bindings.push(FieldBinding {
            target_path: "message".to_string(),
            transform: TransformOp::Constant {
                value: Value::String("x".repeat(MAX_CONSTANT_STRING_LEN + 1)),
            },
            omit_if_empty: true,
        });
        let errs_long = ir_long.validate_static().unwrap_err();
        assert!(
            errs_long.iter().any(|e| e.contains("exceeds max length")),
            "expected max length error, got: {errs_long:?}"
        );

        // Nested objects and arrays MUST be rejected
        for bad in [json!({"a": {"b": 1}}), json!([1, 2, 3]), json!([])] {
            let mut ir_bad = minimal_valid_ir();
            ir_bad.router.branches[0].bindings.push(FieldBinding {
                target_path: "message".to_string(),
                transform: TransformOp::Constant { value: bad },
                omit_if_empty: true,
            });
            let errs = ir_bad.validate_static().unwrap_err();
            assert!(
                errs.iter().any(|e| e.contains("scalar primitive")),
                "expected scalar primitive rejection, got: {errs:?}"
            );
        }
    }
}
