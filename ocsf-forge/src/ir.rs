// SPDX-License-Identifier: AGPL-3.0-or-later

//! Typed Declarative Mapping IR (`OcsfParserIr`) lowered deterministically to VRL 0.38.
//! Owned by Worker 3 (`NAN-6005`).

use crate::types::{DetectedFormat, EnvelopeKind};
use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

/// Maximum allowed byte length for `DiscriminatorNormalize` delimiters.
pub const MAX_DISCRIMINATOR_DELIMITER_LEN: usize = 64;

/// Maximum number of routing branches permitted in a single [`OcsfParserIr`]
/// (matches API & VRL O(1) route-table cap).
pub const MAX_FORGE_IR_BRANCHES: usize = 256;

/// Shared linear-time regex patterns for [`DiscriminatorNormalize::UrlPath`] (reused verbatim by
/// `vrl_compiler.rs` so Rust and VRL normalization are guaranteed 100% identical).
pub(crate) const URL_SCHEME_AUTHORITY_REGEX: &str = r"(?i)^https?://[^/]+";
pub(crate) const URL_ID_SEGMENT_REGEX: &str =
    r"/(?:[0-9]+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})(/|$)";

/// Maximum allowed character/byte length for regex patterns embedded in IR.
const MAX_REGEX_PATTERN_LEN: usize = 1024;
/// Memory that one regular expression of an IR may take.
const MAX_REGEX_BYTES: usize = 1 << 20;
/// Memory that all regular expressions of one IR may take together (NAN-6314). Without a common
/// limit, 600 that each pass [`MAX_REGEX_BYTES`] take gigabytes. The largest of the 64 parsers that
/// nano synthesizes from its shipped samples takes 1 MB: `shipped_parsers_are_far_below_the_regex_budget`.
pub(crate) const MAX_IR_REGEX_BYTES: usize = 16 << 20;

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
    /// Suffix match (e.g. GCP `logName` ending with `"/nat_flows"` or `.json`).
    EndsWith {
        suffix: String,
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
            | Self::EndsWith { field_path, .. }
            | Self::RegexMatch { field_path, .. } => field_path.as_deref(),
        }
    }

    /// Evaluate this condition against a candidate string value (used by linter & synthesizer).
    pub fn matches_value(&self, candidate: &str) -> bool {
        self.matches_value_normalized(candidate, None)
    }

    /// Evaluate this condition against an already-normalized discriminator `candidate` string,
    /// normalizing un-overridden `Equals` / `EqualsAny` literals with `norm.apply_to_match_literal`
    /// identically to `vrl_compiler.rs` so Rust-side matching and compiled VRL routing never diverge
    /// and non-idempotent `AfterDelimiter` rules never double-strip already-normalized literals.
    pub fn matches_value_normalized(
        &self,
        candidate: &str,
        norm: Option<&DiscriminatorNormalize>,
    ) -> bool {
        let apply_eq = |lit: &str| -> bool {
            if self.field_path().is_none() {
                match norm {
                    Some(n) => n.apply_to_match_literal(lit) == candidate,
                    None => lit == candidate,
                }
            } else {
                lit == candidate
            }
        };
        match self {
            Self::Equals { value, .. } => apply_eq(value),
            Self::EqualsAny { values, .. } => values.iter().any(|v| apply_eq(v)),
            Self::StartsWith { prefix, .. } => candidate.starts_with(prefix.as_str()),
            Self::EndsWith { suffix, .. } => candidate.ends_with(suffix.as_str()),
            Self::RegexMatch { pattern, .. } => regex::RegexBuilder::new(pattern)
                .size_limit(1 << 20)
                .dfa_size_limit(1 << 20)
                .build()
                .is_ok_and(|re| re.is_match(candidate)),
        }
    }
}

/// O(1) discriminator value normalization applied before route-table lookup so tenant/project/
/// account/host prefixes never fragment `_disc_routes` across environments.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DiscriminatorNormalize {
    /// Take substring after delimiter (e.g., GCP `projects/<id>/logs/<log>` with delimiter `"/logs/"`).
    AfterDelimiter { delimiter: String },
    /// Extract `<service>:<resource_prefix>` from AWS ARNs (`arn:<part>:<svc>:<region>:<acct>:<res>`).
    AwsArnResource,
    /// Strip scheme/host/query from URLs, normalizing numeric/UUID path segments to `{id}`.
    UrlPath,
    /// Take last non-empty segment after delimiter (e.g. `"/"` or `":"`).
    LastSegment { delimiter: String },
}

impl DiscriminatorNormalize {
    /// Apply this normalization deterministically to a raw discriminator string.
    /// Semantics are kept 100% identical to the VRL emitted by `vrl_compiler.rs`.
    pub fn apply(&self, raw: &str) -> String {
        match self {
            Self::AfterDelimiter { delimiter } => {
                if delimiter.is_empty() {
                    return raw.to_string();
                }
                match raw.split_once(delimiter.as_str()) {
                    Some((_, rest)) if !rest.is_empty() => rest.to_string(),
                    _ => raw.to_string(),
                }
            }
            Self::AwsArnResource => {
                let parts: Vec<&str> = raw.splitn(6, ':').collect();
                if parts.len() == 6
                    && parts[0] == "arn"
                    && !parts[2].is_empty()
                    && !parts[5].is_empty()
                {
                    let svc = parts[2];
                    let res = parts[5];
                    let prefix = res.split(&['/', ':'][..]).next().unwrap_or(res);
                    if !prefix.is_empty() {
                        format!("{svc}:{prefix}")
                    } else {
                        format!("{svc}:{res}")
                    }
                } else {
                    raw.to_string()
                }
            }
            Self::UrlPath => {
                static URL_SCHEME_RE: OnceLock<regex::Regex> = OnceLock::new();
                static URL_ID_RE: OnceLock<regex::Regex> = OnceLock::new();
                let scheme_re = URL_SCHEME_RE.get_or_init(|| {
                    regex::Regex::new(URL_SCHEME_AUTHORITY_REGEX).expect("valid static URL scheme regex")
                });
                if !scheme_re.is_match(raw) && !raw.starts_with('/') {
                    return raw.to_string();
                }
                let no_frag = raw.split_once('#').map_or(raw, |(h, _)| h);
                let no_query = no_frag.split_once('?').map_or(no_frag, |(h, _)| h);
                let mut path = if scheme_re.is_match(no_query) {
                    let stripped = scheme_re.replace(no_query, "");
                    if stripped.is_empty() {
                        "/".to_string()
                    } else {
                        stripped.into_owned()
                    }
                } else {
                    no_query.to_string()
                };
                let id_re = URL_ID_RE.get_or_init(|| {
                    regex::Regex::new(URL_ID_SEGMENT_REGEX).expect("valid static URL id segment regex")
                });
                let pass1 = id_re.replace_all(&path, "/{id}$1");
                path = id_re.replace_all(&pass1, "/{id}$1").into_owned();
                path
            }
            Self::LastSegment { delimiter } => {
                if delimiter.is_empty() {
                    return raw.to_string();
                }
                let trimmed = raw.trim_end_matches(delimiter.as_str());
                if trimmed.is_empty() {
                    return raw.to_string();
                }
                // Scan left-to-right identically to VRL's `split(_dn_trim, delim)[-1]` so
                // overlapping multi-char delimiters (e.g. `"org:::login"` with `"::"`, `"a---b"`
                // with `"--"`, `"xababaY"` with `"aba"`) produce 100% identical outputs.
                let mut last = trimmed;
                for seg in trimmed.split(delimiter.as_str()) {
                    last = seg;
                }
                if !last.is_empty() {
                    last.to_string()
                } else {
                    raw.to_string()
                }
            }
        }
    }

    /// Normalize a branch match literal (from `match_values`, `Equals`, or `EqualsAny`) safely
    /// without double-stripping non-idempotent [`Self::AfterDelimiter`] keys that already hold
    /// normalized values containing the delimiter (e.g. `"auth/login"` with `delimiter = "/"`).
    ///
    /// - Idempotent variants (`AwsArnResource`, `UrlPath`, `LastSegment`) always apply `self.apply`.
    /// - `AfterDelimiter { delimiter }` strips ONLY when `lit` still carries a known unnormalized
    ///   prefix (e.g., GCP `^(?:projects|organizations|folders|billingAccounts)/[^/]+/logs/.+`
    ///   when `delimiter == "/logs/"`); otherwise preserves `lit` verbatim.
    pub fn apply_to_match_literal(&self, lit: &str) -> String {
        match self {
            Self::AwsArnResource | Self::UrlPath | Self::LastSegment { .. } => self.apply(lit),
            Self::AfterDelimiter { delimiter } => {
                if delimiter == "/logs/" {
                    static GCP_PREFIX_RE: OnceLock<regex::Regex> = OnceLock::new();
                    let re = GCP_PREFIX_RE.get_or_init(|| {
                        regex::Regex::new(
                            r"^(?:projects|organizations|folders|billingAccounts)/[^/]+/logs/.+",
                        )
                        .expect("valid static GCP logName prefix regex")
                    });
                    if re.is_match(lit) {
                        return self.apply(lit);
                    }
                }
                lit.to_string()
            }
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
    /// Optional O(1) discriminator normalizer applied before route-table lookup (e.g. GCP `/logs/`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discriminator_normalize: Option<DiscriminatorNormalize>,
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
        let found = self.problems().list;
        if found.is_empty() {
            Ok(())
        } else {
            Err(found)
        }
    }

    fn problems(&self) -> Problems {
        let mut errors = Problems::default();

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

        if let Some(norm) = &self.router.discriminator_normalize {
            validate_discriminator_normalize(norm, "router.discriminator_normalize", &mut errors);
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

        errors
    }
}

/// Extract all exact discriminator match values declared directly on `branch`
/// (`match_values` plus un-overridden `BranchMatch::Equals` / `BranchMatch::EqualsAny`).
pub(crate) fn branch_exact_discriminator_values(branch: &BranchSpec) -> Vec<String> {
    branch_exact_discriminator_values_normalized(branch, None)
}

/// Extract exact discriminator match values on `branch`, normalizing each value with `norm`
/// when present so `claimed_values` deduplication aligns with VRL `_disc_routes` keys.
pub(crate) fn branch_exact_discriminator_values_normalized(
    branch: &BranchSpec,
    norm: Option<&DiscriminatorNormalize>,
) -> Vec<String> {
    let mut vals = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push_val = |raw: &str| {
        if raw.is_empty() {
            return;
        }
        let eff = match norm {
            Some(n) => n.apply_to_match_literal(raw),
            None => raw.to_string(),
        };
        if !eff.is_empty() && seen.insert(eff.clone()) {
            vals.push(eff);
        }
    };
    for v in &branch.match_values {
        push_val(v);
    }
    for cond in &branch.match_conditions {
        if cond.field_path().is_some() {
            continue;
        }
        match cond {
            BranchMatch::Equals { value, .. } => push_val(value),
            BranchMatch::EqualsAny { values, .. } => {
                for v in values {
                    push_val(v);
                }
            }
            BranchMatch::StartsWith { .. }
            | BranchMatch::EndsWith { .. }
            | BranchMatch::RegexMatch { .. } => {}
        }
    }
    vals
}

/// Whether `branch` uses ONLY exact discriminator matching (no `field_path` overrides, no
/// `StartsWith`, and no `RegexMatch`) so multiple branches with identical bodies can be compacted.
pub(crate) fn is_pure_exact_discriminator_branch(branch: &BranchSpec) -> bool {
    branch.has_match_criteria()
        && branch.match_conditions.iter().all(|c| {
            c.field_path().is_none()
                && matches!(c, BranchMatch::Equals { .. } | BranchMatch::EqualsAny { .. })
        })
}

/// Strip any exact discriminator values already present in `claimed` from `branch`.
/// Returns `true` if `branch` still has at least one remaining match criterion.
pub(crate) fn strip_claimed_discriminator_values(
    branch: &mut BranchSpec,
    claimed: &BTreeSet<String>,
    norm: Option<&DiscriminatorNormalize>,
) -> bool {
    if claimed.is_empty() {
        return branch.has_match_criteria();
    }
    let is_claimed = |raw: &str| -> bool {
        match norm {
            Some(n) => claimed.contains(&n.apply_to_match_literal(raw)),
            None => claimed.contains(raw),
        }
    };
    branch.match_values.retain(|v| !is_claimed(v));

    let mut kept_conditions = Vec::with_capacity(branch.match_conditions.len());
    for cond in branch.match_conditions.drain(..) {
        if cond.field_path().is_some() {
            kept_conditions.push(cond);
            continue;
        }
        match cond {
            BranchMatch::Equals { value, field_path } => {
                if !is_claimed(&value) {
                    kept_conditions.push(BranchMatch::Equals { value, field_path });
                }
            }
            BranchMatch::EqualsAny {
                mut values,
                field_path,
            } => {
                values.retain(|v| !is_claimed(v));
                if values.len() == 1 {
                    kept_conditions.push(BranchMatch::Equals {
                        value: values.remove(0),
                        field_path,
                    });
                } else if !values.is_empty() {
                    kept_conditions.push(BranchMatch::EqualsAny { values, field_path });
                }
            }
            BranchMatch::StartsWith { .. }
            | BranchMatch::EndsWith { .. }
            | BranchMatch::RegexMatch { .. } => {
                if !claimed.iter().any(|v| cond.matches_value_normalized(v, norm)) {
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

pub(crate) fn ensure_unique_branch_name(name: &mut String, used_names: &mut BTreeSet<String>, fallback_idx: usize) {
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
    let discriminator_normalize = shards
        .iter()
        .find_map(|s| s.router.discriminator_normalize.clone());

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

            if !strip_claimed_discriminator_values(
                &mut branch,
                &claimed_values,
                discriminator_normalize.as_ref(),
            ) {
                continue;
            }
            for v in branch_exact_discriminator_values_normalized(
                &branch,
                discriminator_normalize.as_ref(),
            ) {
                claimed_values.insert(v);
            }

            if let Some(existing) = explicit_branches
                .iter_mut()
                .find(|eb| can_compact_explicit_branches(eb, &branch))
            {
                let mut merged_vals = branch_exact_discriminator_values_normalized(
                    existing,
                    discriminator_normalize.as_ref(),
                );
                merged_vals.extend(branch_exact_discriminator_values_normalized(
                    &branch,
                    discriminator_normalize.as_ref(),
                ));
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
            discriminator_normalize,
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

    let effective_norm: Option<DiscriminatorNormalize> = if merged.router.discriminator_path.is_none() {
        delta_ir.router.discriminator_normalize.clone()
    } else {
        merged.router.discriminator_normalize.clone()
    };

    // Partition prior branches into existing explicit rules (untouched!) and fallback/default rules.
    let mut prior_explicit: Vec<BranchSpec> = Vec::new();
    let mut prior_defaults: Vec<BranchSpec> = Vec::new();
    let mut claimed_values: BTreeSet<String> = BTreeSet::new();
    let mut used_names: BTreeSet<String> = BTreeSet::new();

    for branch in merged.router.branches.drain(..) {
        used_names.insert(branch.name.clone());
        if branch.has_match_criteria() {
            for v in branch_exact_discriminator_values_normalized(&branch, effective_norm.as_ref()) {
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

        // Also strip values matched by any existing v1 StartsWith/EndsWith/RegexMatch condition.
        let v1_pred_matches = |val: &str| -> bool {
            let eff = effective_norm.as_ref().map(|n| n.apply_to_match_literal(val));
            let cand = eff.as_deref().unwrap_or(val);
            prior_explicit.iter().any(|pb| {
                pb.match_conditions
                    .iter()
                    .filter(|c| c.field_path().is_none())
                    .any(|c| c.matches_value_normalized(cand, effective_norm.as_ref()))
            })
        };
        delta_branch.match_values.retain(|v| {
            let eff = effective_norm.as_ref().map(|n| n.apply_to_match_literal(v));
            let key = eff.as_deref().unwrap_or(v.as_str());
            !claimed_values.contains(key) && !v1_pred_matches(v)
        });

        if !strip_claimed_discriminator_values(
            &mut delta_branch,
            &claimed_values,
            effective_norm.as_ref(),
        ) {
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

        if prior_explicit.len() + prior_defaults.len() >= MAX_FORGE_IR_BRANCHES {
            tracing::warn!(
                max_branches = MAX_FORGE_IR_BRANCHES,
                dropped_branch = %delta_branch.name,
                "delta merge reached MAX_FORGE_IR_BRANCHES cap; skipping additional delta branch"
            );
            break;
        }

        for v in branch_exact_discriminator_values_normalized(&delta_branch, effective_norm.as_ref())
        {
            claimed_values.insert(v);
        }

        let idx = prior_explicit.len();
        ensure_unique_branch_name(&mut delta_branch.name, &mut used_names, idx);
        prior_explicit.push(delta_branch);
    }

    // Reassemble: untouched v1 explicit rules -> new delta explicit rules -> v1 fallback last.
    prior_explicit.extend(prior_defaults);
    merged.router.branches = prior_explicit;

    // Only adopt `delta_ir`'s discriminator_path/normalizer when `prior_ir` had no discriminator
    // yet; never mutate an existing v1 router's normalization semantics.
    if merged.router.discriminator_path.is_none() {
        merged.router.discriminator_path = delta_ir.router.discriminator_path.clone();
        merged.router.discriminator_normalize = delta_ir.router.discriminator_normalize.clone();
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

/// Summary telemetry emitted by [`merge_additive_ir_with_summary`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdditiveMergeSummary {
    pub branches_before: usize,
    pub branches_after: usize,
    pub branches_added: usize,
    pub branches_updated: usize,
    pub fields_added: usize,
}

/// Coalesce two [`TransformOp`] trees when a source field moved/renamed across schema versions
/// (`new_op` first, `old_op` fallback) so BOTH historical v1 golden samples and newly drifted v2
/// events evaluate cleanly while silent critical-field swaps remain observable on goldens.
pub fn coalesce_transform_ops(new_op: &TransformOp, old_op: &TransformOp) -> Option<TransformOp> {
    if new_op == old_op {
        return Some(new_op.clone());
    }
    let is_path_or_coalesce = |op: &TransformOp| {
        matches!(op, TransformOp::Path { .. } | TransformOp::Coalesce { .. })
    };
    match (new_op, old_op) {
        (TransformOp::Path { segments: a }, TransformOp::Path { segments: b }) => {
            Some(TransformOp::Coalesce {
                paths: vec![a.clone(), b.clone()],
            })
        }
        (TransformOp::Coalesce { paths: a }, TransformOp::Path { segments: b }) => {
            let mut merged = a.clone();
            if !merged.contains(b) {
                merged.push(b.clone());
            }
            Some(TransformOp::Coalesce { paths: merged })
        }
        (TransformOp::Path { segments: a }, TransformOp::Coalesce { paths: b }) => {
            let mut merged = vec![a.clone()];
            for p in b {
                if !merged.contains(p) {
                    merged.push(p.clone());
                }
            }
            Some(TransformOp::Coalesce { paths: merged })
        }
        (TransformOp::Coalesce { paths: a }, TransformOp::Coalesce { paths: b }) => {
            let mut merged = a.clone();
            for p in b {
                if !merged.contains(p) {
                    merged.push(p.clone());
                }
            }
            Some(TransformOp::Coalesce { paths: merged })
        }
        (TransformOp::IpGuard { input: a }, TransformOp::IpGuard { input: b }) => {
            coalesce_transform_ops(a, b).map(|inner| TransformOp::IpGuard {
                input: Box::new(inner),
            })
        }
        (a, TransformOp::IpGuard { input: b }) if is_path_or_coalesce(a) => {
            coalesce_transform_ops(a, b).map(|inner| TransformOp::IpGuard {
                input: Box::new(inner),
            })
        }
        (TransformOp::IpGuard { input: a }, b) if is_path_or_coalesce(b) => {
            coalesce_transform_ops(a, b).map(|inner| TransformOp::IpGuard {
                input: Box::new(inner),
            })
        }
        (TransformOp::HostnameGuard { input: a }, TransformOp::HostnameGuard { input: b }) => {
            coalesce_transform_ops(a, b).map(|inner| TransformOp::HostnameGuard {
                input: Box::new(inner),
            })
        }
        (a, TransformOp::HostnameGuard { input: b }) if is_path_or_coalesce(a) => {
            coalesce_transform_ops(a, b).map(|inner| TransformOp::HostnameGuard {
                input: Box::new(inner),
            })
        }
        (TransformOp::HostnameGuard { input: a }, b) if is_path_or_coalesce(b) => {
            coalesce_transform_ops(a, b).map(|inner| TransformOp::HostnameGuard {
                input: Box::new(inner),
            })
        }
        (TransformOp::ToInt { input: a }, TransformOp::ToInt { input: b }) => {
            coalesce_transform_ops(a, b).map(|inner| TransformOp::ToInt {
                input: Box::new(inner),
            })
        }
        (a, TransformOp::ToInt { input: b }) if is_path_or_coalesce(a) => {
            coalesce_transform_ops(a, b).map(|inner| TransformOp::ToInt {
                input: Box::new(inner),
            })
        }
        (TransformOp::ToInt { input: a }, b) if is_path_or_coalesce(b) => {
            coalesce_transform_ops(a, b).map(|inner| TransformOp::ToInt {
                input: Box::new(inner),
            })
        }
        (TransformOp::ToFloat { input: a }, TransformOp::ToFloat { input: b }) => {
            coalesce_transform_ops(a, b).map(|inner| TransformOp::ToFloat {
                input: Box::new(inner),
            })
        }
        (a, TransformOp::ToFloat { input: b }) if is_path_or_coalesce(a) => {
            coalesce_transform_ops(a, b).map(|inner| TransformOp::ToFloat {
                input: Box::new(inner),
            })
        }
        (TransformOp::ToFloat { input: a }, b) if is_path_or_coalesce(b) => {
            coalesce_transform_ops(a, b).map(|inner| TransformOp::ToFloat {
                input: Box::new(inner),
            })
        }
        (TransformOp::ToBool { input: a }, TransformOp::ToBool { input: b }) => {
            coalesce_transform_ops(a, b).map(|inner| TransformOp::ToBool {
                input: Box::new(inner),
            })
        }
        (a, TransformOp::ToBool { input: b }) if is_path_or_coalesce(a) => {
            coalesce_transform_ops(a, b).map(|inner| TransformOp::ToBool {
                input: Box::new(inner),
            })
        }
        (TransformOp::ToBool { input: a }, b) if is_path_or_coalesce(b) => {
            coalesce_transform_ops(a, b).map(|inner| TransformOp::ToBool {
                input: Box::new(inner),
            })
        }
        (TransformOp::ToString { input: a }, TransformOp::ToString { input: b }) => {
            coalesce_transform_ops(a, b).map(|inner| TransformOp::ToString {
                input: Box::new(inner),
            })
        }
        (a, TransformOp::ToString { input: b }) if is_path_or_coalesce(a) => {
            coalesce_transform_ops(a, b).map(|inner| TransformOp::ToString {
                input: Box::new(inner),
            })
        }
        (TransformOp::ToString { input: a }, b) if is_path_or_coalesce(b) => {
            coalesce_transform_ops(a, b).map(|inner| TransformOp::ToString {
                input: Box::new(inner),
            })
        }
        (TransformOp::Lowercase { input: a }, TransformOp::Lowercase { input: b }) => {
            coalesce_transform_ops(a, b).map(|inner| TransformOp::Lowercase {
                input: Box::new(inner),
            })
        }
        (a, TransformOp::Lowercase { input: b }) if is_path_or_coalesce(a) => {
            coalesce_transform_ops(a, b).map(|inner| TransformOp::Lowercase {
                input: Box::new(inner),
            })
        }
        (TransformOp::Lowercase { input: a }, b) if is_path_or_coalesce(b) => {
            coalesce_transform_ops(a, b).map(|inner| TransformOp::Lowercase {
                input: Box::new(inner),
            })
        }
        (TransformOp::Uppercase { input: a }, TransformOp::Uppercase { input: b }) => {
            coalesce_transform_ops(a, b).map(|inner| TransformOp::Uppercase {
                input: Box::new(inner),
            })
        }
        (a, TransformOp::Uppercase { input: b }) if is_path_or_coalesce(a) => {
            coalesce_transform_ops(a, b).map(|inner| TransformOp::Uppercase {
                input: Box::new(inner),
            })
        }
        (TransformOp::Uppercase { input: a }, b) if is_path_or_coalesce(b) => {
            coalesce_transform_ops(a, b).map(|inner| TransformOp::Uppercase {
                input: Box::new(inner),
            })
        }
        (TransformOp::Basename { input: a }, TransformOp::Basename { input: b }) => {
            coalesce_transform_ops(a, b).map(|inner| TransformOp::Basename {
                input: Box::new(inner),
            })
        }
        (TransformOp::WrapArray { input: a }, TransformOp::WrapArray { input: b }) => {
            coalesce_transform_ops(a, b).map(|inner| TransformOp::WrapArray {
                input: Box::new(inner),
            })
        }
        (
            TransformOp::SplitHostPort { input: a, part: pa },
            TransformOp::SplitHostPort { input: b, part: pb },
        ) if pa == pb => coalesce_transform_ops(a, b).map(|inner| TransformOp::SplitHostPort {
            input: Box::new(inner),
            part: pa.clone(),
        }),
        (
            TransformOp::SplitIndex {
                input: a,
                delim: da,
                index: ia,
            },
            TransformOp::SplitIndex {
                input: b,
                delim: db,
                index: ib,
            },
        ) if da == db && ia == ib => {
            coalesce_transform_ops(a, b).map(|inner| TransformOp::SplitIndex {
                input: Box::new(inner),
                delim: da.clone(),
                index: *ia,
            })
        }
        (
            TransformOp::KvHashExtract { input: a, algo: aa },
            TransformOp::KvHashExtract { input: b, algo: ab },
        ) if aa == ab => coalesce_transform_ops(a, b).map(|inner| TransformOp::KvHashExtract {
            input: Box::new(inner),
            algo: aa.clone(),
        }),
        (
            TransformOp::HashEntryArray { input: a, algo: aa },
            TransformOp::HashEntryArray { input: b, algo: ab },
        ) if aa == ab => coalesce_transform_ops(a, b).map(|inner| TransformOp::HashEntryArray {
            input: Box::new(inner),
            algo: aa.clone(),
        }),
        (
            TransformOp::ParseTimestamp {
                input: a,
                format_hint: ha,
            },
            TransformOp::ParseTimestamp {
                input: b,
                format_hint: hb,
            },
        ) => coalesce_transform_ops(a, b).map(|inner| TransformOp::ParseTimestamp {
            input: Box::new(inner),
            format_hint: ha.clone().or_else(|| hb.clone()),
        }),
        (
            TransformOp::EnumMap {
                input: a,
                table: ta,
                default: da,
            },
            TransformOp::EnumMap {
                input: b,
                table: tb,
                default: db,
            },
        ) => {
            let value_type_tag = |v: &Value| -> u8 {
                match v {
                    Value::Null => 0,
                    Value::Bool(_) => 1,
                    Value::Number(_) => 2,
                    Value::String(_) => 3,
                    Value::Array(_) => 4,
                    Value::Object(_) => 5,
                }
            };
            let prior_tag = tb
                .values()
                .chain(std::iter::once(db))
                .find(|v| !v.is_null())
                .map(value_type_tag);
            let cand_compatible = match prior_tag {
                Some(pt) => ta
                    .values()
                    .chain(std::iter::once(da))
                    .filter(|v| !v.is_null())
                    .all(|v| value_type_tag(v) == pt),
                None => true,
            };
            if !cand_compatible {
                return None;
            }
            coalesce_transform_ops(a, b).map(|inner| {
                // Preserve prior entries on conflict (`or_insert_with`) and preserve prior default
                // so historical v1 rows never silently change enum output.
                let mut merged_table = tb.clone();
                for (k, v) in ta {
                    merged_table.entry(k.clone()).or_insert_with(|| v.clone());
                }
                let merged_default = if !db.is_null() { db.clone() } else { da.clone() };
                TransformOp::EnumMap {
                    input: Box::new(inner),
                    table: merged_table,
                    default: merged_default,
                }
            })
        }
        _ => None,
    }
}

/// Additively merge `cand_branch` onto `base_branch` in place:
/// - Every existing `target_path` in `base_branch.bindings` is preserved (coalescing
///   `[new_path, old_path]` via [`coalesce_transform_ops`] when source paths changed so BOTH v1
///   goldens and v2 drifted events succeed).
/// - Every new `target_path` in `cand_branch.bindings` absent from `base_branch.bindings` is
///   appended.
/// - Unions `explicit_profiles`, `status` success/failure values, `activity` mapped cases,
///   `time`, and `severity_source` without dropping prior behavior.
///
/// Returns the number of newly added distinct `target_path` bindings.
pub fn merge_branch_bindings_coalesce(
    base_branch: &mut BranchSpec,
    cand_branch: &BranchSpec,
) -> usize {
    let mut fields_added = 0usize;

    for cand_bind in &cand_branch.bindings {
        let existing = base_branch
            .bindings
            .iter()
            .position(|b| b.target_path == cand_bind.target_path);
        match existing {
            None => {
                base_branch.bindings.push(cand_bind.clone());
                fields_added += 1;
            }
            Some(idx) if base_branch.bindings[idx].transform != cand_bind.transform => {
                if let Some(coalesced) = coalesce_transform_ops(
                    &cand_bind.transform,
                    &base_branch.bindings[idx].transform,
                ) {
                    base_branch.bindings[idx].transform = coalesced;
                }
                // Never blindly replace a prior `TransformOp::Constant` with a non-Constant
                // transform (Fable R1 P2-1): historical v1 rows lacking the candidate's new field
                // would regress to null/absent. Preserve the verified prior transform.
            }
            Some(_) => {}
        }
    }

    match (&mut base_branch.activity, &cand_branch.activity) {
        (
            ActivityRule::Mapped {
                source: old_src,
                cases: old_cases,
                ..
            },
            ActivityRule::Mapped {
                source: new_src,
                cases: new_cases,
                ..
            },
        ) => {
            if let Some(coalesced) = coalesce_transform_ops(new_src, old_src) {
                *old_src = coalesced;
            }
            for (k, v) in new_cases {
                old_cases.entry(k.clone()).or_insert_with(|| v.clone());
            }
        }
        (ActivityRule::Constant { activity_id: 0, .. }, ActivityRule::Mapped { .. }) => {
            base_branch.activity = cand_branch.activity.clone();
        }
        (
            ActivityRule::Constant { activity_id: 0, .. },
            ActivityRule::Constant { activity_id, .. },
        ) if *activity_id != 0 => {
            base_branch.activity = cand_branch.activity.clone();
        }
        _ => {}
    }

    match (&mut base_branch.time, &cand_branch.time) {
        (None, Some(new_t)) => base_branch.time = Some(new_t.clone()),
        (Some(old_t), Some(new_t)) if old_t != new_t => {
            if let Some(coalesced) = coalesce_transform_ops(new_t, old_t) {
                *old_t = coalesced;
            }
        }
        _ => {}
    }

    match (&mut base_branch.status, &cand_branch.status) {
        (None, Some(new_s)) => base_branch.status = Some(new_s.clone()),
        (Some(old_s), Some(new_s)) => {
            if let Some(coalesced) = coalesce_transform_ops(&new_s.source, &old_s.source) {
                old_s.source = coalesced;
            }
            if new_s.emit_disposition {
                old_s.emit_disposition = true;
            }
            for v in &new_s.failure_values {
                if !old_s.failure_values.contains(v) {
                    old_s.failure_values.push(v.clone());
                }
            }
            for v in &new_s.success_values {
                if !old_s.success_values.contains(v) {
                    old_s.success_values.push(v.clone());
                }
            }
        }
        _ => {}
    }

    match (&mut base_branch.severity_source, &cand_branch.severity_source) {
        (None, Some(new_sev)) => base_branch.severity_source = Some(new_sev.clone()),
        (Some(old_sev), Some(new_sev)) if old_sev != new_sev => {
            if let Some(coalesced) = coalesce_transform_ops(new_sev, old_sev) {
                *old_sev = coalesced;
            }
        }
        _ => {}
    }

    for prof in &cand_branch.explicit_profiles {
        let trimmed = prof.trim();
        if !trimmed.is_empty() && !base_branch.explicit_profiles.iter().any(|p| p == trimmed) {
            base_branch.explicit_profiles.push(trimmed.to_string());
        }
    }

    fields_added
}

fn extract_json_scalar_for_ir(val: &Value, path: &[String]) -> Option<String> {
    let mut cur = val;
    for seg in path {
        cur = match cur {
            Value::Object(map) => map.get(seg)?,
            Value::Array(arr) => {
                let idx = seg.parse::<usize>().ok()?;
                arr.get(idx)?
            }
            _ => return None,
        };
    }
    match cur {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(if *b { "true" } else { "false" }.to_string()),
        _ => None,
    }
}

fn extract_discriminator_values_from_goldens(
    goldens: &[GoldenSample],
    disc_path: &[String],
    norm: Option<&DiscriminatorNormalize>,
    format: &DetectedFormat,
) -> Vec<String> {
    if goldens.is_empty() || disc_path.is_empty() {
        return Vec::new();
    }
    let raw_lines: Vec<String> = goldens.iter().map(|g| g.raw.clone()).collect();
    let parsed_objs = crate::profiler::extract_parsed_objects_for_samples(&raw_lines, Some(format));
    let (_, unwrapped) = crate::profiler::unwrap_envelopes(&raw_lines);
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let joined = disc_path.join(".");

    for (idx, unw) in unwrapped.iter().enumerate() {
        let raw_val = parsed_objs
            .get(&idx)
            .and_then(|obj| {
                let v = Value::Object(obj.clone());
                extract_json_scalar_for_ir(&v, disc_path)
                    .or_else(|| obj.get(&joined).and_then(|x| extract_json_scalar_for_ir(x, &[])))
            })
            .or_else(|| {
                let trimmed = unw.trim();
                if trimmed.starts_with('{') {
                    let v = serde_json::from_str::<Value>(trimmed).ok()?;
                    extract_json_scalar_for_ir(&v, disc_path).or_else(|| {
                        v.as_object()
                            .and_then(|m| m.get(&joined))
                            .and_then(|x| extract_json_scalar_for_ir(x, &[]))
                    })
                } else {
                    None
                }
            });
        if let Some(raw) = raw_val {
            let eff = match norm {
                Some(n) => n.apply(&raw),
                None => raw,
            };
            if !eff.is_empty() && seen.insert(eff.clone()) {
                out.push(eff);
            }
        }
    }
    out
}

pub(crate) fn normalize_branch_match_literals(
    branch: &mut BranchSpec,
    norm: Option<&DiscriminatorNormalize>,
) {
    if let Some(n) = norm {
        for v in &mut branch.match_values {
            *v = n.apply_to_match_literal(v);
        }
        for cond in &mut branch.match_conditions {
            if cond.field_path().is_some() {
                continue;
            }
            match cond {
                BranchMatch::Equals { value, .. } => {
                    *value = n.apply_to_match_literal(value);
                }
                BranchMatch::EqualsAny { values, .. } => {
                    for v in values.iter_mut() {
                        *v = n.apply_to_match_literal(v);
                    }
                }
                _ => {}
            }
        }
    }
    normalize_branch_internals(branch);
}

fn branch_overlaps_for_additive_merge(
    prior_b: &BranchSpec,
    cand_b: &BranchSpec,
    norm: Option<&DiscriminatorNormalize>,
    candidate_disc_compatible: bool,
) -> bool {
    if prior_b.class_uid != cand_b.class_uid && !(prior_b.class_uid == 0 && cand_b.class_uid > 0) {
        return false;
    }
    if !prior_b.has_match_criteria() && !cand_b.has_match_criteria() {
        return true;
    }
    if !prior_b.has_match_criteria() || !cand_b.has_match_criteria() {
        return false;
    }

    let prior_has_field_override = prior_b
        .match_conditions
        .iter()
        .any(|c| c.field_path().is_some());
    let cand_has_field_override = cand_b
        .match_conditions
        .iter()
        .any(|c| c.field_path().is_some());

    let prior_vals: BTreeSet<String> =
        branch_exact_discriminator_values_normalized(prior_b, norm)
            .into_iter()
            .collect();
    let cand_vals: BTreeSet<String> =
        branch_exact_discriminator_values_normalized(cand_b, norm)
            .into_iter()
            .collect();

    // Never merge branches with incompatible routing kinds (e.g. `field_path: Some(...)` override
    // vs un-overridden `match_values` or mismatched overrides) merely because their names collide
    // (Fable R1 P1-5).
    if prior_has_field_override || cand_has_field_override {
        return prior_has_field_override
            && cand_has_field_override
            && !prior_b.match_conditions.is_empty()
            && prior_b.match_conditions == cand_b.match_conditions
            && prior_vals == cand_vals;
    }

    if !candidate_disc_compatible {
        return false;
    }

    if !prior_vals.is_empty() && !cand_vals.is_empty() {
        return !prior_vals.is_disjoint(&cand_vals);
    }

    // Predicate-prior <-> exact-candidate overlap: when prior branch uses an un-overridden
    // predicate (`StartsWith`/`EndsWith`/`RegexMatch`) and candidate emits an exact value
    // satisfied by that predicate (same `class_uid`), merge candidate's new bindings onto prior
    // instead of letting step 3 strip and drop them (Fable R1 P1-5).
    if !cand_vals.is_empty() {
        let matched_by_prior_pred = cand_vals.iter().any(|cv| {
            prior_b
                .match_conditions
                .iter()
                .filter(|c| c.field_path().is_none())
                .any(|c| c.matches_value_normalized(cv, norm))
        });
        if matched_by_prior_pred {
            return true;
        }
    }

    // Symmetric case: candidate uses an un-overridden predicate matching prior's exact values.
    if !prior_vals.is_empty() {
        let matched_by_cand_pred = prior_vals.iter().any(|pv| {
            cand_b
                .match_conditions
                .iter()
                .filter(|c| c.field_path().is_none())
                .any(|c| c.matches_value_normalized(pv, norm))
        });
        if matched_by_cand_pred {
            return true;
        }
    }

    !prior_b.match_conditions.is_empty() && prior_b.match_conditions == cand_b.match_conditions
}

/// Guaranteed-by-construction deterministic additive IR merger (`NAN-6206`):
///
/// Merges `candidate_ir` onto verified `prior_ir` so it is mathematically impossible for any
/// synthesis or drift-repair candidate (offline OR LLM, even under prompt truncation) to drop
/// prior working branches or regress prior field bindings:
/// - Handles single-branch v1 -> multi-branch v2 upgrade cleanly (anchoring v1 to discriminator
///   values extracted from `prior_ir.golden_samples` when disjoint, or preserving v1 as the
///   trailing default fallback branch).
/// - Preserves `prior_ir.router.discriminator_normalize` whenever `prior_ir` already has a
///   `discriminator_path`, honoring [`DiscriminatorNormalize::apply_to_match_literal`].
/// - Preserves ALL existing `prior_ir` branches: matching branches additively merge bindings via
///   [`merge_branch_bindings_coalesce`], unioning `explicit_profiles`, `status` values, and
///   unclaimed `match_values`; omitted prior branches are kept verbatim.
/// - Appends unseen `candidate_ir` explicit branches BEFORE trailing default branches (capped at
///   [`MAX_FORGE_IR_BRANCHES`]).
/// - Unions `framing.regex_templates` and `golden_samples`, runs `normalize_weak_model_transforms`,
///   and statically validates the merged IR.
pub fn merge_additive_ir_with_summary(
    prior_ir: &OcsfParserIr,
    candidate_ir: &OcsfParserIr,
) -> Result<(OcsfParserIr, AdditiveMergeSummary)> {
    let mut merged = prior_ir.clone();
    let branches_before = prior_ir.router.branches.len();

    // Preserve verified prior identity unless empty / placeholder.
    let fill_if_empty = |dst: &mut String, src: &str| {
        if (dst.trim().is_empty() || dst.trim().eq_ignore_ascii_case("unknown"))
            && !src.trim().is_empty()
        {
            *dst = src.to_string();
        }
    };
    fill_if_empty(&mut merged.parser_name, &candidate_ir.parser_name);
    fill_if_empty(&mut merged.source_type, &candidate_ir.source_type);
    fill_if_empty(&mut merged.vendor_name, &candidate_ir.vendor_name);
    fill_if_empty(&mut merged.product_name, &candidate_ir.product_name);
    fill_if_empty(&mut merged.ocsf_version, &candidate_ir.ocsf_version);

    // Determine effective discriminator & normalizer (NEVER mutate an existing v1 router's
    // discriminator_path or discriminator_normalize!).
    let upgraded_from_single = prior_ir.router.discriminator_path.is_none()
        && candidate_ir.router.discriminator_path.is_some();
    let effective_disc_path = if upgraded_from_single {
        candidate_ir.router.discriminator_path.clone()
    } else {
        prior_ir.router.discriminator_path.clone()
    };
    let effective_norm = if upgraded_from_single {
        candidate_ir.router.discriminator_normalize.clone()
    } else {
        prior_ir.router.discriminator_normalize.clone()
    };

    let cand_norm_compatible = match (&effective_norm, &candidate_ir.router.discriminator_normalize)
    {
        (eff, cand) if eff == cand => true,
        // Candidate omitted normalizer (raw literals) while prior defines one: `apply_to_match_literal`
        // can deterministically transform candidate's raw literals into prior's normalized domain.
        (Some(_), None) => true,
        // Prior has no normalizer while candidate uses one, or two distinct normalizers:
        // candidate literals live in a different domain and must not be merged onto prior's router
        // (Fable R1 P2-2).
        (None, Some(_)) | (Some(_), Some(_)) => false,
        (None, None) => true,
    };

    let candidate_disc_compatible =
        match (&effective_disc_path, &candidate_ir.router.discriminator_path) {
            (Some(eff), Some(cand)) => eff == cand && cand_norm_compatible,
            (None, None) => true,
            // Candidate omitted discriminator_path (e.g. single-branch draft) — only match by default
            // unless candidate branch carries explicit field_path overrides.
            (Some(_), None) | (None, Some(_)) => false,
        };

    // Partition prior branches into explicit branches and trailing default branches.
    let mut prior_explicit: Vec<BranchSpec> = Vec::new();
    let mut prior_defaults: Vec<BranchSpec> = Vec::new();
    for branch in merged.router.branches.drain(..) {
        if branch.has_match_criteria() {
            prior_explicit.push(branch);
        } else {
            prior_defaults.push(branch);
        }
    }

    // Single-branch v1 -> multi-branch v2 upgrade: anchor v1's unconditional branch to
    // discriminator values extracted from `prior_ir.golden_samples` when available, otherwise
    // keep v1's branch as the trailing default branch (`!has_match_criteria()`).
    if upgraded_from_single && prior_explicit.is_empty() && prior_defaults.len() == 1 {
        if let Some(ref disc_path) = effective_disc_path {
            let extracted_vals = extract_discriminator_values_from_goldens(
                &prior_ir.golden_samples,
                disc_path,
                effective_norm.as_ref(),
                &prior_ir.framing.format,
            );
            if !extracted_vals.is_empty() {
                let mut anchored = prior_defaults.remove(0);
                anchored.match_values = extracted_vals.clone();
                if extracted_vals.len() >= 2 {
                    anchored.match_conditions = vec![BranchMatch::EqualsAny {
                        values: extracted_vals,
                        field_path: None,
                    }];
                } else {
                    anchored.match_conditions.clear();
                }
                prior_explicit.push(anchored);
            }
        }
    }

    let mut claimed_values: BTreeSet<String> = BTreeSet::new();
    let mut used_names: BTreeSet<String> = BTreeSet::new();
    for b in &prior_explicit {
        used_names.insert(b.name.clone());
        for v in branch_exact_discriminator_values_normalized(b, effective_norm.as_ref()) {
            claimed_values.insert(v);
        }
    }
    for b in &prior_defaults {
        used_names.insert(b.name.clone());
    }

    let mut fields_added = 0usize;
    let mut branches_updated = 0usize;
    let mut matched_cand_indices: BTreeSet<usize> = BTreeSet::new();

    // 1. Additively merge matching candidate branches into existing prior explicit branches.
    let prior_explicit_len = prior_explicit.len();
    for prior_idx in 0..prior_explicit_len {
        let before_snapshot = prior_explicit[prior_idx].clone();
        let mut branch_fields_added = 0usize;

        for (cand_idx, cand) in candidate_ir.router.branches.iter().enumerate() {
            if !branch_overlaps_for_additive_merge(
                &prior_explicit[prior_idx],
                cand,
                effective_norm.as_ref(),
                candidate_disc_compatible,
            ) {
                continue;
            }
            if prior_explicit[prior_idx].class_uid == 0 && cand.class_uid > 0 {
                // NAN-6222: Upgrading an existing Base Event (class_uid = 0) branch to a concrete
                // OCSF class is strictly an improvement; promote its class & rule metadata before
                // merging field bindings.
                let pb = &mut prior_explicit[prior_idx];
                pb.class_uid = cand.class_uid;
                pb.class_name = cand.class_name.clone();
                pb.category_uid = cand.category_uid;
                pb.category_name = cand.category_name.clone();
                pb.activity = cand.activity.clone();
                if cand.time.is_some() {
                    pb.time = cand.time.clone();
                }
                if cand.status.is_some() {
                    pb.status = cand.status.clone();
                }
                if cand.severity_source.is_some() {
                    pb.severity_source = cand.severity_source.clone();
                }
                for prof in &cand.explicit_profiles {
                    if !pb.explicit_profiles.contains(prof) {
                        pb.explicit_profiles.push(prof.clone());
                    }
                }
            }
            branch_fields_added +=
                merge_branch_bindings_coalesce(&mut prior_explicit[prior_idx], cand);

            // Union any NEW unclaimed exact discriminator values from `cand` onto pure-exact
            // prior branches without ever stealing discriminator values claimed by another prior
            // branch or broadening predicate/field-override rules.
            let is_pure_prior = is_pure_exact_discriminator_branch(&prior_explicit[prior_idx]);
            if candidate_disc_compatible && is_pure_prior {
                matched_cand_indices.insert(cand_idx);
                let cand_vals =
                    branch_exact_discriminator_values_normalized(cand, effective_norm.as_ref());
                let mut added_any_val = false;
                for val in cand_vals {
                    if claimed_values.contains(&val) {
                        continue;
                    }
                    let matched_by_other_prior_pred =
                        prior_explicit.iter().enumerate().any(|(other_idx, pb)| {
                            other_idx != prior_idx
                                && pb
                                    .match_conditions
                                    .iter()
                                    .filter(|c| c.field_path().is_none())
                                    .any(|c| {
                                        c.matches_value_normalized(&val, effective_norm.as_ref())
                                    })
                        });
                    if matched_by_other_prior_pred {
                        continue;
                    }
                    prior_explicit[prior_idx].match_values.push(val.clone());
                    claimed_values.insert(val);
                    added_any_val = true;
                }
                if added_any_val {
                    normalize_branch_match_literals(
                        &mut prior_explicit[prior_idx],
                        effective_norm.as_ref(),
                    );
                }
            } else {
                // On predicate / field-override prior branches, only mark `cand_idx` fully
                // consumed if every exact value on `cand` is already covered by `prior_explicit[prior_idx]`.
                // Any leftover unseen values on `cand` will proceed to step 3 (after stripping
                // predicate-matched values) so unseen event types are never silently dropped.
                let cand_vals =
                    branch_exact_discriminator_values_normalized(cand, effective_norm.as_ref());
                let all_covered = cand_vals.is_empty()
                    || cand_vals.iter().all(|cv| {
                        claimed_values.contains(cv)
                            || prior_explicit[prior_idx]
                                .match_conditions
                                .iter()
                                .filter(|c| c.field_path().is_none())
                                .any(|c| c.matches_value_normalized(cv, effective_norm.as_ref()))
                    });
                if all_covered {
                    matched_cand_indices.insert(cand_idx);
                }
            }
        }

        fields_added += branch_fields_added;
        if prior_explicit[prior_idx] != before_snapshot {
            branches_updated += 1;
        }
    }

    // 2. Additively merge matching candidate default branches into existing prior default branches.
    for prior_def in &mut prior_defaults {
        let before_snapshot = prior_def.clone();
        for (cand_idx, cand) in candidate_ir.router.branches.iter().enumerate() {
            if matched_cand_indices.contains(&cand_idx) || cand.has_match_criteria() {
                continue;
            }
            if cand.class_uid == prior_def.class_uid
                || (prior_def.class_uid == 0 && cand.class_uid > 0)
            {
                if prior_def.class_uid == 0 && cand.class_uid > 0 {
                    prior_def.class_uid = cand.class_uid;
                    prior_def.class_name = cand.class_name.clone();
                    prior_def.category_uid = cand.category_uid;
                    prior_def.category_name = cand.category_name.clone();
                    prior_def.activity = cand.activity.clone();
                    if cand.time.is_some() {
                        prior_def.time = cand.time.clone();
                    }
                    if cand.status.is_some() {
                        prior_def.status = cand.status.clone();
                    }
                    if cand.severity_source.is_some() {
                        prior_def.severity_source = cand.severity_source.clone();
                    }
                    for prof in &cand.explicit_profiles {
                        if !prior_def.explicit_profiles.contains(prof) {
                            prior_def.explicit_profiles.push(prof.clone());
                        }
                    }
                }
                fields_added += merge_branch_bindings_coalesce(prior_def, cand);
                matched_cand_indices.insert(cand_idx);
            }
        }
        if *prior_def != before_snapshot {
            branches_updated += 1;
        }
    }

    // 3. Append unseen explicit branches from `candidate_ir` BEFORE trailing default branches.
    let mut branches_added = 0usize;
    let newly_added_start = prior_explicit.len();
    for (cand_idx, orig_cand) in candidate_ir.router.branches.iter().enumerate() {
        if matched_cand_indices.contains(&cand_idx) || !orig_cand.has_match_criteria() {
            continue;
        }
        let has_field_override_only = !orig_cand.match_conditions.is_empty()
            && orig_cand.match_values.is_empty()
            && orig_cand
                .match_conditions
                .iter()
                .all(|c| c.field_path().is_some());
        if !candidate_disc_compatible && !has_field_override_only {
            continue;
        }

        let mut new_branch = orig_cand.clone();
        normalize_branch_match_literals(&mut new_branch, effective_norm.as_ref());

        // Strip any values already claimed by prior or earlier-appended branches, OR matched by
        // any prior branch's StartsWith/EndsWith/RegexMatch predicate.
        let pred_matches = |val: &str| -> bool {
            let eff = effective_norm
                .as_ref()
                .map(|n| n.apply_to_match_literal(val));
            let cand_v = eff.as_deref().unwrap_or(val);
            prior_explicit.iter().any(|pb| {
                pb.match_conditions
                    .iter()
                    .filter(|c| c.field_path().is_none())
                    .any(|c| c.matches_value_normalized(cand_v, effective_norm.as_ref()))
            })
        };
        new_branch.match_values.retain(|v| {
            let eff = effective_norm
                .as_ref()
                .map(|n| n.apply_to_match_literal(v));
            let key = eff.as_deref().unwrap_or(v.as_str());
            !claimed_values.contains(key) && !pred_matches(v)
        });

        if !strip_claimed_discriminator_values(
            &mut new_branch,
            &claimed_values,
            effective_norm.as_ref(),
        ) {
            continue;
        }

        let mut pred_filtered = Vec::with_capacity(new_branch.match_conditions.len());
        for cond in new_branch.match_conditions.drain(..) {
            if cond.field_path().is_some() {
                pred_filtered.push(cond);
                continue;
            }
            match cond {
                BranchMatch::Equals { value, field_path } => {
                    if !pred_matches(&value) {
                        pred_filtered.push(BranchMatch::Equals { value, field_path });
                    }
                }
                BranchMatch::EqualsAny {
                    mut values,
                    field_path,
                } => {
                    values.retain(|v| !pred_matches(v));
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
        new_branch.match_conditions = pred_filtered;
        if !new_branch.has_match_criteria() {
            continue;
        }
        normalize_branch_match_literals(&mut new_branch, effective_norm.as_ref());

        // Enforce MAX_FORGE_IR_BRANCHES cap (compact into a newly-added compatible branch if full).
        if prior_explicit.len() + prior_defaults.len() >= MAX_FORGE_IR_BRANCHES {
            if let Some(target) = prior_explicit[newly_added_start..]
                .iter_mut()
                .find(|eb| can_compact_explicit_branches(eb, &new_branch))
            {
                let mut merged_vals = branch_exact_discriminator_values_normalized(
                    target,
                    effective_norm.as_ref(),
                );
                let new_vals = branch_exact_discriminator_values_normalized(
                    &new_branch,
                    effective_norm.as_ref(),
                );
                for v in &new_vals {
                    claimed_values.insert(v.clone());
                }
                merged_vals.extend(new_vals);
                merged_vals.sort();
                merged_vals.dedup();
                target.match_values = merged_vals.clone();
                if merged_vals.len() >= 2 {
                    target.match_conditions = vec![BranchMatch::EqualsAny {
                        values: merged_vals,
                        field_path: None,
                    }];
                } else {
                    target.match_conditions.clear();
                }
                fields_added += merge_branch_bindings_coalesce(target, &new_branch);
                continue;
            }
            tracing::warn!(
                max_branches = MAX_FORGE_IR_BRANCHES,
                skipped_branch = %new_branch.name,
                "additive IR merge reached MAX_FORGE_IR_BRANCHES cap; skipping additional new branch"
            );
            continue;
        }

        for v in branch_exact_discriminator_values_normalized(&new_branch, effective_norm.as_ref())
        {
            claimed_values.insert(v);
        }

        let idx = prior_explicit.len();
        ensure_unique_branch_name(&mut new_branch.name, &mut used_names, idx);
        fields_added += new_branch.bindings.len();
        branches_added += 1;
        prior_explicit.push(new_branch);
    }

    // Reassemble: prior explicit -> newly appended explicit -> prior trailing defaults.
    prior_explicit.extend(prior_defaults);
    if prior_explicit.is_empty() {
        bail!("additive IR merge produced zero router branches");
    }

    merged.router.discriminator_path = effective_disc_path;
    merged.router.discriminator_normalize = effective_norm;
    merged.router.branches = prior_explicit;

    // Union framing.regex_templates (deduplicated, preserving prior templates first).
    let mut seen_regex: BTreeSet<(String, String)> = merged
        .framing
        .regex_templates
        .iter()
        .map(|r| (r.name.clone(), r.pattern.clone()))
        .collect();
    for rule in &candidate_ir.framing.regex_templates {
        if seen_regex.insert((rule.name.clone(), rule.pattern.clone())) {
            merged.framing.regex_templates.push(rule.clone());
        }
    }

    // Union golden_samples (deduplicated by `raw`, stripping empties, preserving prior goldens
    // first, and enforcing MAX_EMBEDDED_GOLDEN_CAP / MAX_EMBEDDED_GOLDEN_TOTAL_BYTES per Fable R1 P1-2).
    merged.golden_samples.retain(|g| !g.raw.trim().is_empty());
    let mut seen_goldens: BTreeSet<String> =
        merged.golden_samples.iter().map(|g| g.raw.clone()).collect();
    for g in &candidate_ir.golden_samples {
        if !g.raw.trim().is_empty() && seen_goldens.insert(g.raw.clone()) {
            merged.golden_samples.push(g.clone());
        }
    }
    let total_golden_bytes: usize = merged.golden_samples.iter().map(|g| g.raw.len()).sum();
    if merged.golden_samples.len() > crate::vrl_compiler::MAX_EMBEDDED_GOLDEN_CAP
        || total_golden_bytes > crate::vrl_compiler::MAX_EMBEDDED_GOLDEN_TOTAL_BYTES
    {
        merged.golden_samples = crate::vrl_compiler::bound_goldens_by_count_and_bytes(
            merged.golden_samples,
            crate::vrl_compiler::MAX_EMBEDDED_GOLDEN_CAP,
            crate::vrl_compiler::MAX_EMBEDDED_GOLDEN_TOTAL_BYTES,
        );
    }

    merged.normalize_weak_model_transforms();
    if let Err(errs) = merged.validate_static() {
        bail!(
            "additively merged OcsfParserIr failed static validation: {}",
            errs.join("; ")
        );
    }

    let summary = AdditiveMergeSummary {
        branches_before,
        branches_after: merged.router.branches.len(),
        branches_added,
        branches_updated,
        fields_added,
    };

    Ok((merged, summary))
}

/// Convenience wrapper around [`merge_additive_ir_with_summary`] returning only the merged IR.
pub fn merge_additive_ir(
    prior_ir: &OcsfParserIr,
    candidate_ir: &OcsfParserIr,
) -> Result<OcsfParserIr> {
    merge_additive_ir_with_summary(prior_ir, candidate_ir).map(|(ir, _)| ir)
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
                    "required": ["kind", "suffix"],
                    "properties": {
                        "kind": { "type": "string", "const": "ends_with" },
                        "suffix": { "type": "string", "minLength": 1 },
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
        "DiscriminatorNormalize".to_string(),
        json!({
            "oneOf": [
                {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["kind", "delimiter"],
                    "properties": {
                        "kind": { "type": "string", "const": "after_delimiter" },
                        "delimiter": { "type": "string", "minLength": 1, "maxLength": MAX_DISCRIMINATOR_DELIMITER_LEN }
                    }
                },
                {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["kind"],
                    "properties": {
                        "kind": { "type": "string", "const": "aws_arn_resource" }
                    }
                },
                {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["kind"],
                    "properties": {
                        "kind": { "type": "string", "const": "url_path" }
                    }
                },
                {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["kind", "delimiter"],
                    "properties": {
                        "kind": { "type": "string", "const": "last_segment" },
                        "delimiter": { "type": "string", "minLength": 1, "maxLength": MAX_DISCRIMINATOR_DELIMITER_LEN }
                    }
                }
            ]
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
                "discriminator_normalize": {
                    "oneOf": [
                        { "$ref": "#/$defs/DiscriminatorNormalize" },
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

/// What [`OcsfParserIr::validate_static`] found.
#[derive(Default)]
struct Problems {
    list: Vec<String>,
    regex_bytes: usize,
}

impl Problems {
    fn push(&mut self, problem: String) {
        self.list.push(problem);
    }
}

fn validate_target_path(path: &str, ctx: &str, errors: &mut Problems) {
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

fn validate_branch_match(cond: &BranchMatch, ctx: &str, errors: &mut Problems) {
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
        BranchMatch::EndsWith { suffix, .. } => {
            if suffix.is_empty() {
                errors.push(format!("{ctx}.suffix must not be empty"));
            }
        }
        BranchMatch::RegexMatch { pattern, .. } => {
            validate_regex_pattern(pattern, RegexGroupReq::None, ctx, errors);
        }
    }
}

fn validate_discriminator_normalize(
    norm: &DiscriminatorNormalize,
    ctx: &str,
    errors: &mut Problems,
) {
    match norm {
        DiscriminatorNormalize::AfterDelimiter { delimiter }
        | DiscriminatorNormalize::LastSegment { delimiter } => {
            if delimiter.is_empty() {
                errors.push(format!("{ctx}.delimiter must not be empty"));
            } else if delimiter.len() > MAX_DISCRIMINATOR_DELIMITER_LEN {
                errors.push(format!(
                    "{ctx}.delimiter exceeds max length {MAX_DISCRIMINATOR_DELIMITER_LEN}"
                ));
            } else if delimiter.chars().any(char::is_control) {
                errors.push(format!(
                    "{ctx}.delimiter must not contain control characters"
                ));
            }
        }
        DiscriminatorNormalize::AwsArnResource | DiscriminatorNormalize::UrlPath => {}
    }
}

enum AstCaptureGroup {
    Unnamed(usize),
    Named(String),
}

/// Walk a `regex_syntax::ast::Ast` in exact left-to-right capture index order, recording the
/// byte offset of every unnamed capturing group and the name of every named capturing group.
/// Using the real AST handles POSIX classes (`[[:alpha:](]`), nested character classes
/// (`[[a-z](]`), `(?x)` comments (`(?x) # (note)\n(...)`), inline flags (`(?i)`, `(?i:...)`),
/// and arbitrary backslash escapes without brittle byte scanning (`NAN-6226`).
fn collect_ast_capture_groups(pattern: &str) -> Option<Vec<AstCaptureGroup>> {
    use regex_syntax::ast::{Ast, GroupKind};

    fn walk(ast: &Ast, out: &mut Vec<AstCaptureGroup>) {
        match ast {
            Ast::Group(g) => {
                match &g.kind {
                    GroupKind::CaptureIndex(_) => {
                        out.push(AstCaptureGroup::Unnamed(g.span.start.offset));
                    }
                    GroupKind::CaptureName { name, .. } => {
                        out.push(AstCaptureGroup::Named(name.name.clone()));
                    }
                    GroupKind::NonCapturing(_) => {}
                }
                walk(&g.ast, out);
            }
            Ast::Alternation(a) => {
                for sub in &a.asts {
                    walk(sub, out);
                }
            }
            Ast::Concat(c) => {
                for sub in &c.asts {
                    walk(sub, out);
                }
            }
            Ast::Repetition(r) => walk(&r.ast, out),
            Ast::Empty(_)
            | Ast::Flags(_)
            | Ast::Literal(_)
            | Ast::Dot(_)
            | Ast::Assertion(_)
            | Ast::ClassUnicode(_)
            | Ast::ClassPerl(_)
            | Ast::ClassBracketed(_) => {}
        }
    }

    let ast = regex_syntax::ast::parse::Parser::new().parse(pattern).ok()?;
    let mut groups = Vec::new();
    walk(&ast, &mut groups);
    Some(groups)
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

    let groups = collect_ast_capture_groups(pattern)?;
    if groups
        .iter()
        .any(|g| matches!(g, AstCaptureGroup::Named(n) if n == group))
    {
        return None;
    }

    let unnamed_positions: Vec<usize> = groups
        .iter()
        .filter_map(|g| match g {
            AstCaptureGroup::Unnamed(pos) => Some(*pos),
            AstCaptureGroup::Named(_) => None,
        })
        .collect();
    if unnamed_positions.len() != 1 {
        return None;
    }

    let pos = unnamed_positions[0];
    if pattern.as_bytes().get(pos) != Some(&b'(') {
        return None;
    }
    let named_p = format!("(?P<{group}>");
    let mut rewritten = String::with_capacity(pattern.len() + named_p.len());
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

/// Weak-model positional regex capture group fixer (`NAN-6226`):
/// When an LLM (e.g. DeepSeek V4.1 Flash) emits a positional capture reference like `"1"`, `"2"`,
/// `"$1"`, or `"\\1"` in `TransformOp::RegexExtract { pattern, group }`, locate the 1-based
/// capturing group in `pattern` via `regex_syntax::ast`:
/// - If that capturing group is already named (`(?P<name>...)` / `(?<name>...)`), rewrite `group`
///   to `name` and keep `pattern`.
/// - If that capturing group is unnamed (`(...)`), rewrite its opening `(` to `(?P<cap_N>` (using
///   a collision-free valid identifier `[A-Za-z_][A-Za-z0-9_]*`), validate with `regex_syntax`,
///   and return `Some((rewritten_pattern, new_group_name))`.
/// Returns `None` if `group` is not a positive 1-based positional reference, out of range, or invalid.
pub fn auto_fix_regex_extract_positional_group(
    pattern: &str,
    group: &str,
) -> Option<(String, String)> {
    let trimmed = group.trim();
    let digits = trimmed
        .strip_prefix('$')
        .or_else(|| trimmed.strip_prefix('\\'))
        .unwrap_or(trimmed);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let idx: usize = digits.parse().ok()?;
    if idx == 0 || pattern.is_empty() {
        return None;
    }

    let groups = collect_ast_capture_groups(pattern)?;
    let existing_names: BTreeSet<&str> = groups
        .iter()
        .filter_map(|g| match g {
            AstCaptureGroup::Named(n) => Some(n.as_str()),
            AstCaptureGroup::Unnamed(_) => None,
        })
        .collect();

    match groups.get(idx - 1)? {
        AstCaptureGroup::Named(existing) => {
            if !existing.is_empty()
                && existing
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                && !existing.as_bytes()[0].is_ascii_digit()
            {
                Some((pattern.to_string(), existing.clone()))
            } else {
                None
            }
        }
        &AstCaptureGroup::Unnamed(pos) => {
            if pattern.as_bytes().get(pos) != Some(&b'(') {
                return None;
            }
            let mut name = format!("cap_{idx}");
            let mut suffix = 1usize;
            while existing_names.contains(name.as_str()) {
                name = format!("cap_{idx}_{suffix}");
                suffix += 1;
            }
            let named_p = format!("(?P<{name}>");
            let mut rewritten = String::with_capacity(pattern.len() + named_p.len());
            rewritten.push_str(&pattern[..pos]);
            rewritten.push_str(&named_p);
            rewritten.push_str(&pattern[pos + 1..]);
            if rewritten.len() > MAX_REGEX_PATTERN_LEN {
                return None;
            }
            if regex_syntax::Parser::new().parse(&rewritten).is_err() {
                return None;
            }
            Some((rewritten, name))
        }
    }
}

fn normalize_transform_weak_model(op: &mut TransformOp) {
    match op {
        TransformOp::RegexExtract {
            input,
            pattern,
            group,
        } => {
            if let Some((fixed_pat, fixed_group)) =
                auto_fix_regex_extract_positional_group(pattern, group)
            {
                *pattern = fixed_pat;
                *group = fixed_group;
            } else if let Some(fixed) = auto_fix_regex_extract_pattern(pattern, group) {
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
    errors: &mut Problems,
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

    // Already refused; building the rest would only cost time and memory.
    if errors.regex_bytes > MAX_IR_REGEX_BYTES {
        return;
    }

    // Enforce bounded NFA/DFA compilation size to prevent ReDoS/compilation DoS.
    // `regex_automata` is what `regex` is made of; only it tells how much memory a pattern takes.
    let limits = regex_automata::meta::Config::new()
        .nfa_size_limit(Some(MAX_REGEX_BYTES))
        .hybrid_cache_capacity(MAX_REGEX_BYTES);
    let compiled = match regex_automata::meta::Regex::builder().configure(limits).build(pattern) {
        Ok(re) => re,
        Err(err) => {
            errors.push(format!("{ctx}.pattern failed regex compilation: {err}"));
            return;
        }
    };
    errors.regex_bytes += compiled.memory_usage();
    if errors.regex_bytes > MAX_IR_REGEX_BYTES {
        errors.push(format!(
            "{ctx}.pattern: the regular expressions of this parser take more than {} MiB together; use fewer or smaller ones",
            MAX_IR_REGEX_BYTES >> 20
        ));
    }

    let capture_names: Vec<&str> =
        compiled.group_info().pattern_names(regex_automata::PatternID::ZERO).flatten().collect();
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

fn validate_transform(op: &TransformOp, ctx: &str, depth: usize, errors: &mut Problems) {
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
pub(crate) mod tests {
    use super::*;

    pub(crate) fn minimal_valid_ir() -> OcsfParserIr {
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
                discriminator_normalize: None,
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

    /// NAN-6314 (f083): each pattern is allowed on its own; together they took gigabytes.
    #[test]
    fn many_large_regexes_are_refused_together() {
        let mut ir = minimal_valid_ir();
        let mut add = |count: usize| {
            for i in 0..count {
                ir.framing.regex_templates.push(NamedRegexRule {
                    name: format!("t{i}"),
                    pattern: format!("^(?P<f>(?:ab?c{i}){{2000}})$"),
                });
            }
            ir.validate_static()
        };
        assert_eq!(add(1), Ok(()));
        let refused = add(200).unwrap_err();
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(refused[0].contains("take more than 16 MiB together"), "{refused:?}");

        // What comes after the refusal is not built any more.
        let _ = add(4096);
        let built = ir.problems().regex_bytes;
        assert!(built <= MAX_IR_REGEX_BYTES + 2 * MAX_REGEX_BYTES, "built {built} bytes");
    }

    /// [`MAX_IR_REGEX_BYTES`] against a synthesis from the samples of every parser in
    /// `deploy/parsers-ocsf`. Slow without optimizations.
    #[tokio::test]
    #[ignore = "synthesizes 64 parsers; run with --release"]
    async fn shipped_parsers_are_far_below_the_regex_budget() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../deploy/parsers-ocsf");
        let mut largest = (0, String::new());
        let mut synthesized = 0;
        for dir in std::fs::read_dir(root).unwrap().map(|entry| entry.unwrap().path()) {
            let Ok(text) = std::fs::read_to_string(dir.join("parser.yaml")) else { continue };
            let yaml: serde_json::Value = serde_yaml::from_str(&text).unwrap();
            let samples: Vec<String> = yaml["samples"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|sample| sample["raw"].as_str().or(sample.as_str()).map(str::to_string))
                .collect();
            let engine = crate::cegis::ForgeEngine::offline(Default::default());
            let Ok(artifact) = engine.forge(&samples, None).await else { continue };
            synthesized += 1;
            let bytes = artifact.ir.problems().regex_bytes;
            largest = largest.max((bytes, dir.file_name().unwrap().to_string_lossy().into_owned()));
        }
        println!("{synthesized} parsers, largest: {largest:?}");
        assert!(synthesized > 30, "{synthesized}");
        assert!(largest.0 * 8 < MAX_IR_REGEX_BYTES, "{largest:?}");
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
                    discriminator_normalize: None,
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
                let out = execute_vrl_on_sample(&compiled, &raw).expect("exec merged VRL");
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

    #[test]
    fn nan_6206_merge_additive_ir_preserves_dropped_branches_coalesces_fields_and_upgrades_single_to_multi() {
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

        // 1. Candidate drops 2 of 3 prior branches, renames a field on the 1 kept branch, adds
        //    a new field + new status value + new profile + new unseen branch, and tries to
        //    mutate discriminator_normalize -> ALL prior branches preserved, renamed field
        //    coalesced [new, old], normalizer preserved, new branch appended!
        let mut prior = minimal_valid_ir();
        prior.ocsf_version = "1.10.0".to_string();
        prior.router.discriminator_path = Some(vec!["logName".to_string()]);
        prior.router.discriminator_normalize = Some(DiscriminatorNormalize::AfterDelimiter {
            delimiter: "/logs/".to_string(),
        });
        prior.router.branches = vec![
            make_disc_branch(
                "nat_branch",
                "compute.googleapis.com%2Fnat_flows",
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
                vec!["cloud".to_string()],
            ),
            make_disc_branch(
                "dropped_by_llm_1",
                "compute.googleapis.com%2Fvpc_flows",
                &net_spec,
                Vec::new(),
                Vec::new(),
            ),
            make_disc_branch(
                "dropped_by_llm_2",
                "cloudaudit.googleapis.com%2Fdata_access",
                &auth_spec,
                Vec::new(),
                Vec::new(),
            ),
        ];

        let mut cand = minimal_valid_ir();
        cand.ocsf_version = "1.10.0".to_string();
        cand.router.discriminator_path = Some(vec!["logName".to_string()]);
        // Attempt to drop discriminator_normalize (MUST be ignored!)
        cand.router.discriminator_normalize = None;
        cand.router.branches = vec![
            make_disc_branch(
                "nat_branch",
                "projects/foo/logs/compute.googleapis.com%2Fnat_flows",
                &net_spec,
                vec![
                    FieldBinding {
                        target_path: "src_endpoint.ip".to_string(),
                        transform: TransformOp::IpGuard {
                            input: Box::new(TransformOp::Path {
                                segments: vec!["network".to_string(), "src_ip".to_string()],
                            }),
                        },
                        omit_if_empty: true,
                    },
                    FieldBinding {
                        target_path: "traffic.bytes_in".to_string(),
                        transform: TransformOp::ToInt {
                            input: Box::new(TransformOp::Path {
                                segments: vec!["bytes_in".to_string()],
                            }),
                        },
                        omit_if_empty: true,
                    },
                ],
                vec!["security_control".to_string()],
            ),
            make_disc_branch(
                "new_firewall",
                "projects/beta/logs/compute.googleapis.com%2Ffirewall",
                &net_spec,
                vec![FieldBinding {
                    target_path: "dst_endpoint.ip".to_string(),
                    transform: TransformOp::IpGuard {
                        input: Box::new(TransformOp::Path {
                            segments: vec!["dst_ip".to_string()],
                        }),
                    },
                    omit_if_empty: true,
                }],
                Vec::new(),
            ),
        ];

        let (merged, summary) =
            merge_additive_ir_with_summary(&prior, &cand).expect("additive merge");
        assert_eq!(summary.branches_before, 3);
        assert_eq!(summary.branches_after, 4);
        assert_eq!(summary.branches_added, 1);
        assert_eq!(summary.branches_updated, 1);
        assert_eq!(summary.fields_added, 2); // 1 on updated nat_branch + 1 on new_firewall
        assert_eq!(
            merged.router.discriminator_normalize,
            prior.router.discriminator_normalize
        );
        // Existing nat_branch coalesced [new, old] and preserved both profiles!
        let nat = &merged.router.branches[0];
        let src_bind = nat
            .bindings
            .iter()
            .find(|b| b.target_path == "src_endpoint.ip")
            .expect("src_endpoint.ip preserved");
        assert_eq!(
            src_bind.transform,
            TransformOp::IpGuard {
                input: Box::new(TransformOp::Coalesce {
                    paths: vec![
                        vec!["network".to_string(), "src_ip".to_string()],
                        vec!["src_ip".to_string()],
                    ],
                }),
            }
        );
        assert!(nat.bindings.iter().any(|b| b.target_path == "traffic.bytes_in"));
        assert!(nat.explicit_profiles.contains(&"cloud".to_string()));
        assert!(nat.explicit_profiles.contains(&"security_control".to_string()));
        // Dropped branches preserved verbatim!
        assert_eq!(merged.router.branches[1], prior.router.branches[1]);
        assert_eq!(merged.router.branches[2], prior.router.branches[2]);
        // New branch normalized via apply_to_match_literal (no `projects/beta/logs/` leak!)
        assert_eq!(
            merged.router.branches[3].match_values,
            vec!["compute.googleapis.com%2Ffirewall".to_string()]
        );

        // 2. Single-branch v1 -> Multi-branch v2 upgrade anchors v1 to golden discriminator value.
        let mut single_v1 = minimal_valid_ir();
        single_v1.router.discriminator_path = None;
        single_v1.router.branches[0].match_values.clear();
        single_v1.router.branches[0].match_conditions.clear();
        single_v1.golden_samples = vec![GoldenSample {
            raw: r#"{"eventName":"ConsoleLogin","ts":"2026-12-26T00:00:00Z"}"#.to_string(),
            expect_class_uid: 4002,
            expect_activity_id: Some(3),
        }];
        let mut multi_v2 = minimal_valid_ir();
        multi_v2.router.discriminator_path = Some(vec!["eventName".to_string()]);
        multi_v2.router.branches = vec![make_disc_branch(
            "assume_role",
            "AssumeRole",
            &auth_spec,
            Vec::new(),
            Vec::new(),
        )];
        let (upgraded, up_sum) =
            merge_additive_ir_with_summary(&single_v1, &multi_v2).expect("v1 -> v2 upgrade");
        assert_eq!(
            upgraded.router.discriminator_path,
            Some(vec!["eventName".to_string()])
        );
        assert_eq!(up_sum.branches_before, 1);
        assert_eq!(up_sum.branches_after, 2);
        assert_eq!(upgraded.router.branches[0].match_values, vec!["ConsoleLogin"]);
        assert_eq!(upgraded.router.branches[1].match_values, vec!["AssumeRole"]);
    }

    #[test]
    fn fable_r1_p1_2_p1_5_p2_1_p2_2_additive_merge_regressions() {
        // 1. P1-2: Golden caps enforced on repeated additive merges (<= 256 count & <= 256 KiB total bytes, no empties).
        let mut prior = minimal_valid_ir();
        prior.router.discriminator_path = Some(vec!["event_type".to_string()]);
        prior.router.branches[0].match_values = vec!["ev_a".to_string()];
        prior.golden_samples = (0..180)
            .map(|i| GoldenSample {
                raw: format!(r#"{{"event_type":"ev_a","i":{i},"pad":"{}"}}"#, "x".repeat(1600)),
                expect_class_uid: 4002,
                expect_activity_id: Some(3),
            })
            .collect();
        prior.golden_samples.push(GoldenSample {
            raw: "   ".to_string(),
            expect_class_uid: 4002,
            expect_activity_id: None,
        });
        let mut cand = prior.clone();
        cand.golden_samples = (0..200)
            .map(|i| GoldenSample {
                raw: format!(r#"{{"event_type":"ev_a","j":{i},"pad":"{}"}}"#, "y".repeat(2000)),
                expect_class_uid: 4002,
                expect_activity_id: Some(3),
            })
            .collect();
        let merged_caps = merge_additive_ir(&prior, &cand).expect("bounded golden merge");
        let merged_bytes: usize = merged_caps.golden_samples.iter().map(|g| g.raw.len()).sum();
        assert!(
            merged_caps.golden_samples.len() <= crate::vrl_compiler::MAX_EMBEDDED_GOLDEN_CAP,
            "golden count must stay <= 256, got {}",
            merged_caps.golden_samples.len()
        );
        assert!(
            merged_bytes <= crate::vrl_compiler::MAX_EMBEDDED_GOLDEN_TOTAL_BYTES,
            "golden total bytes must stay <= 256 KiB, got {merged_bytes}"
        );
        assert!(merged_caps.golden_samples.iter().all(|g| !g.raw.trim().is_empty()));

        // 2. P1-5 (a): Predicate-prior (`StartsWith("audit_")`) + exact-candidate (`["audit_login", "brand_new"]`)
        //    merges new binding onto prior predicate branch AND preserves `"brand_new"` as its own branch.
        let mut pred_prior = minimal_valid_ir();
        pred_prior.router.discriminator_path = Some(vec!["event_type".to_string()]);
        pred_prior.router.branches[0].name = "audit_prefix".to_string();
        pred_prior.router.branches[0].match_values.clear();
        pred_prior.router.branches[0].match_conditions = vec![BranchMatch::StartsWith {
            prefix: "audit_".to_string(),
            field_path: None,
        }];
        let mut pred_cand = pred_prior.clone();
        pred_cand.router.branches[0].name = "audit_exact".to_string();
        pred_cand.router.branches[0].match_conditions.clear();
        pred_cand.router.branches[0].match_values =
            vec!["audit_login".to_string(), "brand_new".to_string()];
        pred_cand.router.branches[0].bindings.push(FieldBinding {
            target_path: "http_request.user_agent".to_string(),
            transform: TransformOp::Path {
                segments: vec!["ua".to_string()],
            },
            omit_if_empty: true,
        });
        let pred_merged = merge_additive_ir(&pred_prior, &pred_cand).expect("predicate overlap merge");
        assert_eq!(pred_merged.router.branches.len(), 2);
        assert!(
            pred_merged.router.branches[0]
                .bindings
                .iter()
                .any(|b| b.target_path == "http_request.user_agent"),
            "P1-5: candidate binding must merge onto matching prior predicate branch"
        );
        assert_eq!(
            pred_merged.router.branches[1].match_values,
            vec!["brand_new".to_string()],
            "P1-5: unseen sibling value on candidate must still be appended as a new branch"
        );

        // 3. P1-5 (b): Name collision with `field_path: Some(...)` override MUST NOT merge into exact prior branch;
        //    instead renames candidate deterministically while preserving its `field_path` condition.
        let mut fp_prior = minimal_valid_ir();
        fp_prior.router.discriminator_path = Some(vec!["event_type".to_string()]);
        fp_prior.router.branches[0].name = "auth".to_string();
        fp_prior.router.branches[0].match_values = vec!["login".to_string()];
        fp_prior.router.branches[0].match_conditions.clear();
        let mut fp_cand = fp_prior.clone();
        fp_cand.router.branches[0].name = "auth".to_string();
        fp_cand.router.branches[0].match_values.clear();
        fp_cand.router.branches[0].match_conditions = vec![BranchMatch::Equals {
            value: "prod".to_string(),
            field_path: Some(vec!["env".to_string()]),
        }];
        let fp_merged = merge_additive_ir(&fp_prior, &fp_cand).expect("field_path name collision");
        assert_eq!(fp_merged.router.branches.len(), 2);
        assert_eq!(fp_merged.router.branches[0].name, "auth");
        assert_eq!(fp_merged.router.branches[0].match_values, vec!["login"]);
        assert_eq!(fp_merged.router.branches[1].name, "auth_2");
        assert_eq!(
            fp_merged.router.branches[1].match_conditions,
            vec![BranchMatch::Equals {
                value: "prod".to_string(),
                field_path: Some(vec!["env".to_string()]),
            }]
        );

        // 4. P2-1: EnumMap coalescing preserves prior entries on conflict, preserves prior default,
        //    rejects type-mismatched tables, and merge_branch_bindings_coalesce preserves prior Constant.
        let mut prior_tbl = BTreeMap::new();
        prior_tbl.insert("allow".to_string(), serde_json::json!(1));
        prior_tbl.insert("deny".to_string(), serde_json::json!(2));
        let mut cand_tbl_conflict = BTreeMap::new();
        cand_tbl_conflict.insert("allow".to_string(), serde_json::json!(99));
        cand_tbl_conflict.insert("drop".to_string(), serde_json::json!(2));
        let old_enum = TransformOp::EnumMap {
            input: Box::new(TransformOp::Path {
                segments: vec!["act".to_string()],
            }),
            table: prior_tbl.clone(),
            default: serde_json::json!(0),
        };
        let new_enum = TransformOp::EnumMap {
            input: Box::new(TransformOp::Path {
                segments: vec!["action".to_string()],
            }),
            table: cand_tbl_conflict,
            default: serde_json::json!(99),
        };
        let coalesced_enum = coalesce_transform_ops(&new_enum, &old_enum).expect("compatible enum coalesce");
        match coalesced_enum {
            TransformOp::EnumMap { table, default, .. } => {
                assert_eq!(table.get("allow"), Some(&serde_json::json!(1)), "prior entry must win on conflict");
                assert_eq!(table.get("drop"), Some(&serde_json::json!(2)), "new entry must be added");
                assert_eq!(default, serde_json::json!(0), "prior default must be preserved");
            }
            other => panic!("expected EnumMap, got {other:?}"),
        }
        let mut cand_tbl_mismatch = BTreeMap::new();
        cand_tbl_mismatch.insert("allow".to_string(), serde_json::json!("Allowed"));
        let mismatch_enum = TransformOp::EnumMap {
            input: Box::new(TransformOp::Path {
                segments: vec!["action".to_string()],
            }),
            table: cand_tbl_mismatch,
            default: serde_json::Value::Null,
        };
        assert!(
            coalesce_transform_ops(&mismatch_enum, &old_enum).is_none(),
            "P2-1: type-mismatched EnumMap must refuse coalescing"
        );

        let mut base_const = minimal_valid_ir().router.branches.remove(0);
        base_const.bindings.push(FieldBinding {
            target_path: "app_name".to_string(),
            transform: TransformOp::Constant {
                value: serde_json::json!("legacy_app"),
            },
            omit_if_empty: false,
        });
        let mut cand_path = base_const.clone();
        cand_path.bindings.last_mut().unwrap().transform = TransformOp::Path {
            segments: vec!["new_app_field".to_string()],
        };
        merge_branch_bindings_coalesce(&mut base_const, &cand_path);
        assert_eq!(
            base_const.bindings.last().unwrap().transform,
            TransformOp::Constant {
                value: serde_json::json!("legacy_app"),
            },
            "P2-1: prior Constant binding must never be overwritten by candidate Path"
        );

        // 5. P2-2: Incompatible discriminator_normalize (`None` vs `Some(AfterDelimiter)`) refuses cross-domain merge.
        let mut norm_prior = minimal_valid_ir();
        norm_prior.router.discriminator_path = Some(vec!["logName".to_string()]);
        norm_prior.router.discriminator_normalize = None;
        norm_prior.router.branches[0].match_values = vec!["projects/alpha/logs/nat".to_string()];
        let mut norm_cand = norm_prior.clone();
        norm_cand.router.discriminator_normalize = Some(DiscriminatorNormalize::AfterDelimiter {
            delimiter: "/logs/".to_string(),
        });
        norm_cand.router.branches[0].name = "firewall".to_string();
        norm_cand.router.branches[0].match_values = vec!["firewall".to_string()];
        let norm_merged = merge_additive_ir(&norm_prior, &norm_cand).expect("normalizer mismatch safe");
        assert_eq!(
            norm_merged.router.branches.len(),
            1,
            "P2-2: candidate with incompatible discriminator_normalize must not inject mismatched literals onto un-normalized prior router"
        );
        assert_eq!(
            norm_merged.router.branches[0].match_values,
            vec!["projects/alpha/logs/nat".to_string()]
        );
    }

    #[test]
    fn nan6226_positional_numeric_regex_capture_group_auto_fixes_and_compiles_to_vrl() {
        let mut ir = minimal_valid_ir();
        ir.router.branches[0].bindings.push(FieldBinding {
            target_path: "api.operation".to_string(),
            transform: TransformOp::RegexExtract {
                input: Box::new(TransformOp::Path {
                    segments: vec!["msg".to_string()],
                }),
                pattern: r"op=([A-Za-z0-9._-]+)\s+code=(\d+)".to_string(),
                group: "1".to_string(),
            },
            omit_if_empty: true,
        });
        ir.router.branches[0].bindings.push(FieldBinding {
            target_path: "status_code".to_string(),
            transform: TransformOp::RegexExtract {
                input: Box::new(TransformOp::Path {
                    segments: vec!["msg".to_string()],
                }),
                pattern: r"op=(?:[A-Za-z0-9._-]+)\s+code=(\d+)".to_string(),
                group: "$1".to_string(),
            },
            omit_if_empty: true,
        });
        ir.router.branches[0].bindings.push(FieldBinding {
            target_path: "http_request.user_agent".to_string(),
            transform: TransformOp::RegexExtract {
                input: Box::new(TransformOp::Path {
                    segments: vec!["msg".to_string()],
                }),
                pattern: r"ua=(?P<ua_val>\S+)".to_string(),
                group: "1".to_string(),
            },
            omit_if_empty: true,
        });

        // Must survive merge_additive_ir & static validation cleanly (kestrel DeepSeek V4.1 Flash fix).
        let prior = minimal_valid_ir();
        let merged = merge_additive_ir(&prior, &ir)
            .expect("positional regex capture group '1' must auto-fix before static validation");
        merged
            .validate_static()
            .expect("merged IR with rewritten capture groups must pass validate_static");

        let contract = crate::contract::OcsfContract::global();
        let vrl = crate::vrl_compiler::compile_ir_to_vrl_with_contract(&merged, contract)
            .expect("compile IR with auto-fixed positional regex capture group");
        let compiled = crate::verifier::compile_vrl_safe(&vrl).expect("VRL compiles cleanly");
        let sample = r#"{"msg":"op=deploy.start code=201 ua=curl/8.5"}"#;
        let out = crate::verifier::execute_vrl_on_sample(&compiled, sample)
            .expect("exec VRL");
        assert_eq!(out["api"]["operation"], serde_json::json!("deploy.start"));
        assert_eq!(out["status_code"], serde_json::json!("201"));
        assert_eq!(out["http_request"]["user_agent"], serde_json::json!("curl/8.5"));

        // P2-4 AST edge cases: POSIX classes, nested classes, (?x) comments, escaped parens,
        // inline flags, cap_1 collision, group 0, and out-of-range indices.
        assert_eq!(
            auto_fix_regex_extract_positional_group(r"[(](foo)", "1"),
            Some((r"[(](?P<cap_1>foo)".to_string(), "cap_1".to_string()))
        );
        assert_eq!(
            auto_fix_regex_extract_positional_group(r"[[:alpha:](]+(\w+)", "1"),
            Some((r"[[:alpha:](]+(?P<cap_1>\w+)".to_string(), "cap_1".to_string()))
        );
        assert_eq!(
            auto_fix_regex_extract_positional_group(r"[[a-z](]+(\w+)", "1"),
            Some((r"[[a-z](]+(?P<cap_1>\w+)".to_string(), "cap_1".to_string()))
        );
        assert_eq!(
            auto_fix_regex_extract_positional_group("(?x) # (note)\n(\\w+)", "1"),
            Some(("(?x) # (note)\n(?P<cap_1>\\w+)".to_string(), "cap_1".to_string()))
        );
        assert_eq!(
            auto_fix_regex_extract_positional_group(r"\((foo)", "1"),
            Some((r"\((?P<cap_1>foo)".to_string(), "cap_1".to_string()))
        );
        assert_eq!(
            auto_fix_regex_extract_positional_group(r"\\(foo)", "1"),
            Some((r"\\(?P<cap_1>foo)".to_string(), "cap_1".to_string()))
        );
        assert_eq!(
            auto_fix_regex_extract_positional_group(r"(?i)(foo)", "1"),
            Some((r"(?i)(?P<cap_1>foo)".to_string(), "cap_1".to_string()))
        );
        assert_eq!(
            auto_fix_regex_extract_positional_group(r"(?i:bar)(foo)", "1"),
            Some((r"(?i:bar)(?P<cap_1>foo)".to_string(), "cap_1".to_string()))
        );
        assert_eq!(
            auto_fix_regex_extract_positional_group(r"(foo)(?P<cap_1>bar)", "1"),
            Some((r"(?P<cap_1_1>foo)(?P<cap_1>bar)".to_string(), "cap_1_1".to_string()))
        );
        assert_eq!(
            auto_fix_regex_extract_pattern(r"[[:alpha:](]+(\w+)", "tok"),
            Some(r"[[:alpha:](]+(?P<tok>\w+)".to_string())
        );
        assert_eq!(auto_fix_regex_extract_positional_group(r"(foo)", "0"), None);
        assert_eq!(auto_fix_regex_extract_positional_group(r"(foo)", "2"), None);
    }
}
