// SPDX-License-Identifier: AGPL-3.0-or-later

//! Zero-cred Unix-domain-socket (`NANO_SHIM_SOCK`) protocol shared between
//! the supervisor UDS proxy and the `nano-shim` CLI / `mcp-stdio` server.

pub mod client;
pub mod mcp_stdio;
pub mod server;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Environment variable telling `nano-shim` where the supervisor UDS socket lives.
pub const SHIM_SOCK_ENV: &str = "NANO_SHIM_SOCK";

/// Alternate environment variable name (`NANO_SHIM_SOCKET`) set by `exec-daemon` alongside `NANO_SHIM_SOCK`.
pub const SHIM_SOCKET_ENV: &str = "NANO_SHIM_SOCKET";

/// Maximum request/response frame size over the local UDS link (16 MiB).
pub const MAX_SHIM_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Allowed entity types validated upfront by `record-lead` and `record-suppression`.
pub const VALID_ENTITY_TYPES: &[&str] = &[
    "host",
    "user",
    "ip",
    "process",
    "domain",
    "file",
    "account",
    "asset",
    "service",
    "url",
    "hash",
    "email",
    "container",
    "cloud_resource",
];

/// Dataset selector for `nano-shim query --dataset`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum QueryDataset {
    #[default]
    Events,
    Signals,
    Risk,
}

impl QueryDataset {
    pub fn as_str(self) -> &'static str {
        match self {
            QueryDataset::Events => "events",
            QueryDataset::Signals => "signals",
            QueryDataset::Risk => "risk",
        }
    }
}

impl std::str::FromStr for QueryDataset {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "events" => Ok(QueryDataset::Events),
            "signals" => Ok(QueryDataset::Signals),
            "risk" => Ok(QueryDataset::Risk),
            other => Err(format!(
                "invalid dataset '{other}' (expected events, signals, or risk)"
            )),
        }
    }
}

/// Request sent from `nano-shim` over `NANO_SHIM_SOCK` to the supervisor.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ShimRequest {
    Query(ShimQueryParams),
    Context,
    RecordLead(RecordLeadParams),
    NoteTrail(NoteTrailParams),
    RecordKnowledge(RecordKnowledgeParams),
    RecordSuppression(RecordSuppressionParams),
    ProposeDetection(ProposeDetectionParams),
    ActionList,
    ActionRun {
        action: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        connection_id: Option<String>,
        #[serde(default = "default_empty_object")]
        inputs: Value,
    },
    ActionPropose {
        action: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        connection_id: Option<String>,
        #[serde(default = "default_empty_object")]
        inputs: Value,
        rationale: String,
        #[serde(default)]
        evidence_event_ids: Vec<String>,
    },
}

fn default_empty_object() -> Value {
    serde_json::json!({})
}

fn default_octet_stream() -> String {
    "application/octet-stream".to_string()
}

/// Default per-sweep SOAR action budget limits.
pub const DEFAULT_MAX_SOAR_ACTIONS: u32 = 20;
pub const DEFAULT_MAX_SOAR_ARTIFACTS: u32 = 5;
pub const DEFAULT_MAX_SOAR_ARTIFACT_BYTES: u64 = 50 * 1024 * 1024;
pub const DEFAULT_MAX_SINGLE_SOAR_ARTIFACT_BYTES: u64 = 25 * 1024 * 1024;

fn default_max_soar_actions() -> u32 {
    DEFAULT_MAX_SOAR_ACTIONS
}

fn default_max_soar_artifacts() -> u32 {
    DEFAULT_MAX_SOAR_ARTIFACTS
}

fn default_max_soar_artifact_bytes() -> u64 {
    DEFAULT_MAX_SOAR_ARTIFACT_BYTES
}

/// Descriptor for a vendor-agnostic SOAR action returned by `action list`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShimActionDescriptor {
    pub connection_id: String,
    #[serde(default)]
    pub connection_name: String,
    pub pack: String,
    pub action: String,
    pub full_name: String,
    #[serde(default)]
    pub description: String,
    pub side_effect: String,
    #[serde(default = "default_empty_object")]
    pub inputs_schema: Value,
}

/// Per-sweep SOAR action & artifact budget snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShimActionBudget {
    #[serde(default)]
    pub actions_used: u32,
    #[serde(default = "default_max_soar_actions")]
    pub max_actions: u32,
    #[serde(default)]
    pub artifacts_used: u32,
    #[serde(default = "default_max_soar_artifacts")]
    pub max_artifacts: u32,
    #[serde(default)]
    pub artifact_bytes_used: u64,
    #[serde(default = "default_max_soar_artifact_bytes")]
    pub max_artifact_bytes: u64,
}

impl Default for ShimActionBudget {
    fn default() -> Self {
        Self {
            actions_used: 0,
            max_actions: DEFAULT_MAX_SOAR_ACTIONS,
            artifacts_used: 0,
            max_artifacts: DEFAULT_MAX_SOAR_ARTIFACTS,
            artifact_bytes_used: 0,
            max_artifact_bytes: DEFAULT_MAX_SOAR_ARTIFACT_BYTES,
        }
    }
}

/// Response returned by `GET .../actions` and `ShimRequest::ActionList`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShimActionListResponse {
    #[serde(default)]
    pub callable_actions: Vec<ShimActionDescriptor>,
    #[serde(default)]
    pub proposable_actions: Vec<ShimActionDescriptor>,
    #[serde(default)]
    pub budget: ShimActionBudget,
}

/// Parameters forwarded to the backend when executing a read-only/artifact-download SOAR action.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShimActionRunParams {
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_id: Option<String>,
    #[serde(default = "default_empty_object")]
    pub inputs: Value,
}

/// Parameters forwarded to the backend when proposing a write/destructive SOAR action.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShimActionProposeParams {
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_id: Option<String>,
    #[serde(default = "default_empty_object")]
    pub inputs: Value,
    pub rationale: String,
    #[serde(default)]
    pub evidence_event_ids: Vec<String>,
}

/// Remote artifact metadata returned by `POST .../actions/run` before supervisor download.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShimActionArtifactRemote {
    pub artifact_id: String,
    pub filename: String,
    pub sha256: String,
    pub size_bytes: u64,
    #[serde(default = "default_octet_stream")]
    pub content_type: String,
}

/// Raw wire response returned by `POST .../actions/run` on `nano-api`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RemoteActionRunResponse {
    pub run_id: String,
    pub status: String,
    #[serde(default = "default_empty_object")]
    pub outputs: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact: Option<ShimActionArtifactRemote>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Raw artifact bytes fetched by the supervisor from `GET .../actions/artifacts/{artifact_id}`.
#[derive(Debug, Clone)]
pub struct DownloadedArtifactBytes {
    pub bytes: Vec<u8>,
    pub content_type: Option<String>,
    pub header_sha256: Option<String>,
}

/// Local workbench reference returned over `shim.sock` after SHA-256 verified download.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShimActionArtifactLocal {
    pub path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub content_type: String,
}

/// Response returned over `shim.sock` for `ShimRequest::ActionRun`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShimActionRunResponse {
    pub run_id: String,
    pub status: String,
    #[serde(default = "default_empty_object")]
    pub outputs: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_artifact: Option<ShimActionArtifactLocal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Response returned by `POST .../actions/propose` and `ShimRequest::ActionPropose`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShimActionProposeResponse {
    pub run_id: String,
    pub approval_id: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShimQueryParams {
    pub npl: String,
    #[serde(default = "default_query_limit")]
    pub limit: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earliest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest: Option<String>,
    #[serde(default)]
    pub include_exits: bool,
    #[serde(default)]
    pub dataset: QueryDataset,
}

fn default_query_limit() -> u32 {
    200
}

/// Structured query response always carrying an explicit `truncated: bool`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShimQueryResult {
    pub results: Vec<Value>,
    pub row_count: u64,
    pub total_count: u64,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordLeadParams {
    pub entity_type: String,
    pub entity_value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mitre_technique: Option<String>,
    #[serde(default)]
    pub signals: Vec<String>,
    #[serde(default)]
    pub evidence_event_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub narrative: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoteTrailParams {
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordKnowledgeParams {
    pub category: String,
    pub subject: String,
    pub fact: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
    #[serde(default)]
    pub evidence_event_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_days: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordSuppressionParams {
    pub entity_type: String,
    pub entity_value: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_days: Option<i64>,
    #[serde(default)]
    pub evidence_event_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProposeDetectionParams {
    pub title: String,
    pub query: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mitre_technique: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rationale: Option<String>,
    #[serde(default)]
    pub evidence_event_ids: Vec<String>,
}

/// Response returned by the supervisor UDS server to `nano-shim`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ShimResponse {
    Ok {
        data: Value,
    },
    Error {
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
    },
}

impl ShimResponse {
    pub fn error(message: impl Into<String>) -> Self {
        Self::Error {
            message: message.into(),
            code: None,
        }
    }

    pub fn coded_error(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Error {
            message: message.into(),
            code: Some(code.into()),
        }
    }
}

/// Validate a [`RecordLeadParams`] shape upfront before recording.
pub fn validate_record_lead(p: &RecordLeadParams) -> Result<(), String> {
    let et = p.entity_type.trim().to_ascii_lowercase();
    if et.is_empty() {
        return Err("entity_type is required".to_string());
    }
    if !VALID_ENTITY_TYPES.contains(&et.as_str()) {
        return Err(format!(
            "invalid entity_type '{}'; expected one of: {}",
            p.entity_type,
            VALID_ENTITY_TYPES.join(", ")
        ));
    }
    if p.entity_value.trim().is_empty() {
        return Err("entity_value must be non-empty".to_string());
    }
    if p.entity_value.chars().count() > 512 {
        return Err("entity_value exceeds 512 characters".to_string());
    }
    if p.signals.is_empty() {
        return Err("at least one stable signal identifier is required in signals".to_string());
    }
    if p.signals.iter().any(|s| s.trim().is_empty()) {
        return Err("signals must not contain empty strings".to_string());
    }
    if let Some(tech) = &p.mitre_technique {
        let t = tech.trim();
        if !t.is_empty() && !t.starts_with('T') && !t.starts_with("TA") {
            return Err(format!(
                "mitre_technique '{t}' must be an ATT&CK id like T1059 or T1059.001"
            ));
        }
    }
    Ok(())
}

pub fn validate_note_trail(p: &NoteTrailParams) -> Result<(), String> {
    if p.note.trim().is_empty() {
        return Err("note must be non-empty".to_string());
    }
    if p.note.chars().count() > 4_000 {
        return Err("note exceeds 4000 characters".to_string());
    }
    Ok(())
}

pub fn validate_record_knowledge(p: &RecordKnowledgeParams) -> Result<(), String> {
    if p.category.trim().is_empty() {
        return Err("category must be non-empty".to_string());
    }
    if p.subject.trim().is_empty() {
        return Err("subject must be non-empty".to_string());
    }
    if p.fact.trim().is_empty() {
        return Err("fact must be non-empty".to_string());
    }
    if let Some(conf) = p.confidence {
        if !(0.0..=1.0).contains(&conf) || !conf.is_finite() {
            return Err("confidence must be between 0.0 and 1.0".to_string());
        }
    }
    Ok(())
}

pub fn validate_record_suppression(p: &RecordSuppressionParams) -> Result<(), String> {
    let et = p.entity_type.trim().to_ascii_lowercase();
    if et.is_empty() || !VALID_ENTITY_TYPES.contains(&et.as_str()) {
        return Err(format!(
            "invalid entity_type '{}'; expected one of: {}",
            p.entity_type,
            VALID_ENTITY_TYPES.join(", ")
        ));
    }
    if p.entity_value.trim().is_empty() {
        return Err("entity_value must be non-empty".to_string());
    }
    if p.reason.trim().is_empty() {
        return Err("reason must be non-empty".to_string());
    }
    if let Some(ttl) = p.ttl_days {
        if !(1..=30).contains(&ttl) {
            return Err("ttl_days must be between 1 and 30".to_string());
        }
    }
    Ok(())
}

pub fn validate_propose_detection(p: &ProposeDetectionParams) -> Result<(), String> {
    if p.title.trim().is_empty() {
        return Err("title must be non-empty".to_string());
    }
    if p.query.trim().is_empty() {
        return Err("query (nPL) must be non-empty".to_string());
    }
    if let Some(sev) = &p.severity {
        let lower = sev.trim().to_ascii_lowercase();
        if !matches!(lower.as_str(), "critical" | "high" | "medium" | "low" | "info") {
            return Err(format!(
                "invalid severity '{sev}'; expected critical, high, medium, low, or info"
            ));
        }
    }
    Ok(())
}

/// Validate a vendor-agnostic SOAR action identifier in `<pack>.<action>` form.
pub fn validate_action_name(action: &str) -> Result<(&str, &str), String> {
    let trimmed = action.trim();
    if trimmed.is_empty() {
        return Err("action must be non-empty (expected <pack>.<action>)".to_string());
    }
    if trimmed.len() > 128 {
        return Err("action name exceeds 128 characters".to_string());
    }
    let Some((pack, act)) = trimmed.split_once('.') else {
        return Err(format!(
            "invalid action '{trimmed}'; expected '<pack>.<action>' format"
        ));
    };
    if pack.is_empty() || act.is_empty() {
        return Err(format!(
            "invalid action '{trimmed}'; pack and action segments must be non-empty"
        ));
    }
    if !pack
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(format!(
            "invalid action pack '{pack}'; only [A-Za-z0-9_-] characters are allowed"
        ));
    }
    if act.contains("..")
        || act.starts_with('.')
        || act.ends_with('.')
        || !act
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(format!(
            "invalid action name '{act}'; only [A-Za-z0-9._-] without '..' are allowed"
        ));
    }
    Ok((pack, act))
}

/// Validate that SOAR action inputs are a JSON object.
pub fn validate_action_inputs(inputs: &Value) -> Result<(), String> {
    if !inputs.is_object() {
        return Err("action inputs must be a JSON object".to_string());
    }
    Ok(())
}

/// Validate a `ShimRequest::ActionRun` payload.
pub fn validate_action_run(action: &str, inputs: &Value) -> Result<(), String> {
    validate_action_name(action)?;
    validate_action_inputs(inputs)?;
    Ok(())
}

/// Validate a `ShimRequest::ActionPropose` payload.
pub fn validate_action_propose(
    action: &str,
    inputs: &Value,
    rationale: &str,
) -> Result<(), String> {
    validate_action_name(action)?;
    validate_action_inputs(inputs)?;
    if rationale.trim().is_empty() {
        return Err("rationale must be non-empty when proposing a SOAR action".to_string());
    }
    if rationale.chars().count() > 4_000 {
        return Err("rationale exceeds 4000 characters".to_string());
    }
    Ok(())
}

/// Validate a remote artifact identifier before interpolating into a URL path segment.
pub fn validate_artifact_id(artifact_id: &str) -> Result<&str, String> {
    let trimmed = artifact_id.trim();
    if trimmed.is_empty() {
        return Err("artifact_id must be non-empty".to_string());
    }
    if trimmed.len() > 128 {
        return Err("artifact_id exceeds 128 characters".to_string());
    }
    if trimmed.contains("..")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(format!(
            "invalid artifact_id '{trimmed}'; contains disallowed characters"
        ));
    }
    Ok(trimmed)
}

/// Normalize and validate a 64-character lowercase hex SHA-256 digest.
pub fn normalize_sha256_hex(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "invalid SHA-256 hex digest (expected 64 hex chars, got length {})",
            trimmed.len()
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Sanitize a pack or action path component to strictly `[A-Za-z0-9_-]`.
pub fn sanitize_action_component(raw: &str, fallback: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_len));
    let mut prev_underscore = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' {
            out.push(ch);
            prev_underscore = false;
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
        if out.len() >= max_len {
            break;
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

/// Sanitize an untrusted remote artifact filename to strictly `[A-Za-z0-9._-]`,
/// containing no `/`, `\`, `..`, or NUL bytes, no leading dot, and capped at 64 chars.
pub fn sanitize_artifact_filename(raw: &str) -> String {
    // Strip any directory prefix (POSIX or Windows) and keep only the final non-empty segment.
    let basename = raw
        .split(['/', '\\'])
        .rfind(|seg| !seg.is_empty())
        .unwrap_or("");

    let mut sanitized: String = basename
        .chars()
        .filter(|&c| c != '\0')
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();

    while sanitized.contains("..") {
        sanitized = sanitized.replace("..", "_");
    }

    sanitized = sanitized
        .trim_start_matches(['.', '_'])
        .trim_end_matches('_')
        .to_string();

    if sanitized.len() > 64 {
        // Preserve short ASCII extension (<= 12 chars) if present; otherwise hard-cap at 64.
        if let Some(dot_idx) = sanitized.rfind('.') {
            let ext = &sanitized[dot_idx..];
            if ext.len() > 1 && ext.len() <= 12 && dot_idx > 0 {
                let stem_max = 64 - ext.len();
                let stem = sanitized[..stem_max].trim_end_matches('.');
                if !stem.is_empty() {
                    sanitized = format!("{stem}{ext}");
                } else {
                    sanitized.truncate(64);
                }
            } else {
                sanitized.truncate(64);
            }
        } else {
            sanitized.truncate(64);
        }
        while sanitized.contains("..") {
            sanitized = sanitized.replace("..", "_");
        }
        sanitized = sanitized
            .trim_start_matches(['.', '_'])
            .trim_end_matches(['.', '_'])
            .to_string();
    }

    if sanitized.is_empty() || sanitized == "." || sanitized == ".." {
        "artifact.bin".to_string()
    } else {
        sanitized
    }
}

/// Build the exact safe local artifact filename `<safe_pack>_<safe_action>_<sha8>_<safe_name>`.
pub fn build_safe_artifact_filename(
    action: &str,
    verified_sha256: &str,
    remote_filename: &str,
) -> Result<String, String> {
    let (pack, act) = validate_action_name(action)?;
    let sha = normalize_sha256_hex(verified_sha256)?;
    let safe_pack = sanitize_action_component(pack, "pack", 32);
    let safe_action = sanitize_action_component(act, "action", 32);
    let sha8 = &sha[..8];
    let safe_name = sanitize_artifact_filename(remote_filename);
    Ok(format!("{safe_pack}_{safe_action}_{sha8}_{safe_name}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn action_name_and_payload_validation() {
        assert_eq!(
            validate_action_name("edr.get_file").unwrap(),
            ("edr", "get_file")
        );
        assert_eq!(
            validate_action_name("cloud.iam.list_users").unwrap(),
            ("cloud", "iam.list_users")
        );
        assert!(validate_action_name("").is_err());
        assert!(validate_action_name("nodot").is_err());
        assert!(validate_action_name(".leading").is_err());
        assert!(validate_action_name("trailing.").is_err());
        assert!(validate_action_name("../evil.act").is_err());
        assert!(validate_action_name("pack.a..b").is_err());
        assert!(validate_action_name("pack.a/b").is_err());

        assert!(validate_action_inputs(&serde_json::json!({"host": "h1"})).is_ok());
        assert!(validate_action_inputs(&serde_json::json!(["not", "object"])).is_err());
        assert!(validate_action_propose("edr.isolate", &serde_json::json!({}), "   ").is_err());
        assert!(
            validate_action_propose("edr.isolate", &serde_json::json!({}), "Confirmed beacon")
                .is_ok()
        );
    }

    #[test]
    fn sanitize_artifact_filename_defeats_traversal_nul_and_oversize() {
        assert_eq!(sanitize_artifact_filename("../../etc/passwd"), "passwd");
        assert_eq!(
            sanitize_artifact_filename(r"C:\Windows\System32\cmd.exe"),
            "cmd.exe"
        );
        assert_eq!(
            sanitize_artifact_filename("evil..name\0.bin"),
            "evil_name.bin"
        );
        assert_eq!(sanitize_artifact_filename(".."), "artifact.bin");
        assert_eq!(sanitize_artifact_filename("..."), "artifact.bin");
        assert_eq!(sanitize_artifact_filename("\0\0/.."), "artifact.bin");
        assert_eq!(sanitize_artifact_filename(".hidden"), "hidden");

        let long_name = format!("{}.json", "a".repeat(90));
        let clean = sanitize_artifact_filename(&long_name);
        assert!(clean.len() <= 64, "len={}", clean.len());
        assert!(clean.ends_with(".json"), "clean={clean}");
        assert!(clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')));
        assert!(!clean.contains(".."));

        let sha = "a1b2c3d4".repeat(8);
        let full = build_safe_artifact_filename("edr.fetch_file", &sha, r"C:\Temp\a..b\run (1).bin")
            .unwrap();
        assert_eq!(full, "edr_fetch_file_a1b2c3d4_run__1_.bin");
        assert!(!full.contains('/'));
        assert!(!full.contains('\\'));
        assert!(!full.contains(".."));
    }

    #[test]
    fn shim_request_soar_variants_round_trip() {
        let list_json = serde_json::to_value(&ShimRequest::ActionList).unwrap();
        assert_eq!(list_json["op"], "action_list");

        let run_req = ShimRequest::ActionRun {
            action: "edr.get_host".to_string(),
            connection_id: Some("conn_1".to_string()),
            inputs: serde_json::json!({"hostname": "web-01"}),
        };
        let run_val = serde_json::to_value(&run_req).unwrap();
        assert_eq!(run_val["op"], "action_run");
        assert_eq!(run_val["action"], "edr.get_host");
        assert_eq!(run_val["connection_id"], "conn_1");
        let parsed: ShimRequest = serde_json::from_value(run_val).unwrap();
        assert!(matches!(parsed, ShimRequest::ActionRun { .. }));

        let prop_req = ShimRequest::ActionPropose {
            action: "edr.contain_host".to_string(),
            connection_id: None,
            inputs: serde_json::json!({"host_id": "h-99"}),
            rationale: "Active C2 beacon observed".to_string(),
            evidence_event_ids: vec!["evt_1".to_string()],
        };
        let prop_val = serde_json::to_value(&prop_req).unwrap();
        assert_eq!(prop_val["op"], "action_propose");
        assert_eq!(prop_val["rationale"], "Active C2 beacon observed");
        let parsed_prop: ShimRequest = serde_json::from_value(prop_val).unwrap();
        assert!(matches!(parsed_prop, ShimRequest::ActionPropose { .. }));
    }
}
