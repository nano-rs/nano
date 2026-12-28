// SPDX-License-Identifier: AGPL-3.0-or-later

//! Frozen shared data contracts across all `ocsf-forge` stages.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Outer transport envelope detected and stripped before inner format parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EnvelopeKind {
    #[default]
    None,
    AwsEventBridge,
    AzureEventHub,
    SplunkHec,
    SyslogPrefix,
    SingleMessageJson,
}

/// Inner wire syntax discovered by Stage-1 native VRL probes and structural inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DetectedFormat {
    #[default]
    Json,
    /// Native already-OCSF JSON payload (`class_uid > 0`, `category_uid > 0`, `type_uid > 0`,
    /// valid `time`, and `metadata` object). Deterministically compiled to a pass-through
    /// normalizer preserving all native OCSF fields without hardcoded `_disc_routes` (`NAN-6222`).
    NativeOcsf,
    Xml,
    ApacheCombined,
    ApacheCommon,
    ApacheError,
    NginxCombined,
    Syslog,
    Cef,
    Leef,
    KeyValue,
    JsonOrKv,
    /// Multi-line header/section-scoped key-value blocks (e.g. classic WinEventLog text,
    /// Snare, email headers, indented appliance diagnostics with repeated per-section keys).
    SectionKv,
    Csv { headers: Vec<String> },
    UnstructuredText,
}

/// Empirical type, null-rate, and value-shape profile for a single extracted field path.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FieldShapeProfile {
    /// Dot-joined path (e.g. `event_data.CommandLine` or `client_ip`).
    pub path: String,
    /// Exact path segments (e.g. `["event_data", "CommandLine"]`).
    pub path_segments: Vec<String>,
    /// Lowercased leaf segment name (e.g. `commandline`).
    pub leaf_name: String,
    pub total_seen: usize,
    pub non_empty_count: usize,
    pub null_rate: f64,
    pub distinct_count: usize,
    pub sample_values: Vec<String>,
    pub ip_ratio: f64,
    pub ip_port_ratio: f64,
    pub port_ratio: f64,
    pub int_ratio: f64,
    pub float_ratio: f64,
    pub bool_ratio: f64,
    pub rfc3339_ratio: f64,
    pub utc_space_ts_ratio: f64,
    pub epoch_ms_ratio: f64,
    #[serde(default)]
    pub epoch_ns_ratio: f64,
    pub epoch_sec_ratio: f64,
    #[serde(default)]
    pub date_only_ratio: f64,
    #[serde(default)]
    pub time_only_ratio: f64,
    pub email_ratio: f64,
    pub domain_user_ratio: f64,
    pub url_ratio: f64,
    pub url_path_ratio: f64,
    pub http_method_ratio: f64,
    pub http_status_ratio: f64,
    pub sha256_ratio: f64,
    pub kv_hash_ratio: f64,
    pub dns_qtype_ratio: f64,
    pub dns_rcode_ratio: f64,
    pub domain_ratio: f64,
    /// Distinct public eTLD+1 domains observed (high diversity signals external destinations, not internal device hostnames).
    pub public_etld1_count: usize,
    pub file_path_ratio: f64,
    pub win_path_ratio: f64,
    pub proto_ratio: f64,
    pub outcome_ratio: f64,
    pub is_array: bool,
}

/// Ranked candidate OCSF 1.9 class for a profiled sub-cluster.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClassCandidate {
    pub class_uid: u32,
    pub class_name: String,
    pub score: f64,
    pub rationale: String,
}

/// Structural template mined from unstructured text logs (Drain-style).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TextTemplate {
    pub template_id: usize,
    pub template: String,
    pub sample_count: usize,
    pub example_lines: Vec<String>,
}

/// One coherent event sub-cluster (either the whole feed or one discriminator branch like Sysmon `event_id = 1`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SubClusterProfile {
    pub cluster_id: String,
    /// Exact discriminator value for this branch (e.g. `"1"`, `"3"`, `"22"`), or `None` for single-class feeds.
    pub discriminator_value: Option<String>,
    pub sample_indices: Vec<usize>,
    pub sample_count: usize,
    pub fields: BTreeMap<String, FieldShapeProfile>,
    pub candidate_classes: Vec<ClassCandidate>,
    pub representative_samples: Vec<String>,
    pub templates: Vec<TextTemplate>,
    /// Deterministic profiler hints for LLM & offline backends (e.g., split `date`+`time`, vendor `%ASA-*` message IDs).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profile_hints: Vec<String>,
}

/// Complete Stage-1 deterministic profile of an input batch of raw samples.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FeedProfile {
    pub envelope: EnvelopeKind,
    pub format: DetectedFormat,
    pub total_samples: usize,
    /// Discriminator field path when conditional key mutual information detected multiplexed event types.
    pub discriminator_path: Option<Vec<String>>,
    /// Optional O(1) discriminator normalizer detected during profiling (e.g. GCP `/logs/`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discriminator_normalize: Option<crate::ir::DiscriminatorNormalize>,
    pub discriminator_mutual_info: f64,
    pub sub_clusters: Vec<SubClusterProfile>,
    pub unwrapped_samples: Vec<String>,
    pub raw_samples: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    Error,
    Warning,
}

/// Machine-readable diagnostic produced by any of the 5 verification gates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub gate: String,
    pub code: String,
    pub attribute_path: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggestion: Option<String>,
}

/// Offline validation output from the embedded OCSF 1.9.0 schema contract oracle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OcsfValidationResult {
    pub valid: bool,
    pub schema_version: String,
    pub errors: Vec<Diagnostic>,
    pub warnings: Vec<Diagnostic>,
}

/// Compact per-class schema reference card fed into compile-time synthesis.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClassGroundingCard {
    pub class_uid: u32,
    pub class_name: String,
    pub category_uid: u32,
    pub category_name: String,
    pub required_attributes: Vec<String>,
    pub recommended_attributes: Vec<String>,
    pub constraints_at_least_one: Vec<String>,
    pub constraints_just_one: Vec<String>,
    pub activity_enums: Vec<(u32, String)>,
    pub key_object_paths: Vec<(String, String)>,
    pub compact_prompt_text: String,
    /// OCSF profiles automatically matched against profiled feed fields (e.g. `cloud`, `container`, `security_control`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matched_profiles: Vec<String>,
    /// Dynamically matched optional and profile-gated OCSF leaf paths (`(dotted_path, type_and_enum_summary)`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dynamic_optional_paths: Vec<(String, String)>,
}

/// Exact LLM token accounting aggregated across all synthesis/repair rounds and shards.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenUsage {
    #[serde(default)]
    pub input_tokens: u64,
    #[serde(default)]
    pub output_tokens: u64,
    #[serde(default)]
    pub cache_read_tokens: u64,
    #[serde(default)]
    pub cache_creation_tokens: u64,
    #[serde(default)]
    pub llm_calls: u64,
}

impl TokenUsage {
    /// Total prompt + completion tokens (`input_tokens + output_tokens`).
    /// Cache read/creation counters are reported separately in `cache_read_tokens` and `cache_creation_tokens`.
    pub fn total_tokens(&self) -> u64 {
        self.input_tokens.saturating_add(self.output_tokens)
    }

    /// Accumulate another [`TokenUsage`] into `self` with saturating arithmetic.
    pub fn add_assign(&mut self, other: &TokenUsage) {
        self.input_tokens = self.input_tokens.saturating_add(other.input_tokens);
        self.output_tokens = self.output_tokens.saturating_add(other.output_tokens);
        self.cache_read_tokens = self.cache_read_tokens.saturating_add(other.cache_read_tokens);
        self.cache_creation_tokens = self
            .cache_creation_tokens
            .saturating_add(other.cache_creation_tokens);
        self.llm_calls = self.llm_calls.saturating_add(other.llm_calls);
    }
}

/// Aggregated result from the 5-Gate verification harness.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VerificationReport {
    pub passed: bool,
    pub gate1_compile_ok: bool,
    pub gate2_runtime_ok: bool,
    pub gate3_contract_ok: bool,
    pub gate4_linter_ok: bool,
    pub gate5_coverage_ok: bool,
    pub samples_tested: usize,
    pub samples_parsed_ok: usize,
    pub garbage_routed_to_base: bool,
    pub compile_us: u64,
    pub entity_coverage_score: f64,
    pub unmapped_ratio: f64,
    pub class_uid_distribution: BTreeMap<u32, usize>,
    pub errors: Vec<Diagnostic>,
    pub warnings: Vec<Diagnostic>,
    pub counterexample_diff: String,
    /// Up to 5 parsed OCSF output events captured during Gate-2 VRL execution for live preview.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parsed_samples: Vec<serde_json::Value>,
    /// Number of held-out samples evaluated during 80/20 holdout verification (`0` when `< 10` samples).
    #[serde(default)]
    pub holdout_tested: usize,
    /// Number of held-out samples parsed cleanly into non-Base OCSF events without runtime error.
    #[serde(default)]
    pub holdout_parsed_ok: usize,
}

/// Keys that may contain raw event previews or raw sample excerpts inside persisted
/// `verification_json` blobs and MUST be stripped before persistence or during GDPR erasure (`P0-09`).
const VERIFICATION_RAW_PREVIEW_KEYS: &[&str] = &[
    "parsed_samples",
    "sample_outputs",
    "raw_samples",
    "counterexample_diff",
];

impl VerificationReport {
    /// Return a persistence-safe copy of this verification report stripped of raw parsed event
    /// previews (`parsed_samples`) and raw sample-bearing counterexample diffs (`counterexample_diff`)
    /// so no production event PII is ever persisted in PostgreSQL `forged_parser_revisions.verification_json`
    /// while preserving all gate booleans, counts, ratios, class distribution, and structural diagnostics (`P0-09`).
    pub fn sanitized_for_persistence(&self) -> Self {
        let mut clean = self.clone();
        clean.parsed_samples.clear();
        clean.counterexample_diff.clear();
        for diag in &mut clean.errors {
            diag.message = crate::vrl_compiler::sanitize_golden_sample_raw(&diag.message);
            if let Some(ref mut sug) = diag.suggestion {
                *sug = crate::vrl_compiler::sanitize_golden_sample_raw(sug);
            }
        }
        for diag in &mut clean.warnings {
            diag.message = crate::vrl_compiler::sanitize_golden_sample_raw(&diag.message);
            if let Some(ref mut sug) = diag.suggestion {
                *sug = crate::vrl_compiler::sanitize_golden_sample_raw(sug);
            }
        }
        clean
    }
}

fn strip_preview_keys_recursive(val: &mut serde_json::Value) -> bool {
    let mut changed = false;
    match val {
        serde_json::Value::Object(map) => {
            for &key in VERIFICATION_RAW_PREVIEW_KEYS {
                if let Some(existing) = map.get(key) {
                    let is_empty_str = existing.as_str().is_some_and(str::is_empty);
                    let is_empty_arr = existing.as_array().is_some_and(Vec::is_empty);
                    if !is_empty_str && !is_empty_arr {
                        changed = true;
                    }
                    map.remove(key);
                }
            }
            for v in map.values_mut() {
                if strip_preview_keys_recursive(v) {
                    changed = true;
                }
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr.iter_mut() {
                if strip_preview_keys_recursive(item) {
                    changed = true;
                }
            }
        }
        _ => {}
    }
    changed
}

fn scrub_json_strings_recursive(
    val: &mut serde_json::Value,
    scrub: &dyn Fn(&mut String) -> bool,
) -> bool {
    let mut changed = false;
    match val {
        serde_json::Value::String(s) => {
            if scrub(s) {
                changed = true;
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr.iter_mut() {
                if scrub_json_strings_recursive(item, scrub) {
                    changed = true;
                }
            }
        }
        serde_json::Value::Object(map) => {
            for v in map.values_mut() {
                if scrub_json_strings_recursive(v, scrub) {
                    changed = true;
                }
            }
        }
        _ => {}
    }
    changed
}

/// Strip raw event previews (`parsed_samples`, `sample_outputs`, `raw_samples`,
/// `counterexample_diff`) and sanitize diagnostic message text from a `verification_json` value
/// before persisting it to PostgreSQL (`P0-09`).
pub fn sanitize_verification_json_for_persistence(val: &serde_json::Value) -> serde_json::Value {
    let mut clean = val.clone();
    strip_preview_keys_recursive(&mut clean);
    if let Some(obj) = clean.as_object_mut() {
        for field in ["errors", "warnings"] {
            if let Some(arr) = obj.get_mut(field).and_then(serde_json::Value::as_array_mut) {
                for item in arr.iter_mut() {
                    for text_key in ["message", "suggestion"] {
                        if let Some(msg) = item
                            .get(text_key)
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_owned)
                        {
                            let sanitized = crate::vrl_compiler::sanitize_golden_sample_raw(&msg);
                            if sanitized != msg {
                                if let Some(iobj) = item.as_object_mut() {
                                    iobj.insert(
                                        text_key.to_string(),
                                        serde_json::Value::String(sanitized),
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    clean
}

/// Scrub a persisted `verification_json` value in place during GDPR erasure: drops all raw
/// preview fields (`parsed_samples`, `sample_outputs`, `raw_samples`, `counterexample_diff`) AND
/// applies `scrub` recursively across every remaining string value (`P0-09`).
/// Returns `true` if `val` was modified.
pub fn scrub_verification_json_value(
    val: &mut serde_json::Value,
    scrub: &dyn Fn(&mut String) -> bool,
) -> bool {
    let stripped = strip_preview_keys_recursive(val);
    let scrubbed = scrub_json_strings_recursive(val, scrub);
    stripped || scrubbed
}

/// Final verified artifact emitted by [`crate::cegis::ForgeEngine`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForgeArtifact {
    pub parser_name: String,
    pub source_type: String,
    pub ocsf_version: String,
    pub ir: crate::ir::OcsfParserIr,
    pub parser_vrl: String,
    pub parser_yaml: String,
    pub verification: VerificationReport,
    pub rounds_used: usize,
    pub backend_used: String,
    pub profile: FeedProfile,
    /// Exact LLM token accounting aggregated across all synthesis rounds and shards.
    #[serde(default)]
    pub token_usage: TokenUsage,
    /// Number of synthesis shards executed (`1` for single-shot, `> 1` for sharded synthesis).
    #[serde(default)]
    pub shards_synthesized: usize,
    /// Count of distinct non-envelope canonical OCSF leaf paths mapped across the feed.
    #[serde(default)]
    pub distinct_ocsf_paths_mapped: usize,
    /// Optional additive evolution summary populated when synthesis evolved an existing prior IR.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub additive_summary: Option<crate::ir::AdditiveMergeSummary>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn astra_r2_p0_09_verification_report_sanitized_for_persistence_and_gdpr_scrub() {
        let pii_email = "alice.secret@customer-corp.example";
        let custom_subject = "SUBJ_HANDLE_88421";
        let report = VerificationReport {
            passed: true,
            gate1_compile_ok: true,
            gate2_runtime_ok: true,
            gate3_contract_ok: true,
            gate4_linter_ok: true,
            gate5_coverage_ok: true,
            samples_tested: 2,
            samples_parsed_ok: 2,
            holdout_tested: 0,
            holdout_parsed_ok: 0,
            garbage_routed_to_base: true,
            entity_coverage_score: 0.95,
            unmapped_ratio: 0.05,
            compile_us: 120,
            class_uid_distribution: BTreeMap::from([(4001, 2)]),
            errors: vec![Diagnostic {
                gate: "gate3_contract".to_string(),
                code: "TEST_ERR".to_string(),
                attribute_path: "actor.user.email_addr".to_string(),
                message: format!("unexpected value for {pii_email} tag={custom_subject}"),
                suggestion: Some(format!("sanitize {pii_email}")),
            }],
            warnings: vec![Diagnostic {
                gate: "gate4_linter".to_string(),
                code: "TEST_WARN".to_string(),
                attribute_path: "raw_data".to_string(),
                message: format!("raw sample saw {pii_email}"),
                suggestion: None,
            }],
            counterexample_diff: format!("diff raw_data: {pii_email} {custom_subject}"),
            parsed_samples: vec![serde_json::json!({
                "class_uid": 4001,
                "raw_data": format!("{{\"user\":\"{pii_email}\",\"tag\":\"{custom_subject}\"}}"),
            })],
        };

        // 1. Persistence sanitization drops `parsed_samples` & `counterexample_diff` and redacts PII.
        let persisted = report.sanitized_for_persistence();
        assert!(persisted.parsed_samples.is_empty());
        assert!(persisted.counterexample_diff.is_empty());
        let persisted_json = serde_json::to_value(&persisted).unwrap();
        assert!(persisted_json.get("parsed_samples").is_none());
        let persisted_str = serde_json::to_string(&persisted_json).unwrap();
        assert!(!persisted_str.contains(pii_email), "PII leaked into persisted report: {persisted_str}");

        // 2. Arbitrary JSON persistence sanitizer strips legacy preview keys too.
        let raw_json = serde_json::json!({
            "passed": true,
            "parsed_samples": [{"raw_data": pii_email}],
            "sample_outputs": [{"raw": custom_subject}],
            "raw_samples": [pii_email],
            "counterexample_diff": format!("bad {pii_email}"),
            "errors": [{"message": format!("seen {pii_email} and {custom_subject}")}],
        });
        let clean_json = sanitize_verification_json_for_persistence(&raw_json);
        assert!(clean_json.get("parsed_samples").is_none());
        assert!(clean_json.get("sample_outputs").is_none());
        assert!(clean_json.get("raw_samples").is_none());
        assert!(clean_json.get("counterexample_diff").is_none());
        assert!(!serde_json::to_string(&clean_json).unwrap().contains(pii_email));

        // 3. GDPR scrub removes legacy preview keys AND scrubs custom subject handles in-place.
        let mut legacy_row = raw_json.clone();
        let changed = scrub_verification_json_value(&mut legacy_row, &|s: &mut String| {
            let mut hit = false;
            if s.contains(custom_subject) {
                *s = s.replace(custom_subject, "REDACTED_GDPR");
                hit = true;
            }
            if s.contains(pii_email) {
                *s = s.replace(pii_email, "REDACTED_GDPR");
                hit = true;
            }
            hit
        });
        assert!(changed);
        let after = serde_json::to_string(&legacy_row).unwrap();
        assert!(!after.contains(pii_email));
        assert!(!after.contains(custom_subject));
        assert!(legacy_row.get("parsed_samples").is_none());
        assert!(legacy_row.get("sample_outputs").is_none());
    }
}
