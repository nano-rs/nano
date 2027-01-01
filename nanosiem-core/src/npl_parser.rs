// SPDX-License-Identifier: AGPL-3.0-or-later

//! nPL (nano Pipe Language) rule parser
//!
//! Parses nPL detection rules with YAML frontmatter and extracts metadata,
//! source types, and required fields for coverage analysis.

use regex::Regex;
use serde::Deserialize;
use thiserror::Error;

use crate::models::detection_rule::CanaryEventFixture;

/// Errors from nPL parsing
#[derive(Debug, Error)]
pub enum NplParseError {
    #[error("YAML parse error: {0}")]
    Yaml(#[from] serde_yaml::Error),

    #[error("Missing frontmatter delimiter")]
    MissingFrontmatter,

    #[error("Missing required field: {0}")]
    MissingField(String),
}

/// A parsed nPL detection rule
#[derive(Debug, Clone)]
pub struct NplRule {
    pub title: String,
    pub description: Option<String>,
    pub author: Option<String>,
    pub severity: Option<String>,
    pub mode: Option<String>,
    pub detection_mode: Option<String>,
    pub schedule: Option<String>,
    pub lookback: Option<String>,
    pub mitre_tactics: Vec<String>,
    pub mitre_techniques: Vec<String>,
    pub tags: Vec<String>,
    pub ai_triage_hints: Option<AiTriageHints>,
    /// Synthetic OCSF 1.10 canary attack fixtures declared in YAML frontmatter (NAN-6444).
    /// `None` when the frontmatter omits `canary_events` (preserving existing DB fixtures on re-import);
    /// `Some(vec![])` when `canary_events: []` is explicitly declared (clearing DB fixtures).
    pub canary_events: Option<Vec<CanaryEventFixture>>,
    /// Target folder for the rule (Network, Identity, Endpoint, Cloud, Uncategorized)
    pub folder: Option<String>,
    /// Optional RFC3339 expiration timestamp for a time-bounded rule exception (NAN-6447)
    pub exception_expires_at: Option<String>,
    /// The nPL query (everything after the frontmatter)
    pub query: String,
    /// Source types extracted from the query
    pub source_types: Vec<String>,
    /// UDM fields referenced in the query
    pub required_fields: Vec<String>,
}

/// AI triage hints for alert analysis
#[derive(Debug, Clone, Deserialize, Default)]
pub struct AiTriageHints {
    #[serde(default)]
    pub ignore_when: Vec<String>,
    #[serde(default)]
    pub suspicious_when: Vec<String>,
    #[serde(default)]
    pub context: Option<String>,
}

/// Raw YAML frontmatter structure
#[derive(Debug, Deserialize)]
struct RawNplFrontmatter {
    title: String,
    description: Option<String>,
    author: Option<String>,
    severity: Option<String>,
    mode: Option<String>,
    detection_mode: Option<String>,
    schedule: Option<String>,
    lookback: Option<String>,
    #[serde(default)]
    mitre_tactics: Vec<String>,
    #[serde(default)]
    mitre_techniques: Vec<String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    ai_triage_hints: Option<AiTriageHints>,
    #[serde(default)]
    canary_events: Option<Vec<CanaryEventFixture>>,
    /// Target folder for the rule (Network, Identity, Endpoint, Cloud, Uncategorized)
    folder: Option<String>,
    /// Optional RFC3339 expiration timestamp for a time-bounded rule exception (NAN-6447)
    #[serde(default)]
    exception_expires_at: Option<String>,
}

/// Parse an nPL rule from YAML frontmatter + query content
pub fn parse_npl(content: &str) -> Result<NplRule, NplParseError> {
    // Split frontmatter from query
    // Format: ---\n<yaml>\n---\n<query>
    let content = content.trim();

    if !content.starts_with("---") {
        return Err(NplParseError::MissingFrontmatter);
    }

    // Find the closing ---
    let rest = &content[3..].trim_start_matches('\n');
    let end_idx = rest
        .find("\n---")
        .ok_or(NplParseError::MissingFrontmatter)?;

    let yaml_content = &rest[..end_idx];
    let query = rest[end_idx + 4..].trim().to_string();

    // Parse the YAML frontmatter
    let frontmatter: RawNplFrontmatter = crate::yaml_budget::from_str(yaml_content)?;

    // Extract source types from the query
    let source_types = extract_source_types(&query);

    // Extract required fields from the query
    let required_fields = extract_required_fields(&query);

    Ok(NplRule {
        title: frontmatter.title,
        description: frontmatter.description,
        author: frontmatter.author,
        severity: frontmatter.severity,
        mode: frontmatter.mode,
        detection_mode: frontmatter.detection_mode,
        schedule: frontmatter.schedule,
        lookback: frontmatter.lookback,
        mitre_tactics: frontmatter.mitre_tactics,
        mitre_techniques: frontmatter.mitre_techniques,
        tags: frontmatter.tags,
        ai_triage_hints: frontmatter.ai_triage_hints,
        canary_events: frontmatter.canary_events,
        folder: frontmatter.folder,
        exception_expires_at: frontmatter.exception_expires_at,
        query,
        source_types,
        required_fields,
    })
}

/// Extract the log sources an nPL query restricts itself to.
///
/// Matches both spellings and both shapes, with the value bare, double- or
/// single-quoted:
///   source_type=windows_sysmon                     (UDM)
///   source_type="windows_sysmon" OR source_type=…  (UDM)
///   metadata.log_source="windows_sysmon"           (OCSF)
///   metadata.log_source = 'aws_cloudtrail'         (OCSF)
///   metadata.log_source IN ("windows_sysmon", …)   (OCSF)
///
/// NAN-2361: this recognised only the UDM `source_type=` spelling, so every
/// OCSF rule reported no sources and the repository browser rendered "-" for
/// all of them. Measured on the 144 rules synced from nano-rs/rules
/// (`ocsf-1.9`): 63 use `metadata.log_source=`, 21 use `metadata.log_source
/// IN (…)`, and NONE use `source_type=` — so the extractor matched nothing at
/// all on that content.
///
/// A rule that genuinely constrains no log source still yields an empty list;
/// "-" is the honest answer there (class_uid-only rules are the common case).
pub fn extract_source_types(query: &str) -> Vec<String> {
    let mut source_types = Vec::new();
    let mut push = |value: &str| {
        let value = value.trim().trim_matches('"').trim_matches('\'').to_lowercase();
        if !value.is_empty() && !source_types.contains(&value) {
            source_types.push(value);
        }
    };

    // `<field> = "value"` — the field is either UDM's `source_type`/`sourcetype`
    // or OCSF's `log_source`, optionally under its `metadata.` prefix.
    let equality =
        Regex::new(r#"(?i)(?:metadata\.)?(?:log_source|source_?type)\s*=\s*["']?([a-zA-Z0-9_.-]+)["']?"#)
            .unwrap();
    for cap in equality.captures_iter(query) {
        if let Some(value) = cap.get(1) {
            push(value.as_str());
        }
    }

    // `<field> IN ("a", "b")` — one clause carrying several sources.
    let in_list =
        Regex::new(r#"(?i)(?:metadata\.)?(?:log_source|source_?type)\s+IN\s*\(([^)]*)\)"#).unwrap();
    for cap in in_list.captures_iter(query) {
        if let Some(list) = cap.get(1) {
            for item in list.as_str().split(',') {
                push(item);
            }
        }
    }

    source_types
}

/// Common UDM fields `extract_required_fields` looks for.
const UDM_FIELDS: &[&str] = &[
    // Core identifiers
    "event_type",
    "action", // legacy synonym for event_type
    "status",
    "result",
    // Network
    "src_ip",
    "dest_ip",
    "src_port",
    "dest_port",
    "src_host",
    "dest_host",
    "protocol",
    "bytes_in",
    "bytes_out",
    "packets_in",
    "packets_out",
    "url",
    "url_domain",
    "url_path",
    "url_query",
    // Process
    "process_name",
    "process_path",
    "process_hash",
    "process_id",
    "process_guid",
    "command_line",
    "parent_command_line",
    "parent_process_path",
    "parent_process_id",
    // File
    "file_path",
    "file_name",
    "file_hash",
    "file_size",
    "file_action",
    // User/Auth
    "user",
    "user_id",
    "user_domain",
    "user_type",
    "target_user",
    "target_user_id",
    "target_user_domain",
    "auth_type",
    "auth_result",
    "logon_type",
    // DNS
    "query",
    "query_type",
    "answer",
    "answer_type",
    // Registry (Windows)
    "registry_key",
    "registry_value",
    "registry_data",
    // Enrichment fields
    "enriched_src_country",
    "enriched_dest_country",
    "enriched_src_asn",
    "enriched_dest_asn",
    "enriched_src_city",
    "enriched_dest_city",
    // Prevalence fields
    "prevalence_file_hash",
    "prevalence_process_hash",
    "prevalence_dest_domain",
    "prevalence_dest_ip",
    "prevalence_min",
    // Email
    "subject",
    "sender",
    "recipient",
    "attachment_name",
    "attachment_hash",
    // Cloud
    "cloud_provider",
    "cloud_region",
    "cloud_account_id",
    "resource_type",
    "resource_id",
    "resource_name",
    // Generic
    "user_agent",
    "http_method",
    "http_status",
    "session_id",
    "transaction_id",
];

/// One compiled matcher per UDM field, built once (sync re-derives
/// `requires_fields` for every unchanged rule, NAN-5869).
///
/// A field reference: `field=`, `field!=`, `field CONTAINS|IN|NOT|LIKE`, or a
/// name in a `by` / `fields(...)` list. The name must start a reference: `\b`
/// alone also matched the LAST segment of an OCSF path (`traffic.bytes_out >`,
/// `email.subject!=`), so OCSF rules reported UDM names they never use. Nor
/// may it be the FIRST segment of one (`by user.name`), and a `by` /
/// `fields(...)` list ends at the next `|` or `)`.
fn udm_field_patterns() -> &'static [(&'static str, Regex)] {
    use std::sync::OnceLock;
    static PATTERNS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        let start = r"(?:^|[^.\w])";
        let end = r"(?:$|[^.\w])";
        UDM_FIELDS
            .iter()
            .map(|field| {
                let f = regex::escape(field);
                let pattern = format!(
                    r"(?i){start}{f}\s*[=!<>]|{start}{f}\s+(?:CONTAINS|IN|NOT|LIKE)|\bby\s+(?:[^|)]*{start})?{f}{end}|fields\s*\((?:[^|)]*{start})?{f}{end}"
                );
                (*field, Regex::new(&pattern).expect("UDM field pattern compiles"))
            })
            .collect()
    })
}

/// Extract UDM field names referenced in the query
pub fn extract_required_fields(query: &str) -> Vec<String> {
    use std::sync::OnceLock;
    static QUOTED: OnceLock<Regex> = OnceLock::new();
    let mut fields = Vec::new();

    // Quoted values are data, never field references (`CONTAINS "user=admin"`).
    let quoted = QUOTED.get_or_init(|| Regex::new(r#""(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'"#).unwrap());
    let query_lower = quoted.replace_all(&query.to_lowercase(), "\"\"").into_owned();

    for (field, re) in udm_field_patterns() {
        if re.is_match(&query_lower) && !fields.contains(&field.to_string()) {
            fields.push(field.to_string());
        }
    }

    // NAN-5271 #28: OCSF rules name OCSF paths (`process.cmd_line`,
    // `class_uid`), which the UDM list above never matched — so every OCSF
    // rule looked field-free. Add the native OCSF field references too.
    for field in extract_ocsf_field_refs(query) {
        if !fields.contains(&field) {
            fields.push(field);
        }
    }

    fields
}

/// Routing and bookkeeping names: they select rows, they are not fields a
/// source can lack.
const NON_REQUIRED_FIELD_TOKENS: &[&str] = &[
    "source_type",
    "sourcetype",
    "metadata.log_source",
    "timestamp",
    "_time",
    "time",
    "time_dt",
    "_inserted_at",
    "id",
];

/// OCSF field paths the query filters or groups on (NAN-5271 #28).
///
/// A token counts when the OCSF profile knows it under its own name: a
/// promoted column (`class_uid`, `actor.user.name`) or a dotted attribute of
/// the stored `event` object. UDM-name aliases (`src_ip`) are left to the UDM
/// list in [`extract_required_fields`], so a UDM rule gains no OCSF fields.
fn extract_ocsf_field_refs(query: &str) -> Vec<String> {
    use std::sync::OnceLock;
    static QUOTED: OnceLock<Regex> = OnceLock::new();
    static COMPARISON: OnceLock<Regex> = OnceLock::new();
    static BY_LIST: OnceLock<Regex> = OnceLock::new();
    static PROFILE: OnceLock<crate::schema::OcsfProfile> = OnceLock::new();

    let quoted = QUOTED.get_or_init(|| Regex::new(r#""(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'"#).unwrap());
    let comparison = COMPARISON.get_or_init(|| {
        Regex::new(
            r"(?i)(?:^|[^A-Za-z0-9_.])([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)\s*(?:!=|<=|>=|=|<|>|\s+(?:NOT\s+)?(?:IN|LIKE|CONTAINS)\b)",
        )
        .unwrap()
    });
    let by_list =
        BY_LIST.get_or_init(|| Regex::new(r"(?i)\bby\s+([A-Za-z0-9_.,\s]+?)\s*(?:\||$)").unwrap());
    let profile = PROFILE.get_or_init(crate::schema::OcsfProfile::new);

    // Quoted values can hold anything (`"a=b"`); drop them before matching.
    let stripped = quoted.replace_all(query, "\"\"");

    let mut tokens: Vec<String> = comparison
        .captures_iter(&stripped)
        .map(|c| c[1].to_ascii_lowercase())
        .collect();
    for caps in by_list.captures_iter(&stripped) {
        tokens.extend(
            caps[1]
                .split(|c: char| c == ',' || c.is_whitespace())
                .filter(|t| !t.is_empty())
                .map(str::to_ascii_lowercase),
        );
    }

    let mut out: Vec<String> = Vec::new();
    for token in tokens {
        if out.contains(&token) || !is_ocsf_field_token(profile, &token) {
            continue;
        }
        out.push(token);
    }
    out
}

fn is_ocsf_field_token(profile: &crate::schema::OcsfProfile, token: &str) -> bool {
    use crate::schema::{FieldResolution, SchemaProfile};
    if NON_REQUIRED_FIELD_TOKENS.contains(&token) || !profile.is_known_field(token) {
        return false;
    }
    match profile.resolve(token) {
        FieldResolution::ExplicitColumn(col) => col == token,
        FieldResolution::JsonPath { .. } | FieldResolution::ArrayElement { .. } => {
            token.contains('.')
        }
        _ => false,
    }
}

/// Validate source types against available source types in the environment
#[derive(Debug, Clone)]
pub struct SourceTypeValidation {
    /// Source types required by the rule
    pub required: Vec<String>,
    /// Source types available in the environment
    pub available: Vec<String>,
    /// Source types that are missing
    pub missing: Vec<String>,
    /// Whether all required source types are available
    pub is_valid: bool,
    /// Suggestions for alternative source types
    pub suggestions: Vec<SourceTypeSuggestion>,
}

#[derive(Debug, Clone)]
pub struct SourceTypeSuggestion {
    pub missing_type: String,
    pub suggested_type: String,
    pub reason: String,
}

/// Validate that required source types are available
pub fn validate_source_types(required: &[String], available: &[String]) -> SourceTypeValidation {
    let available_lower: Vec<String> = available.iter().map(|s| s.to_lowercase()).collect();

    let mut missing = Vec::new();
    let mut suggestions = Vec::new();

    for req in required {
        let req_lower = req.to_lowercase();
        if !available_lower.contains(&req_lower) {
            missing.push(req.clone());

            // Try to suggest alternatives
            if let Some(suggestion) = suggest_alternative(&req_lower, &available_lower) {
                suggestions.push(SourceTypeSuggestion {
                    missing_type: req.clone(),
                    suggested_type: suggestion.0,
                    reason: suggestion.1,
                });
            }
        }
    }

    SourceTypeValidation {
        required: required.to_vec(),
        available: available.to_vec(),
        missing: missing.clone(),
        is_valid: missing.is_empty(),
        suggestions,
    }
}

/// Suggest alternative source types based on common mappings
fn suggest_alternative(missing: &str, available: &[String]) -> Option<(String, String)> {
    // Common source type aliases/alternatives
    let alternatives: &[(&[&str], &str)] = &[
        // Windows sources
        (
            &["windows_sysmon", "sysmon"],
            "Process/file/network monitoring",
        ),
        (
            &["windows_security", "wineventlog:security"],
            "Windows Security events",
        ),
        (&["windows_powershell", "powershell"], "PowerShell logging"),
        (
            &[
                "endpoint_edr",
                "edr",
                "crowdstrike",
                "defender_atp",
                "carbon_black",
            ],
            "Endpoint detection",
        ),
        (&["endpoint_process", "process_creation"], "Process events"),
        // Network sources
        (
            &["firewall", "paloalto", "fortinet", "checkpoint"],
            "Firewall logs",
        ),
        (&["proxy", "squid", "zscaler", "bluecoat"], "Web proxy logs"),
        (&["dns", "dns_query"], "DNS query logs"),
        (
            &["network_flow", "netflow", "zeek_conn"],
            "Network flow data",
        ),
        // Auth sources
        (
            &["auth_logs", "okta", "azure_ad", "auth0"],
            "Authentication logs",
        ),
        // Cloud sources
        (&["aws_cloudtrail", "cloudtrail"], "AWS audit logs"),
        (&["azure_activity", "azure_audit"], "Azure audit logs"),
        (&["gcp_audit", "gcp_logging"], "GCP audit logs"),
    ];

    for (group, description) in alternatives {
        if group.contains(&missing) {
            // Check if any alternative is available
            for alt in *group {
                if *alt != missing && available.contains(&alt.to_string()) {
                    return Some((alt.to_string(), description.to_string()));
                }
            }
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ocsf_path_suffixes_are_not_udm_fields() {
        // NAN-5869: `traffic.bytes_out` / `email.subject` reported the UDM
        // names `bytes_out` / `subject`.
        let q = r#"class_uid=4002 | where email.subject!="" AND traffic.bytes_out > 5000000
| stats count by email.subject"#;
        let fields = extract_required_fields(q);
        assert!(!fields.contains(&"bytes_out".to_string()), "{fields:?}");
        assert!(!fields.contains(&"subject".to_string()), "{fields:?}");
        // UDM references still count, at the start, after an operator, in
        // `by` lists and `fields(...)`.
        let udm = extract_required_fields("bytes_out>1 | where (subject=\"x\") | stats count by user, src_ip");
        for f in ["bytes_out", "subject", "user", "src_ip"] {
            assert!(udm.contains(&f.to_string()), "{f} missing from {udm:?}");
        }
        assert!(extract_required_fields("| table fields(src_ip)").contains(&"src_ip".to_string()));
        // Nor the FIRST segment of an OCSF path, nor anything quoted, nor a
        // `by` list running on past its pipe.
        for q in [
            "class_uid=3002 | stats count by user.name",
            "class_uid=4003 | stats count by query.hostname, src_endpoint.ip",
            "class_uid=4002 | stats dc(x) by url.url_string",
            "class_uid=3002 | table fields(user.name)",
            r#"class_uid=1007 | where process.cmd_line CONTAINS "user=admin""#,
            r#"class_uid=1007 | stats count by device.hostname | where message CONTAINS "subject""#,
        ] {
            let got = extract_required_fields(q);
            for bogus in ["user", "query", "url", "subject"] {
                assert!(!got.contains(&bogus.to_string()), "{q}: {got:?}");
            }
        }
        assert!(extract_required_fields("stats count by user | head 5").contains(&"user".to_string()));
    }

    #[test]
    fn test_parse_npl_rule() {
        let content = r#"---
title: test_rule
description: A test detection rule
severity: high
mitre_tactics:
  - TA0001
tags:
  - test
---
source_type=windows_sysmon OR source_type=endpoint_edr
| where action="process_create"
| where process_name="cmd.exe"
"#;

        let rule = parse_npl(content).unwrap();
        assert_eq!(rule.title, "test_rule");
        assert_eq!(rule.severity, Some("high".to_string()));
        assert_eq!(rule.source_types, vec!["windows_sysmon", "endpoint_edr"]);
        assert!(rule.required_fields.contains(&"action".to_string()));
        assert!(rule.required_fields.contains(&"process_name".to_string()));
    }

    #[test]
    fn test_parse_npl_rule_with_block_scalar_description() {
        let content = r#"---
title: agent_nano_edge_waf_bypass_exp_auth_surface_burst_social_signin
description: |-
  A single source IP making six or more requests to /api/auth/get-session.

  Agent detection written by hunt Nano Edge WAF Bypass Hunt (pb_abc) from finding lead_xyz on 2026-12-27. Live only: it never alerts.
author: "hunt:nano_edge_waf_bypass_exp"
severity: high
mode: live
detection_mode: scheduled
tags:
  - agent-authored
  - hunt:nano_edge_waf_bypass_exp
---
class_uid=4002 http_response.code=200 | stats count by src_endpoint.ip | where count >= 6
"#;

        let rule = parse_npl(content).unwrap();
        assert_eq!(
            rule.description.as_deref(),
            Some(
                "A single source IP making six or more requests to /api/auth/get-session.\n\n\
                 Agent detection written by hunt Nano Edge WAF Bypass Hunt (pb_abc) from finding lead_xyz on 2026-12-27. Live only: it never alerts."
            )
        );
        assert_eq!(rule.author.as_deref(), Some("hunt:nano_edge_waf_bypass_exp"));
        assert_eq!(
            rule.query,
            "class_uid=4002 http_response.code=200 | stats count by src_endpoint.ip | where count >= 6"
        );
    }

    #[test]
    fn test_parse_npl_rule_with_quoted_cron_and_escaped_control_chars() {
        let content = "---\n\
title: scheduled_rule\n\
description: \"line\\0bell\\a\\x1F\\x7F\\x85\\u2028\\u2029end\"\n\
schedule: \"*/5 * * * *\"\n\
severity: high\n\
mode: live\n\
detection_mode: scheduled\n\
---\n\
class_uid=3002\n";
        let rule = parse_npl(content).expect("serde_yaml parses quoted cron and YAML escapes");
        assert_eq!(rule.schedule.as_deref(), Some("*/5 * * * *"));
        assert_eq!(
            rule.description.as_deref(),
            Some("line\0bell\x07\x1F\x7F\u{0085}\u{2028}\u{2029}end")
        );
    }

    #[test]
    fn test_extract_source_types() {
        let query = r#"source_type=windows_sysmon OR source_type="endpoint_edr"
| where action="process_create""#;

        let types = extract_source_types(query);
        assert_eq!(types, vec!["windows_sysmon", "endpoint_edr"]);
    }

    #[test]
    fn test_validate_source_types() {
        let required = vec!["windows_sysmon".to_string(), "okta".to_string()];
        let available = vec!["windows_sysmon".to_string(), "firewall".to_string()];

        let validation = validate_source_types(&required, &available);
        assert!(!validation.is_valid);
        assert_eq!(validation.missing, vec!["okta"]);
    }

    #[test]
    fn test_parse_npl_rule_canary_events_omitted_vs_empty_vs_populated() {
        let omitted = r#"---
title: no_canaries_key
severity: high
---
class_uid=1007 process.name="powershell.exe"
"#;
        let parsed_omitted = parse_npl(omitted).expect("parse omitted canary_events");
        assert!(
            parsed_omitted.canary_events.is_none(),
            "omitted canary_events key must parse as None to preserve existing DB canaries"
        );

        let cleared = r#"---
title: explicit_empty_canaries
severity: high
canary_events: []
---
class_uid=1007 process.name="powershell.exe"
"#;
        let parsed_cleared = parse_npl(cleared).expect("parse explicit empty canary_events");
        assert_eq!(
            parsed_cleared.canary_events,
            Some(Vec::new()),
            "explicit canary_events: [] must parse as Some([]) to clear DB canaries"
        );

        let populated = r#"---
title: with_canaries
severity: high
canary_events:
  - id: ps-1
    name: Encoded PowerShell
    event:
      class_uid: 1007
      process:
        name: powershell.exe
---
class_uid=1007 process.name="powershell.exe"
"#;
        let parsed_populated = parse_npl(populated).expect("parse populated canary_events");
        let fixtures = parsed_populated
            .canary_events
            .expect("populated canary_events must be Some");
        assert_eq!(fixtures.len(), 1);
        assert_eq!(fixtures[0].id.as_deref(), Some("ps-1"));
        assert_eq!(fixtures[0].name, "Encoded PowerShell");
    }
}

#[cfg(test)]
mod ocsf_source_extraction_tests {
    use super::*;

    /// NAN-2361: the real first line of an imported OCSF rule
    /// (`execution-ocsf/renamed_windows_system_binary`). Only `source_type=`
    /// was recognised, so every OCSF rule showed "-" as its source.
    #[test]
    fn ocsf_log_source_equality_is_extracted() {
        let query = r#"metadata.log_source="windows_sysmon" OR metadata.log_source="endpoint_edr"
| where class_uid=1007 AND activity_id=1"#;
        let sources = extract_source_types(query);
        assert_eq!(sources, vec!["windows_sysmon", "endpoint_edr"]);
    }

    /// MITRE coverage: a single-quoted value must count as a source too.
    #[test]
    fn ocsf_log_source_single_quoted_is_extracted() {
        let query = "metadata.log_source = 'aws_cloudtrail' | where api.operation=\"AssumeRole\"";
        assert_eq!(extract_source_types(query), vec!["aws_cloudtrail"]);

        let mixed = r#"metadata.log_source='okta' OR metadata.log_source="windows_security""#;
        assert_eq!(extract_source_types(mixed), vec!["okta", "windows_security"]);
    }

    /// 21 of the 144 synced rules use the IN-list form.
    #[test]
    fn ocsf_log_source_in_list_is_extracted() {
        let query = r#"metadata.log_source IN ("aws_cloudtrail", "azure_activity") | where x=1"#;
        let mut sources = extract_source_types(query);
        sources.sort();
        assert_eq!(sources, vec!["aws_cloudtrail", "azure_activity"]);
    }

    /// The UDM spelling must keep working — 1.8 repositories still use it.
    #[test]
    fn udm_source_type_still_extracted() {
        assert_eq!(
            extract_source_types(r#"source_type="windows_sysmon" | where a=1"#),
            vec!["windows_sysmon"]
        );
        assert_eq!(
            extract_source_types("sourcetype=linux_auth | where a=1"),
            vec!["linux_auth"]
        );
        assert_eq!(
            extract_source_types("source_type=a OR source_type=b"),
            vec!["a", "b"]
        );
    }

    /// A rule that constrains no log source still reports none — "-" is the
    /// honest rendering there, and class_uid-only rules are common.
    #[test]
    fn a_rule_without_a_log_source_reports_none() {
        assert!(extract_source_types("| where class_uid=1007 AND activity_id=1").is_empty());
    }

    #[test]
    fn duplicates_collapse_and_values_normalise() {
        let sources = extract_source_types(
            r#"metadata.log_source="Windows_Sysmon" OR metadata.log_source="windows_sysmon""#,
        );
        assert_eq!(sources, vec!["windows_sysmon"], "case-folded and deduped");
    }
}
