// SPDX-License-Identifier: AGPL-3.0-or-later

//! Adversarial SIEM Semantic Linter (`SEM001..SEM006`) catching security-domain bugs
//! that official OCSF JSON Schema validation alone misses.
//! Owned by Worker 1 (`NAN-6003`).

use crate::ir::{ActivityRule, BranchSpec, FieldBinding, OcsfParserIr, TransformOp};
use crate::types::{Diagnostic, FeedProfile, SubClusterProfile};
use regex::Regex;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::IpAddr;
use std::sync::OnceLock;

const GATE_LINTER: &str = "gate4_linter";

/// Maximum JSON recursion depth when walking raw/output payloads in linter heuristics.
const MAX_JSON_DEPTH: usize = 32;

/// High-signal SIEM hunt columns weighted 2x in `entity_coverage_score`.
pub const HIGH_SIGNAL_HUNT_COLUMNS: &[&str] = &[
    "device.hostname",
    "src_endpoint.ip",
    "dst_endpoint.ip",
    "dst_endpoint.hostname",
    "user.name",
    "actor.user.name",
    "process.name",
    "process.cmd_line",
    "file.path",
    "file.hashes",
    "http_request.http_method",
    "http_request.url.url_string",
    "http_response.code",
    "query.hostname",
    "api.operation",
];

/// Additional high-signal SaaS / identity / outcome OCSF paths weighted 2x alongside
/// [`HIGH_SIGNAL_HUNT_COLUMNS`] so nested SaaS feeds (e.g. Okta, Entra ID, GitHub Audit)
/// get fair coverage credit for mapped identity, target resource, and outcome entities.
const SAAS_HIGH_SIGNAL_COLUMNS: &[&str] = &[
    "user.email_addr",
    "actor.user.email_addr",
    "service.name",
    "resources.name",
    "status_id",
    // Email Activity (4009) high-signal entities (symmetric with 2.0x raw email/URL/hash penalties)
    "email.from",
    "email.to",
    "email.subject",
    "email.message_uid",
    "email.files.name",
    "email.files.hashes",
    "email.urls.url_string",
    "email_auth.spf",
    "email_auth.dkim",
    "email_auth.dmarc",
    // Detection / Vulnerability Finding (2002/2004) & Scan Activity (6007) high-signal entities
    "finding_info.uid",
    "finding_info.title",
    "vulnerabilities.cve.uid",
    "vulnerabilities.cwe.uid",
    "vulnerabilities.advisory.uid",
    "vulnerabilities.affected_packages.name",
    "scan.name",
    "scan.uid",
    "policy.name",
    "disposition_id",
    // AI Operation (OCSF 1.10.0 `ai_operation` profile)
    "ai_model.name",
    "ai_model.ai_provider",
    "ai_agent.name",
    "ai_agent.uid",
    "ai_capability.name",
    "ai_status.stop_reason",
    "ai_status.permission_result",
    "message_context.prompt_tokens",
    "message_context.completion_tokens",
    "message_context.total_tokens",
    // Distributed Tracing (`trace` profile)
    "trace.uid",
    "trace.span.uid",
    // Container / Cloud / OSINT / Discovery Inventory / LB / Proxy
    "device.uid",
    "device.ip",
    "device.mac",
    "device.os.name",
    "user.uid",
    "resources.uid",
    "resources.type",
    "device.container.name",
    "process.container.name",
    "src_endpoint.container.name",
    "cloud.region",
    "cloud.account.uid",
    "osint.value",
    "load_balancer.name",
    "proxy_endpoint.ip",
    // Application Lifecycle (6002) high-signal entities
    "application.name",
    "application.uid",
    "application.type",
    "app.name",
    "app.uid",
];

/// Envelope / structural boilerplate fields excluded when computing entity coverage.
const ENVELOPE_FIELDS: &[&str] = &[
    "class_uid",
    "class_name",
    "category_uid",
    "category_name",
    "type_uid",
    "type_name",
    "activity_id",
    "activity_name",
    "severity_id",
    "severity",
    "metadata",
    "unmapped",
    "raw_data",
];

const INTERNAL_TLDS: &[&str] = &[
    "local",
    "internal",
    "lan",
    "corp",
    "home",
    "intranet",
    "localhost",
    "localdomain",
    "ad",
    "priv",
    "private",
    "example",
    "test",
    "invalid",
    "svc",
    "arpa",
];

const MULTI_PART_PUBLIC_SUFFIXES: &[&str] = &[
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "com.au",
    "net.au",
    "org.au",
    "gov.au",
    "edu.au",
    "co.jp",
    "ne.jp",
    "or.jp",
    "go.jp",
    "ac.jp",
    "com.br",
    "com.cn",
    "co.in",
    "co.nz",
    "co.za",
    "com.mx",
    "com.sg",
    "com.hk",
    "com.tw",
    "com.tr",
    "com.ar",
    "co.kr",
    "com.pl",
    "co.il",
    "com.ua",
    "co.id",
    "com.my",
    "com.vn",
    "com.ph",
    "com.sa",
    "com.eg",
    "com.ng",
    "com.pk",
    "com.bd",
    "com.co",
    "com.pe",
    "amazonaws.com",
    "cloudfront.net",
    "azurewebsites.net",
    "github.io",
];

const HTTP_METHODS: &[&str] = &[
    "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE", "PROPFIND",
    "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "PURGE",
];

#[derive(Debug, Clone, Default)]
pub struct SemanticLintReport {
    pub passed: bool,
    pub errors: Vec<Diagnostic>,
    pub warnings: Vec<Diagnostic>,
    pub entity_coverage_score: f64,
    pub unmapped_ratio: f64,
}

/// Run all 6 deterministic SIEM semantic invariants (`SEM001..SEM006`) over a compiled IR,
/// its Stage-1 [`FeedProfile`], raw input samples, parsed OCSF outputs, and optional garbage test
/// output against the default embedded [`crate::contract::OcsfContract::global()`].
pub fn lint_batch(
    profile: &FeedProfile,
    ir: &OcsfParserIr,
    raw_samples: &[String],
    outputs: &[Value],
    garbage_output: Option<&Value>,
) -> SemanticLintReport {
    lint_batch_with_contract(
        profile,
        ir,
        raw_samples,
        outputs,
        garbage_output,
        crate::contract::OcsfContract::global(),
    )
}

/// Run all 6 deterministic SIEM semantic invariants (`SEM001..SEM006`) against an explicit
/// [`crate::contract::OcsfContract`] (supporting OCSF 1.9, 1.10, 2.0, etc.).
pub fn lint_batch_with_contract(
    profile: &FeedProfile,
    ir: &OcsfParserIr,
    raw_samples: &[String],
    outputs: &[Value],
    garbage_output: Option<&Value>,
    contract: &crate::contract::OcsfContract,
) -> SemanticLintReport {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    let parsed_raws = parse_raw_samples_json(profile, raw_samples);
    let structured_raws = structure_raw_samples(profile, raw_samples, &parsed_raws);

    let sem_raws: &[Option<Value>] =
        if matches!(profile.format, crate::types::DetectedFormat::SectionKv) {
            &structured_raws
        } else {
            &parsed_raws
        };

    check_sem001_no_external_fqdn_on_device(outputs, &mut errors);
    check_sem002_auth_principal_direction(sem_raws, outputs, &mut errors);
    check_sem003_process_lineage_direction(sem_raws, outputs, &mut errors);
    check_sem004_dynamic_activity_enum(
        profile,
        ir,
        raw_samples,
        &structured_raws,
        outputs,
        &mut errors,
        &mut warnings,
    );
    check_sem005_base_event_fallback(garbage_output, &mut errors);

    let silent_null_targets = check_sem006_silent_nulls(
        profile,
        ir,
        raw_samples,
        &structured_raws,
        outputs,
        contract,
        &mut errors,
    );
    check_sem007_firewall_misclassified_as_auth(raw_samples, outputs, &mut errors);
    check_sem008_auth_misclassified_as_network(
        raw_samples,
        &structured_raws,
        outputs,
        &mut errors,
    );
    check_sem009_constant_or_unpopulated_time(
        raw_samples,
        &structured_raws,
        outputs,
        &mut errors,
    );
    check_sem010_non_positive_risk_score(ir, outputs, &mut errors);
    check_fab001_fabricated_required_defaults(ir, raw_samples, outputs, contract, &mut warnings);

    let (entity_coverage_score, unmapped_ratio) = compute_coverage_and_unmapped(
        profile,
        ir,
        raw_samples,
        sem_raws,
        outputs,
        &silent_null_targets,
        contract,
    );

    SemanticLintReport {
        passed: errors.is_empty(),
        errors,
        warnings,
        entity_coverage_score,
        unmapped_ratio,
    }
}

/// `SEM001` (`NoExternalFqdnOnDevice`): On network/HTTP/DNS classes (`4001`, `4002`, `4003`),
/// `device.hostname` must identify the reporting endpoint, never external destination domains.
fn check_sem001_no_external_fqdn_on_device(outputs: &[Value], errors: &mut Vec<Diagnostic>) {
    let mut public_etld1s = BTreeSet::new();
    let mut sample_hosts = Vec::new();
    let mut matched_url_hosts = BTreeSet::new();

    for out in outputs {
        let Some(class_uid) = out.get("class_uid").and_then(Value::as_u64) else {
            continue;
        };
        if !matches!(class_uid, 4001..=4003) {
            continue;
        }
        let Some(dev_host) = get_json_str(out, "device.hostname") else {
            continue;
        };
        if let Some(etld1) = extract_public_etld1(dev_host) {
            if public_etld1s.insert(etld1) && sample_hosts.len() < 4 {
                sample_hosts.push(dev_host.to_string());
            }
        }
        if let Some(url_str) = get_json_str(out, "http_request.url.url_string") {
            if let Some(url_host) = extract_url_host(url_str) {
                let norm_dev = normalize_host_token(dev_host);
                if !norm_dev.is_empty() && norm_dev.eq_ignore_ascii_case(&url_host) {
                    matched_url_hosts.insert(url_host);
                }
            }
        }
    }

    if public_etld1s.len() >= 2 || !matched_url_hosts.is_empty() {
        let mut reasons = Vec::new();
        if public_etld1s.len() >= 2 {
            let etld_preview: Vec<&str> = public_etld1s.iter().take(4).map(String::as_str).collect();
            reasons.push(format!(
                "device.hostname contains {} distinct public eTLD+1 domains ({})",
                public_etld1s.len(),
                etld_preview.join(", ")
            ));
        }
        if !matched_url_hosts.is_empty() {
            let url_preview: Vec<&str> =
                matched_url_hosts.iter().take(4).map(String::as_str).collect();
            reasons.push(format!(
                "device.hostname matches http_request.url.url_string host ({})",
                url_preview.join(", ")
            ));
        }
        errors.push(lint_diag(
            "SEM001",
            "device.hostname",
            format!(
                "External destination domains mapped to device.hostname on network/HTTP/DNS class: {}",
                reasons.join("; ")
            ),
            Some(
                "Map external request/destination domains to `dst_endpoint.hostname` and/or `http_request.url.hostname`; reserve `device.hostname` strictly for the reporting endpoint."
                    .to_string(),
            ),
        ));
    }
}

/// `SEM002` (`AuthPrincipalDirection`): On `3002` (Authentication), `user.name` must carry the
/// authenticated target principal (e.g. `TargetUserName`), never missing or replaced by
/// `NT AUTHORITY\SYSTEM` / `SubjectUserName`.
fn check_sem002_auth_principal_direction(
    parsed_raws: &[Option<Value>],
    outputs: &[Value],
    errors: &mut Vec<Diagnostic>,
) {
    const TARGET_KEYS: &[&str] = &[
        "targetusername",
        "target_user",
        "target_user_name",
        "targetuser",
    ];
    const SUBJECT_KEYS: &[&str] = &[
        "subjectusername",
        "subject_user",
        "subject_user_name",
        "subjectuser",
    ];

    let mut missing_count = 0usize;
    let mut wrong_principal_count = 0usize;
    let mut detected_target_path: Option<String> = None;
    let mut example_expected: Option<String> = None;
    let mut example_actual: Option<String> = None;

    let pair_len = parsed_raws.len().min(outputs.len());
    for i in 0..pair_len {
        let out = &outputs[i];
        if out.get("class_uid").and_then(Value::as_u64) != Some(3002) {
            continue;
        }
        let Some(raw_val) = parsed_raws[i].as_ref() else {
            continue;
        };
        let target_matches = find_json_leaves_ci(raw_val, TARGET_KEYS);
        let section_target = find_json_leaves_ci(raw_val, &["account_name", "accountname"])
            .into_iter()
            .find(|(p, v)| {
                let pl = p.to_ascii_lowercase();
                (pl.starts_with("new_logon.")
                    || pl.starts_with("account_for_which_logon_failed.")
                    || pl.starts_with("target_account."))
                    && !is_system_or_sentinel_user(v)
            });
        let Some((target_path, target_user)) = target_matches
            .into_iter()
            .find(|(_, v)| !is_system_or_sentinel_user(v))
            .or(section_target)
        else {
            continue;
        };

        let mut subject_users: Vec<String> = find_json_leaves_ci(raw_val, SUBJECT_KEYS)
            .into_iter()
            .map(|(_, v)| v)
            .collect();
        for (p, v) in find_json_leaves_ci(raw_val, &["account_name", "accountname"]) {
            if p.to_ascii_lowercase().starts_with("subject.") && !is_sentinel_str(&v) {
                subject_users.push(v);
            }
        }

        let out_user = get_json_str(out, "user.name");
        match out_user {
            None => {
                missing_count += 1;
                if detected_target_path.is_none() {
                    detected_target_path = Some(target_path);
                    example_expected = Some(target_user);
                }
            }
            Some(actual) => {
                let actual_is_system = is_system_or_sentinel_user(actual);
                let matches_target = principal_matches(actual, &target_user);
                let matches_subject_only = !matches_target
                    && subject_users
                        .iter()
                        .any(|subj| !subj.is_empty() && principal_matches(actual, subj));

                if actual_is_system || matches_subject_only {
                    wrong_principal_count += 1;
                    if detected_target_path.is_none() {
                        detected_target_path = Some(target_path);
                        example_expected = Some(target_user);
                        example_actual = Some(actual.to_string());
                    }
                }
            }
        }
    }

    if missing_count > 0 || wrong_principal_count > 0 {
        let src_path = detected_target_path.as_deref().unwrap_or("TargetUserName");
        let expected = example_expected.as_deref().unwrap_or("<target user>");
        let detail = if wrong_principal_count > 0 {
            let actual = example_actual.as_deref().unwrap_or("SYSTEM");
            format!(
                "Authentication (3002) populated user.name with {actual:?} instead of target principal {expected:?} from `{src_path}` ({wrong_principal_count} event(s))"
            )
        } else {
            format!(
                "Authentication (3002) omitted user.name even though `{src_path}` has real user {expected:?} ({missing_count} event(s))"
            )
        };
        errors.push(lint_diag(
            "SEM002",
            "user.name",
            detail,
            Some(format!(
                "Map `{src_path}` to `user.name` on class 3002 (Authentication), and map any initiating/subject account to `actor.user.name`."
            )),
        ));
    }
}

/// `SEM003` (`ProcessLineageDirection`): On `1007` (Process Activity), verify child executable
/// maps to `process.{name,file.path}` and parent executable maps to `process.parent_process.*`
/// or `actor.process.*` (never missing and never swapped).
fn check_sem003_process_lineage_direction(
    parsed_raws: &[Option<Value>],
    outputs: &[Value],
    errors: &mut Vec<Diagnostic>,
) {
    const CHILD_KEYS: &[&str] = &[
        "image",
        "newprocessname",
        "new_process_name",
        "process_image",
        "process_path",
        "processname",
        "process_name",
    ];
    const PARENT_KEYS: &[&str] = &[
        "parentimage",
        "parent_image",
        "parentprocessname",
        "parent_process_name",
        "parent_process_path",
        "parentprocess",
        "creator_process_name",
        "creatorprocessname",
    ];

    let mut missing_child = 0usize;
    let mut swapped_lineage = 0usize;
    let mut missing_parent = 0usize;
    let mut child_src_path: Option<String> = None;
    let mut parent_src_path: Option<String> = None;
    let mut swap_example: Option<(String, String, String)> = None;

    let pair_len = parsed_raws.len().min(outputs.len());
    for i in 0..pair_len {
        let out = &outputs[i];
        if out.get("class_uid").and_then(Value::as_u64) != Some(1007) {
            continue;
        }
        let Some(raw_val) = parsed_raws[i].as_ref() else {
            continue;
        };

        let child_match = find_json_leaves_ci(raw_val, CHILD_KEYS)
            .into_iter()
            .find(|(p, v)| !p.to_ascii_lowercase().contains("parent") && !is_sentinel_str(v));
        let parent_match = find_json_leaves_ci(raw_val, PARENT_KEYS)
            .into_iter()
            .find(|(_, v)| !is_sentinel_str(v));

        let (Some((c_path, raw_child)), Some((p_path, raw_parent))) = (child_match, parent_match)
        else {
            continue;
        };

        if child_src_path.is_none() {
            child_src_path = Some(c_path);
        }
        if parent_src_path.is_none() {
            parent_src_path = Some(p_path);
        }

        let out_child_name = get_json_str(out, "process.name");
        let out_child_path = get_json_str(out, "process.file.path");
        let out_parent_vals: Vec<&str> = [
            get_json_str(out, "process.parent_process.name"),
            get_json_str(out, "process.parent_process.file.path"),
            get_json_str(out, "actor.process.name"),
            get_json_str(out, "actor.process.file.path"),
        ]
        .into_iter()
        .flatten()
        .collect();

        if out_child_name.is_none() && out_child_path.is_none() {
            missing_child += 1;
            continue;
        }

        let distinct_lineage = path_basename(&raw_child) != path_basename(&raw_parent);
        if distinct_lineage {
            let child_vals: Vec<&str> = [out_child_name, out_child_path]
                .into_iter()
                .flatten()
                .collect();
            let child_looks_like_parent = child_vals.iter().any(|v| process_matches(v, &raw_parent))
                && !child_vals.iter().any(|v| process_matches(v, &raw_child));
            let parent_looks_like_child = !out_parent_vals.is_empty()
                && out_parent_vals
                    .iter()
                    .any(|v| process_matches(v, &raw_child))
                && !out_parent_vals
                    .iter()
                    .any(|v| process_matches(v, &raw_parent));

            if child_looks_like_parent || parent_looks_like_child {
                swapped_lineage += 1;
                if swap_example.is_none() {
                    let got = out_child_path
                        .or(out_child_name)
                        .unwrap_or("<empty>")
                        .to_string();
                    swap_example = Some((got, raw_child.clone(), raw_parent.clone()));
                }
                continue;
            }
        }

        if out_parent_vals.is_empty() {
            missing_parent += 1;
        }
    }

    let c_src = child_src_path.as_deref().unwrap_or("Image");
    let p_src = parent_src_path.as_deref().unwrap_or("ParentImage");

    if missing_child > 0 {
        errors.push(lint_diag(
            "SEM003",
            "process.name",
            format!(
                "Process Activity (1007) left process.name and process.file.path empty despite `{c_src}` being populated ({missing_child} event(s))"
            ),
            Some(format!(
                "Map `{c_src}` to `process.file.path` and `Basename({c_src})` to `process.name`."
            )),
        ));
    }
    if swapped_lineage > 0 {
        let extra = swap_example
            .map(|(got, child, parent)| {
                format!(" (got process={got:?}, expected child={child:?} with parent={parent:?})")
            })
            .unwrap_or_default();
        errors.push(lint_diag(
            "SEM003",
            "process.name",
            format!(
                "Process Activity (1007) swapped child and parent process lineage on {swapped_lineage} event(s){extra}"
            ),
            Some(format!(
                "Map child `{c_src}` -> `process.file.path` / `process.name` and parent `{p_src}` -> `process.parent_process.file.path` / `actor.process.file.path`."
            )),
        ));
    }
    if missing_parent > 0 {
        errors.push(lint_diag(
            "SEM003",
            "process.parent_process.name",
            format!(
                "Process Activity (1007) omitted parent process lineage (`process.parent_process.*` and `actor.process.*`) despite `{p_src}` being present ({missing_parent} event(s))"
            ),
            Some(format!(
                "Map `{p_src}` to `process.parent_process.file.path` / `process.parent_process.name` (or `actor.process.*`)."
            )),
        ));
    }
}

/// Parse each raw sample (or its unwrapped envelope payload) as JSON, the way Gate 4 reads them.
fn parse_raw_samples_json(profile: &FeedProfile, raw_samples: &[String]) -> Vec<Option<Value>> {
    raw_samples
        .iter()
        .enumerate()
        .map(|(idx, raw)| {
            if profile.envelope != crate::types::EnvelopeKind::None {
                profile
                    .unwrapped_samples
                    .get(idx)
                    .and_then(|u| serde_json::from_str::<Value>(u).ok())
                    .or_else(|| serde_json::from_str::<Value>(raw).ok())
            } else {
                serde_json::from_str::<Value>(raw).ok().or_else(|| {
                    profile
                        .unwrapped_samples
                        .get(idx)
                        .and_then(|u| serde_json::from_str::<Value>(u).ok())
                })
            }
        })
        .collect()
}

/// For KeyValue feeds (e.g. Fortinet FortiGate `<189>date=... subtype=... ui=...`), also parse
/// raw KV records so multi-branch sample routing and SEM006 presence rates measure exact
/// per-branch sample counts rather than over-counting optional per-subtype keys.
fn structure_raw_samples(
    profile: &FeedProfile,
    raw_samples: &[String],
    parsed_raws: &[Option<Value>],
) -> Vec<Option<Value>> {
    raw_samples
        .iter()
        .enumerate()
        .map(|(idx, raw)| {
            if let Some(json_val) = parsed_raws.get(idx).and_then(Option::as_ref) {
                return Some(json_val.clone());
            }
            if matches!(profile.format, crate::types::DetectedFormat::KeyValue) {
                let candidate = profile
                    .unwrapped_samples
                    .get(idx)
                    .map(String::as_str)
                    .unwrap_or(raw.as_str());
                return parse_kv_line_to_json(candidate).or_else(|| parse_kv_line_to_json(raw));
            }
            if matches!(profile.format, crate::types::DetectedFormat::SectionKv) {
                let candidate = profile
                    .unwrapped_samples
                    .get(idx)
                    .map(String::as_str)
                    .unwrap_or(raw.as_str());
                return crate::profiler::parse_section_kv_sample(candidate)
                    .or_else(|| crate::profiler::parse_section_kv_sample(raw))
                    .map(Value::Object);
            }
            None
        })
        .collect()
}

/// Distinct non-empty values of `source` (a `Path` or `Coalesce` over raw paths) across the
/// profiled samples that `branch` routes, using Gate 4's own sample routing. Used by the
/// IR post-normalization that upgrades a constant API activity to a mapped one.
pub(crate) fn branch_source_values(
    profile: &FeedProfile,
    ir: &OcsfParserIr,
    branch: &BranchSpec,
    source: &crate::ir::TransformOp,
) -> BTreeSet<String> {
    let paths: Vec<&[String]> = match source {
        TransformOp::Path { segments } => vec![segments.as_slice()],
        TransformOp::Coalesce { paths } => paths.iter().map(Vec::as_slice).collect(),
        _ => return BTreeSet::new(),
    };
    let raw_samples = &profile.raw_samples;
    let parsed_raws = parse_raw_samples_json(profile, raw_samples);
    let structured_raws = structure_raw_samples(profile, raw_samples, &parsed_raws);
    let indices = branch_sample_indices(profile, ir, branch, raw_samples, &structured_raws, &[]);
    let mut out = BTreeSet::new();
    for idx in indices {
        let Some(sample) = structured_raws.get(idx).and_then(Option::as_ref) else {
            continue;
        };
        let value = paths.iter().find_map(|segs| {
            get_json_segments(sample, segs)
                .map(scalar_to_string)
                .filter(|v| !v.is_empty() && v != "-")
        });
        if let Some(v) = value {
            out.insert(v);
        }
    }
    out
}

/// `SEM004` (`DynamicActivityEnum`): Warn (or Error on HTTP `4002`) when a branch hardcodes
/// `ActivityRule::Constant` across samples with `>= 2` distinct HTTP methods or action tokens.
/// For API Activity (`6003`) the tokens must not all classify to one CRUD activity.
fn check_sem004_dynamic_activity_enum(
    profile: &FeedProfile,
    ir: &OcsfParserIr,
    raw_samples: &[String],
    parsed_raws: &[Option<Value>],
    outputs: &[Value],
    errors: &mut Vec<Diagnostic>,
    warnings: &mut Vec<Diagnostic>,
) {
    if matches!(ir.framing.format, crate::types::DetectedFormat::NativeOcsf) {
        return;
    }
    for branch in &ir.router.branches {
        if !matches!(branch.class_uid, 4002 | 6003 | 3002) {
            continue;
        }
        let ActivityRule::Constant {
            activity_id,
            activity_name,
        } = &branch.activity
        else {
            continue;
        };

        let indices = branch_sample_indices(profile, ir, branch, raw_samples, parsed_raws, outputs);
        let emitted_activities: BTreeSet<u64> = indices
            .iter()
            .filter_map(|&idx| outputs.get(idx))
            .filter_map(|o| o.get("activity_id").and_then(Value::as_u64))
            .collect();
        if emitted_activities.len() > 1 {
            continue;
        }

        match branch.class_uid {
            4002 => {
                let methods = collect_http_methods(profile, ir, branch, &indices, raw_samples, parsed_raws, outputs);
                if methods.len() >= 2 {
                    let preview: Vec<&str> = methods.iter().take(6).map(String::as_str).collect();
                    errors.push(lint_diag(
                        "SEM004",
                        "activity_id",
                        format!(
                            "HTTP branch {:?} hardcodes ActivityRule::Constant ({activity_id} = {activity_name:?}) across {} distinct HTTP methods: [{}]",
                            branch.name,
                            methods.len(),
                            preview.join(", ")
                        ),
                        Some(
                            "Replace ActivityRule::Constant with ActivityRule::Mapped mapping HTTP methods (GET->3, POST->6, PUT->7, DELETE->2, HEAD->4, OPTIONS->5, CONNECT->1, PATCH->9)."
                                .to_string(),
                        ),
                    ));
                }
            }
            6003 => {
                let actions = collect_action_tokens(
                    &indices,
                    parsed_raws,
                    outputs,
                    &[
                        "eventname",
                        "event_name",
                        "operation",
                        "api_operation",
                        "action",
                        "method",
                        "http_method",
                        "verb",
                        "operationname",
                        "operation_name",
                    ],
                    &["api.operation", "http_request.http_method"],
                );
                // The tokens come from several keys (for example a login channel `method` of
                // `API`/`Dashboard` next to the operation), so their count alone over-reports.
                // When the CRUD verb mapping classifies tokens and they all share one activity id,
                // `Mapped` could not do better than the constant: no warning (FABLE wave 2).
                let crud_ids: BTreeSet<u32> = actions
                    .iter()
                    .filter_map(|a| crate::deterministic_synth::classify_api_crud_operation(a))
                    .map(|(id, _)| id)
                    .collect();
                if actions.len() >= 2 && crud_ids.len() != 1 {
                    let preview: Vec<&str> = actions.iter().take(6).map(String::as_str).collect();
                    warnings.push(lint_diag(
                        "SEM004",
                        "activity_id",
                        format!(
                            "API Activity branch {:?} uses ActivityRule::Constant ({activity_id} = {activity_name:?}) despite {} distinct operations: [{}]",
                            branch.name,
                            actions.len(),
                            preview.join(", ")
                        ),
                        Some(
                            "Consider ActivityRule::Mapped to distinguish Create (1), Read (2), Update (3), and Delete (4) API activities."
                                .to_string(),
                        ),
                    ));
                }
            }
            3002 => {
                let raw_tokens = collect_action_tokens(
                    &indices,
                    parsed_raws,
                    outputs,
                    &[
                        "action",
                        "event_action",
                        "eventtype",
                        "event_type",
                        "activity",
                        "auth_action",
                        "operation",
                        "event_id",
                        "eventid",
                        "eventcode",
                    ],
                    &[],
                );
                let actions: BTreeSet<String> = raw_tokens
                    .into_iter()
                    .map(|tok| normalize_auth_activity_token(&tok))
                    .collect();
                if actions.len() >= 2 {
                    let preview: Vec<&str> = actions.iter().take(6).map(String::as_str).collect();
                    warnings.push(lint_diag(
                        "SEM004",
                        "activity_id",
                        format!(
                            "Authentication branch {:?} uses ActivityRule::Constant ({activity_id} = {activity_name:?}) despite {} distinct auth actions: [{}]",
                            branch.name,
                            actions.len(),
                            preview.join(", ")
                        ),
                        Some(
                            "Consider ActivityRule::Mapped to separate Logon (1), Logoff (2), Ticket (3/4/5), and Preauth (6)."
                                .to_string(),
                        ),
                    ));
                }
            }
            _ => {}
        }
    }
}

/// `SEM005` (`BaseEventFallback`): Unparseable garbage input must route cleanly to
/// `class_uid == 0` (Base Event) with non-empty `raw_data`.
fn check_sem005_base_event_fallback(
    garbage_output: Option<&Value>,
    errors: &mut Vec<Diagnostic>,
) {
    let Some(garbage) = garbage_output else {
        return;
    };
    let Some(obj) = garbage.as_object() else {
        errors.push(lint_diag(
            "SEM005",
            "class_uid",
            "Garbage fallback output is not a JSON object",
            Some("Return a Base Event JSON object with class_uid = 0 and non-empty raw_data".to_string()),
        ));
        return;
    };
    let class_uid = obj.get("class_uid").and_then(Value::as_i64);
    if class_uid != Some(0) {
        errors.push(lint_diag(
            "SEM005",
            "class_uid",
            format!(
                "Garbage input emitted class_uid = {} instead of Base Event (0)",
                class_uid
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "missing".to_string())
            ),
            Some("Route unparseable input to Base Event (`class_uid = 0`, `category_uid = 0`) with `raw_data` preserved.".to_string()),
        ));
    }
    let has_raw = obj
        .get("raw_data")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    if !has_raw {
        errors.push(lint_diag(
            "SEM005",
            "raw_data",
            "Garbage fallback Base Event did not preserve non-empty raw_data",
            Some("Always preserve `.raw_data = string!(.message)` on the Base Event fallback branch.".to_string()),
        ));
    }
}

/// `SEM006` (`SilentNullAndCoverage`, Part A): Detect bindings whose primary source path
/// (or a case/nesting variant in `FeedProfile`) is non-empty in >= 80% of branch samples,
/// yet `target_path` is null/missing/empty across 100% of matched branch outputs (dead or
/// hallucinated path, broken transform, or dropped parent object guard).
fn check_sem006_silent_nulls(
    profile: &FeedProfile,
    ir: &OcsfParserIr,
    raw_samples: &[String],
    parsed_raws: &[Option<Value>],
    outputs: &[Value],
    contract: &crate::contract::OcsfContract,
    errors: &mut Vec<Diagnostic>,
) -> HashSet<String> {
    let mut silent_null_targets = HashSet::new();

    for branch in &ir.router.branches {
        let indices = branch_sample_indices(profile, ir, branch, raw_samples, parsed_raws, outputs);
        let branch_outputs: Vec<&Value> = indices.iter().filter_map(|&i| outputs.get(i)).collect();
        if branch_outputs.is_empty() {
            continue;
        }
        let clusters = matching_sub_clusters(profile, ir, branch);

        // Precompute target null rate for every binding so IpGuard/HostnameGuard sibling pairs
        // sharing the same source path don't false-positive when one guard captures values.
        // Use the same contract-canonicalized target path emitted by `vrl_compiler`.
        let binding_null_rates: Vec<f64> = branch
            .bindings
            .iter()
            .map(|b| {
                let Some(canon) =
                    crate::vrl_compiler::canonicalize_target_path(contract, branch.class_uid, &b.target_path)
                else {
                    return 0.0;
                };
                target_null_rate(&branch_outputs, canon)
            })
            .collect();

        for (b_idx, binding) in branch.bindings.iter().enumerate() {
            let t_null_rate = binding_null_rates[b_idx];
            // Only flag a non-literal binding as SEM006_SILENT_NULL when it is null/empty across
            // 100% of matched branch outputs. Partial nulls on optional/heterogeneous fields are normal.
            if t_null_rate < 1.0 - f64::EPSILON {
                continue;
            }
            if let Some((arr_path, kf, kv, vf)) = extract_kv_array_lookup_spec(&binding.transform) {
                let rate =
                    kv_array_entry_non_empty_rate(&clusters, parsed_raws, &indices, arr_path, kf, kv, vf);
                if rate >= 0.80 {
                    silent_null_targets.insert(binding.target_path.clone());
                    let src_desc = format!("{}[{kf}={kv}].{vf}", arr_path.join("."));
                    let avail_hint = format_available_keys_hint(&clusters, parsed_raws, &indices);
                    errors.push(lint_diag(
                        "SEM006_SILENT_NULL",
                        &binding.target_path,
                        format!(
                            "Silent null on {:?}: KV array lookup `{src_desc}` is non-empty in {:.0}% of samples, yet `{}` is null/empty in 100% of outputs",
                            branch.name,
                            rate * 100.0,
                            binding.target_path,
                        ),
                        Some(format!(
                            "Verify `kv_array_lookup` array_path/key_field/key_value/value_field for `{}`.{avail_hint}",
                            binding.target_path
                        )),
                    ));
                }
                continue;
            }
            let src_paths = primary_source_paths(&binding.transform);
            if src_paths.is_empty() {
                continue;
            }

            if is_satisfied_by_guard_sibling(
                binding,
                &src_paths[0],
                &branch.bindings,
                &binding_null_rates,
            ) {
                continue;
            }

            // When an `email_addr` binding receives local/non-RFC addresses (e.g. `admin@localhost`),
            // `vrl_compiler` preserves them into sibling `<parent>.name`; don't flag a false-positive
            // silent null when `<parent>.name` captured the value.
            if let Some(parent) = binding.target_path.strip_suffix(".email_addr") {
                let fallback_name = format!("{parent}.name");
                if target_null_rate(&branch_outputs, &fallback_name) < 1.0 - f64::EPSILON {
                    continue;
                }
            }

            // NAN-6256: `vrl_compiler` intentionally omits `risk_score <= 0`; don't flag a false
            // silent null when every populated source path carries only non-positive numeric values
            // (including `Coalesce` where one path is populated all-zero and fallback paths are absent).
            if !binding.target_path.starts_with("unmapped.")
                && (binding.target_path == "risk_score"
                    || binding.target_path.ends_with(".risk_score"))
            {
                let mut saw_non_positive = false;
                let mut saw_other = false;
                for segs in &src_paths {
                    match source_values_all_non_positive_numeric(
                        &clusters,
                        parsed_raws,
                        &indices,
                        segs,
                    ) {
                        Some(true) => saw_non_positive = true,
                        Some(false) => {
                            saw_other = true;
                            break;
                        }
                        None => {}
                    }
                }
                if saw_non_positive && !saw_other {
                    continue;
                }
            }

            // 1. Check exact primary source path(s) over the branch's actual samples / clusters.
            let mut exact_populated: Option<(String, f64)> = None;
            for segs in &src_paths {
                let dotted = segs.join(".");
                let rate = source_non_empty_rate(&clusters, parsed_raws, &indices, segs);
                if rate >= 0.80 {
                    exact_populated = Some((dotted, rate));
                    break;
                }
            }

            if let Some((src_dotted, src_rate)) = exact_populated {
                silent_null_targets.insert(binding.target_path.clone());
                let cause_fix = diagnose_silent_null_cause(
                    binding,
                    &branch_outputs,
                    &src_dotted,
                    &clusters,
                    parsed_raws,
                    &indices,
                );
                errors.push(lint_diag(
                    "SEM006_SILENT_NULL",
                    &binding.target_path,
                    format!(
                        "Silent null on {:?}: source `{src_dotted}` is non-empty in {:.0}% of samples, yet `{}` is null/empty in 100% of outputs",
                        branch.name,
                        src_rate * 100.0,
                        binding.target_path,
                    ),
                    Some(cause_fix),
                ));
                continue;
            }

            // 2. Check for case-mismatch or missing-prefix path in branch samples / FeedProfile.
            let primary_segs = &src_paths[0];
            let primary_dotted = primary_segs.join(".");
            if let Some((actual_path, actual_rate)) =
                find_likely_casing_or_prefix_match(&clusters, parsed_raws, &indices, primary_segs)
            {
                silent_null_targets.insert(binding.target_path.clone());
                let avail_hint = format_available_keys_hint(&clusters, parsed_raws, &indices);
                errors.push(lint_diag(
                    "SEM006_SILENT_NULL",
                    &binding.target_path,
                    format!(
                        "Silent null (path/case mismatch) on {:?}: binding reads `{primary_dotted}` (absent), while `{actual_path}` is populated in {:.0}% of samples and `{}` is null/empty in 100% of outputs",
                        branch.name,
                        actual_rate * 100.0,
                        binding.target_path,
                    ),
                    Some(format!(
                        "Update `{}` binding source path from `{primary_dotted}` to exact path `{actual_path}`.{avail_hint}",
                        binding.target_path
                    )),
                ));
            }
        }
    }

    silent_null_targets
}

fn diagnose_silent_null_cause(
    binding: &FieldBinding,
    branch_outputs: &[&Value],
    src_dotted: &str,
    clusters: &[&SubClusterProfile],
    parsed_raws: &[Option<Value>],
    indices: &[usize],
) -> String {
    let avail_hint = format_available_keys_hint(clusters, parsed_raws, indices);
    let target = binding.target_path.as_str();

    // Detect when a compiler OCSF object guard cleared the parent object because none of its
    // required `at_least_one` identifier attributes were populated (e.g. `device.os.name` without
    // `device.hostname`/`ip`/`uid`, or `actor.user.type` without `actor.user.name`/`uid`).
    const GUARDED_PARENTS: &[(&str, &str)] = &[
        ("src_endpoint.location", "city, country, physical_site, postal_code, region"),
        ("dst_endpoint.location", "city, country, physical_site, postal_code, region"),
        ("device.location", "city, country, physical_site, postal_code, region"),
        ("actor.user", "name, uid, account"),
        ("user", "name, uid, account"),
        ("device", "hostname, ip, mac, uid, name, instance_uid, interface_uid, interface_name"),
        ("src_endpoint", "ip, mac, hostname, uid, name, svc_name, domain"),
        ("dst_endpoint", "ip, mac, hostname, uid, name, svc_name, domain"),
        ("service", "name, uid"),
        ("account", "name, uid"),
        ("query", "hostname"),
        ("actor", "user, process, iam_role, invoked_by, session, application, app_name, app_uid"),
    ];
    for &(parent, req_keys) in GUARDED_PARENTS {
        if target.starts_with(&format!("{parent}."))
            && branch_outputs
                .iter()
                .all(|out| !get_json_path(out, parent).is_some_and(value_is_present_not_blank))
        {
            return format!(
                "Parent object `{parent}` was dropped because none of its required identifier fields ([{req_keys}]) were populated; bind a valid identifier on `{parent}` or remove `{target}`.{avail_hint}"
            );
        }
    }

    if matches!(binding.transform, TransformOp::HostnameGuard { .. }) {
        let parent = target.rsplit_once('.').map(|(p, _)| p).unwrap_or("device");
        return format!(
            "HostnameGuard rejected 100% of values from `{src_dotted}` (e.g. IPs, spaces, or invalid hostname chars); bind IPs via IpGuard to `{parent}.ip`, map freeform names to `{parent}.name`, or remove `{target}`.{avail_hint}"
        );
    }
    if matches!(binding.transform, TransformOp::IpGuard { .. }) {
        let parent = target.rsplit_once('.').map(|(p, _)| p).unwrap_or("src_endpoint");
        return format!(
            "IpGuard rejected 100% of values from `{src_dotted}` (values are not bare IPv4/IPv6); use SplitHostPort for host:port or HostnameGuard to `{parent}.hostname`.{avail_hint}"
        );
    }

    format!(
        "Verify the transform on `{src_dotted}` -> `{target}` (check type coercion, regex, or VRL guard logic, or drop the binding if incompatible).{avail_hint}"
    )
}

fn format_available_keys_hint(
    clusters: &[&SubClusterProfile],
    parsed_raws: &[Option<Value>],
    indices: &[usize],
) -> String {
    let mut keys: Vec<String> = Vec::new();
    for sc in clusters {
        for (path, fp) in &sc.fields {
            if fp.non_empty_count > 0 && !keys.contains(path) {
                keys.push(path.clone());
                if keys.len() >= 20 {
                    break;
                }
            }
        }
        if keys.len() >= 20 {
            break;
        }
    }
    if keys.is_empty() {
        if let Some(Some(raw_val)) = indices.first().and_then(|&i| parsed_raws.get(i)) {
            let mut leaves = Vec::new();
            collect_non_empty_json_leaves(raw_val, "", &mut leaves);
            for (p, _) in leaves {
                if !keys.contains(&p) {
                    keys.push(p);
                    if keys.len() >= 20 {
                        break;
                    }
                }
            }
        }
    }
    if keys.is_empty() {
        String::new()
    } else {
        format!(" Profiled keys: [{}]", keys.join(", "))
    }
}

/// `SEM-007`: Flag firewall / 5-tuple network packet logs misclassified as Authentication (`3002`)
/// when a majority of `3002` outputs carry network 5-tuple or raw firewall packet indicators AND
/// lack real (non-placeholder) `user.name` and authentication keywords.
fn check_sem007_firewall_misclassified_as_auth(
    raw_samples: &[String],
    outputs: &[Value],
    errors: &mut Vec<Diagnostic>,
) {
    static RE_FW_STRONG: OnceLock<Regex> = OnceLock::new();
    static RE_FW_ACTION: OnceLock<Regex> = OnceLock::new();
    static RE_IP_OR_ARROW: OnceLock<Regex> = OnceLock::new();
    static RE_AUTH_KW: OnceLock<Regex> = OnceLock::new();

    let re_fw_strong = RE_FW_STRONG.get_or_init(|| {
        Regex::new(
            r"(?i:\bproto=|(?:^|[\s,(])(?:in|out):[A-Za-z0-9_./-]+|\blen=\d+)|\b(?:SYN|ACK)\b",
        )
        .expect("valid SEM-007 strong fw regex")
    });
    let re_fw_action = RE_FW_ACTION.get_or_init(|| {
        Regex::new(r"(?i)\b(?:nat|src-nat|dst-nat|forward|drop|dropped)\b")
            .expect("valid SEM-007 fw action regex")
    });
    let re_ip_or_arrow = RE_IP_OR_ARROW.get_or_init(|| {
        Regex::new(r"(?:->|\b(?:\d{1,3}\.){3}\d{1,3}\b)").expect("valid SEM-007 ip/arrow regex")
    });
    let re_auth_kw = RE_AUTH_KW.get_or_init(|| {
        Regex::new(
            r"(?i)(?:login|logon|logoff|logout|signin|sign[-_]in|signout|auth|password|passwd|credential|kerberos|oauth|saml|sshd|pubkey|publickey|\b(?:mfa|2fa|totp|sso|token|session|pam|oidc|radius|ldap|ntlm|4624|4625|4634|4647|4648|4768|4769|4771|4776)\b)",
        )
        .expect("valid SEM-007 auth keyword regex")
    });

    let mut total_3002 = 0usize;
    let mut misclassified = 0usize;
    let pair_len = raw_samples.len().min(outputs.len());

    for i in 0..pair_len {
        let out = &outputs[i];
        if out.get("class_uid").and_then(Value::as_u64) != Some(3002) {
            continue;
        }
        total_3002 += 1;
        let raw = raw_samples[i].as_str();

        let has_both_ports = get_json_path(out, "src_endpoint.port")
            .and_then(Value::as_i64)
            .is_some_and(|p| p > 0)
            && get_json_path(out, "dst_endpoint.port")
                .and_then(Value::as_i64)
                .is_some_and(|p| p > 0);
        let has_fw_tokens = re_fw_strong.is_match(raw)
            || (re_fw_action.is_match(raw) && re_ip_or_arrow.is_match(raw));

        if !has_both_ports && !has_fw_tokens {
            continue;
        }

        let has_real_user = get_json_str(out, "user.name").is_some_and(|u| {
            !(crate::vrl_compiler::is_compiler_placeholder_str(u)
                && !raw_contains_distinct_token(raw, u))
        });
        let has_auth_kw = re_auth_kw.is_match(raw);

        if !has_real_user && !has_auth_kw {
            misclassified += 1;
        }
    }

    if total_3002 > 0 && misclassified * 2 > total_3002 {
        errors.push(lint_diag(
            "SEM-007",
            "class_uid",
            format!(
                "Firewall/5-tuple network traffic misclassified as Authentication (class_uid=3002) on {misclassified}/{total_3002} event(s) without real user or authentication evidence"
            ),
            Some(
                "Reclassify firewall / 5-tuple packet logs to Network Activity (class_uid=4001) instead of Authentication (3002)."
                    .to_string(),
            ),
        ));
    }
}

/// `SEM-008`: Flag authentication/login telemetry misclassified as Network Activity (`4001`) when
/// a majority of `4001` outputs carry explicit auth event indicators and a user/credential field
/// in raw input while lacking network byte/packet flow counters or firewall allow/deny actions.
fn check_sem008_auth_misclassified_as_network(
    raw_samples: &[String],
    structured_raws: &[Option<Value>],
    outputs: &[Value],
    errors: &mut Vec<Diagnostic>,
) {
    static RE_AUTH_EVENT: OnceLock<Regex> = OnceLock::new();
    static RE_USER_CRED_TEXT: OnceLock<Regex> = OnceLock::new();
    static RE_FLOW_COUNTERS: OnceLock<Regex> = OnceLock::new();
    static RE_FW_ACTION: OnceLock<Regex> = OnceLock::new();

    let re_auth_event = RE_AUTH_EVENT.get_or_init(|| {
        Regex::new(
            r"(?i)(?:cowrie\.login|auth_fail|auth_failure|failed\s+password|accepted\s+password|invalid\s+user|authentication|\blogon\b|\blogin\b)",
        )
        .expect("valid SEM-008 auth event regex")
    });
    let re_user_cred_text = RE_USER_CRED_TEXT.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:(?:"(?:username|user_name|user|password|passwd)"|\b(?:username|user_name|user|password|passwd))\s*[:=]|\b(?:for\s+(?:invalid\s+)?user|invalid\s+user)\s+\S+)"#,
        )
        .expect("valid SEM-008 user/cred regex")
    });
    let re_flow_counters = RE_FLOW_COUNTERS.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:"(?:bytes|bytes_in|bytes_out|sentbyte|rcvdbyte|orig_bytes|resp_bytes|packets|pkts|sentpkt|rcvdpkt|orig_pkts|resp_pkts|duration)"|\b(?:bytes|bytes_in|bytes_out|sentbyte|rcvdbyte|orig_bytes|resp_bytes|packets|pkts|sentpkt|rcvdpkt|orig_pkts|resp_pkts|duration))\s*[:=]"#,
        )
        .expect("valid SEM-008 flow counters regex")
    });
    let re_fw_action = RE_FW_ACTION.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:"action"|\baction)\s*[:=]\s*"?(?:drop|deny|allow|accept|reject|block)\b"#,
        )
        .expect("valid SEM-008 fw action regex")
    });

    const USER_CRED_KEYS: &[&str] = &["username", "user_name", "user", "password", "passwd"];
    const FLOW_COUNTER_KEYS: &[&str] = &[
        "bytes",
        "bytes_in",
        "bytes_out",
        "sentbyte",
        "rcvdbyte",
        "orig_bytes",
        "resp_bytes",
        "packets",
        "pkts",
        "sentpkt",
        "rcvdpkt",
        "orig_pkts",
        "resp_pkts",
        "duration",
    ];

    let mut total_4001 = 0usize;
    let mut misclassified = 0usize;
    let pair_len = raw_samples.len().min(outputs.len());

    for i in 0..pair_len {
        let out = &outputs[i];
        if out.get("class_uid").and_then(Value::as_u64) != Some(4001) {
            continue;
        }
        total_4001 += 1;
        let raw = raw_samples[i].as_str();
        if !re_auth_event.is_match(raw) {
            continue;
        }

        let raw_json = structured_raws.get(i).and_then(Option::as_ref);
        let has_user_or_cred = re_user_cred_text.is_match(raw)
            || raw_json.is_some_and(|v| !find_json_leaves_ci(v, USER_CRED_KEYS).is_empty());
        if !has_user_or_cred {
            continue;
        }

        let out_has_flow = get_json_path(out, "traffic.bytes").is_some()
            || get_json_path(out, "traffic.bytes_in").is_some()
            || get_json_path(out, "traffic.bytes_out").is_some()
            || get_json_path(out, "traffic.packets").is_some()
            || get_json_path(out, "traffic.packets_in").is_some()
            || get_json_path(out, "traffic.packets_out").is_some()
            || get_json_path(out, "duration").is_some();
        let raw_has_flow = out_has_flow
            || re_flow_counters.is_match(raw)
            || re_fw_action.is_match(raw)
            || raw_json.is_some_and(|v| !find_json_leaves_ci(v, FLOW_COUNTER_KEYS).is_empty());

        if !raw_has_flow {
            misclassified += 1;
        }
    }

    if total_4001 > 0 && misclassified * 2 > total_4001 {
        errors.push(lint_diag(
            "SEM-008",
            "class_uid",
            format!(
                "Authentication/login telemetry misclassified as Network Activity (class_uid=4001) on {misclassified}/{total_4001} event(s) lacking network flow counters"
            ),
            Some(
                "Reclassify authentication/login events (e.g. sshd, cowrie.login, logon) to Authentication (class_uid=3002) instead of Network Activity (4001)."
                    .to_string(),
            ),
        ));
    }
}

/// `SEM-009`: Guard against broken/constant event `time` bindings when `>= 5` non-Base events
/// carry distinct raw timestamps yet all collapse to the exact same `time` integer or `time <= 0`.
fn check_sem009_constant_or_unpopulated_time(
    raw_samples: &[String],
    structured_raws: &[Option<Value>],
    outputs: &[Value],
    errors: &mut Vec<Diagnostic>,
) {
    let pair_len = raw_samples.len().min(outputs.len());
    let mut distinct_raw_ts: BTreeSet<String> = BTreeSet::new();
    let mut out_times: Vec<Option<i64>> = Vec::new();

    for i in 0..pair_len {
        let out = &outputs[i];
        if out.get("_runtime_error").is_some() {
            continue;
        }
        if out.get("class_uid").and_then(Value::as_u64) == Some(0) {
            continue;
        }
        let raw_json = structured_raws.get(i).and_then(Option::as_ref);
        let Some(raw_ts_key) = extract_normalized_raw_timestamp(&raw_samples[i], raw_json) else {
            continue;
        };
        distinct_raw_ts.insert(raw_ts_key);
        out_times.push(out.get("time").and_then(Value::as_i64));
    }

    if out_times.len() < 5 || distinct_raw_ts.len() < 2 {
        return;
    }

    let all_non_positive = out_times.iter().all(|t| t.is_none_or(|v| v <= 0));
    let mut unique_positive: BTreeSet<i64> = BTreeSet::new();
    let mut all_present_positive = true;
    for t in &out_times {
        match t {
            Some(v) if *v > 0 => {
                unique_positive.insert(*v);
            }
            _ => {
                all_present_positive = false;
            }
        }
    }
    let collapsed_to_constant = all_present_positive && unique_positive.len() == 1;

    if all_non_positive || collapsed_to_constant {
        let detail = if all_non_positive {
            format!(
                "All {} parsed events emitted missing or non-positive `time <= 0` despite {} distinct raw timestamps in input",
                out_times.len(),
                distinct_raw_ts.len()
            )
        } else {
            let constant_val = unique_positive.into_iter().next().unwrap_or(0);
            format!(
                "All {} parsed events collapsed to identical constant `time = {constant_val}` despite {} distinct raw timestamps in input",
                out_times.len(),
                distinct_raw_ts.len()
            )
        };
        errors.push(lint_diag(
            "SEM-009",
            "time",
            detail,
            Some(
                "Bind branch `time` with ParseTimestamp on the actual event timestamp field/column (e.g. VPC Flow `start` epoch seconds or ISO-8601 timestamp) instead of a constant or broken fallback."
                    .to_string(),
            ),
        ));
    }
}

/// Extract a canonical whole-second timestamp signature from a raw log line (supporting ISO-8601,
/// Apache CLF, RFC-3164 syslog, split `date`+`time`, JSON/KV epoch fields, and VPC Flow epoch
/// seconds) so `SEM-009` distinguishes genuinely distinct raw timestamps from sub-second jitter.
fn extract_normalized_raw_timestamp(raw: &str, raw_json: Option<&Value>) -> Option<String> {
    static RE_ISO: OnceLock<Regex> = OnceLock::new();
    static RE_CLF: OnceLock<Regex> = OnceLock::new();
    static RE_SYSLOG: OnceLock<Regex> = OnceLock::new();
    static RE_DATE: OnceLock<Regex> = OnceLock::new();
    static RE_TIME: OnceLock<Regex> = OnceLock::new();

    let re_iso = RE_ISO.get_or_init(|| {
        Regex::new(r"\b(\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2})\b")
            .expect("valid SEM-009 iso regex")
    });

    // For structured JSON objects, prefer explicit top-level event timestamp fields over raw
    // substring scanning so nested entity lifecycle dates (e.g. `data.envelopeSummary.created`
    // sorting alphabetically before `generatedDateTime`, or `account_created_at` beside a bursty
    // `timestamp`) never fool SEM-009 into hallucinating distinct event timestamps.
    if let Some(Value::Object(map)) = raw_json {
        const TOP_LEVEL_TS_KEYS: &[&str] = &[
            "timestamp",
            "@timestamp",
            "time",
            "eventtime",
            "event_time",
            "generateddatetime",
            "occurred_at",
            "occurredat",
            "published",
            "datetime",
            "isotimestamp",
            "iso_timestamp",
            "utc_time",
            "utctime",
            "ts",
            "edgestarttimestamp",
            "requestreceivedtimestamp",
            "stagetimestamp",
            "calendartime",
            "unixtime",
            "date_create",
        ];
        for wanted in TOP_LEVEL_TS_KEYS {
            if let Some((_, val)) = map.iter().find(|(k, _)| k.eq_ignore_ascii_case(wanted)) {
                match val {
                    Value::String(s) => {
                        if let Some(cap) = re_iso.captures(s).and_then(|c| c.get(1)) {
                            return Some(cap.as_str().to_string());
                        }
                        if let Some(sec) = parse_plausible_epoch_seconds(s, true) {
                            return Some(format!("epoch:{sec}"));
                        }
                    }
                    Value::Number(n) => {
                        let s = n.to_string();
                        if let Some(sec) = parse_plausible_epoch_seconds(&s, true) {
                            return Some(format!("epoch:{sec}"));
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    if let Some(cap) = re_iso.captures(raw).and_then(|c| c.get(1)) {
        return Some(cap.as_str().to_string());
    }

    let re_clf = RE_CLF.get_or_init(|| {
        Regex::new(
            r"\b(\d{2}/(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)/\d{4}:\d{2}:\d{2}:\d{2})\b",
        )
        .expect("valid SEM-009 clf regex")
    });
    if let Some(cap) = re_clf.captures(raw).and_then(|c| c.get(1)) {
        return Some(cap.as_str().to_string());
    }

    let re_syslog = RE_SYSLOG.get_or_init(|| {
        Regex::new(
            r"\b((?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\b",
        )
        .expect("valid SEM-009 syslog regex")
    });
    if let Some(cap) = re_syslog.captures(raw).and_then(|c| c.get(1)) {
        return Some(cap.as_str().to_string());
    }

    let re_date = RE_DATE
        .get_or_init(|| Regex::new(r"\b(\d{4}[-/]\d{2}[-/]\d{2})\b").expect("valid date regex"));
    let re_time =
        RE_TIME.get_or_init(|| Regex::new(r"\b(\d{2}:\d{2}:\d{2})\b").expect("valid time regex"));
    if let (Some(d), Some(t)) = (
        re_date.captures(raw).and_then(|c| c.get(1)),
        re_time.captures(raw).and_then(|c| c.get(1)),
    ) {
        return Some(format!("{}T{}", d.as_str(), t.as_str()));
    }

    const EPOCH_KEYS: &[&str] = &[
        "timestamp",
        "@timestamp",
        "ts",
        "time",
        "start",
        "end",
        "start_time",
        "end_time",
        "eventtime",
        "event_time",
        "created",
        "created_at",
        "published",
        "utctime",
    ];
    if let Some(val) = raw_json {
        for (_, v) in find_json_leaves_ci(val, EPOCH_KEYS) {
            if let Some(sec) = parse_plausible_epoch_seconds(&v, true) {
                return Some(format!("epoch:{sec}"));
            }
        }
    }

    // Bare space/comma-delimited Unix epoch tokens (e.g. AWS VPC Flow Log `start` epoch seconds).
    for tok in raw.split(|c: char| c.is_ascii_whitespace() || c == ',' || c == '\t') {
        let cleaned = tok.trim_matches(|c: char| matches!(c, '"' | '\'' | '[' | ']'));
        if let Some(sec) = parse_plausible_epoch_seconds(cleaned, false) {
            return Some(format!("epoch:{sec}"));
        }
    }

    None
}

fn parse_plausible_epoch_seconds(token: &str, named_field: bool) -> Option<i64> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return None;
    }
    let int_part = trimmed.split('.').next().unwrap_or("");
    if int_part.is_empty() || !int_part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if trimmed.contains('.') {
        let frac = trimmed.split('.').nth(1).unwrap_or("");
        if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    let raw_num = int_part.parse::<i64>().ok()?;
    let (min_sec, max_sec) = if named_field {
        (1_200_000_000_i64, 2_500_000_000_i64)
    } else {
        (1_400_000_000_i64, 2_200_000_000_i64)
    };
    match int_part.len() {
        10 if (min_sec..=max_sec).contains(&raw_num) => Some(raw_num),
        13 => {
            let s = raw_num / 1_000;
            (min_sec..=max_sec).contains(&s).then_some(s)
        }
        16 if named_field => {
            let s = raw_num / 1_000_000;
            (min_sec..=max_sec).contains(&s).then_some(s)
        }
        19 if named_field => {
            let s = raw_num / 1_000_000_000;
            (min_sec..=max_sec).contains(&s).then_some(s)
        }
        _ => None,
    }
}

/// `SEM-010`: Prevent forged parsers from emitting `risk_score <= 0` goose-eggs (either via a
/// literal non-positive `Constant` IR binding or in compiled VRL sample outputs).
fn check_sem010_non_positive_risk_score(
    ir: &OcsfParserIr,
    outputs: &[Value],
    errors: &mut Vec<Diagnostic>,
) {
    fn json_num_is_non_positive(v: &Value) -> bool {
        match v {
            Value::Number(n) => n
                .as_f64()
                .is_some_and(|f| !f.is_finite() || f <= 0.0 || (f as i64) <= 0),
            Value::String(s) => s
                .trim()
                .parse::<f64>()
                .ok()
                .is_some_and(|f| !f.is_finite() || f <= 0.0 || (f as i64) <= 0),
            _ => false,
        }
    }

    fn transform_has_non_positive_risk_score_const(
        target_path: &str,
        op: &TransformOp,
    ) -> Option<String> {
        if target_path == "unmapped" || target_path.starts_with("unmapped.") {
            return None;
        }
        let is_rs = target_path == "risk_score" || target_path.ends_with(".risk_score");
        match op {
            TransformOp::Constant { value } if is_rs && json_num_is_non_positive(value) => {
                Some(target_path.to_string())
            }
            TransformOp::ToInt { input } | TransformOp::ToFloat { input } if is_rs => {
                transform_has_non_positive_risk_score_const(target_path, input)
            }
            TransformOp::EnumMap {
                input,
                table,
                default,
            } if is_rs => {
                if json_num_is_non_positive(default)
                    || table.values().any(json_num_is_non_positive)
                {
                    return Some(target_path.to_string());
                }
                transform_has_non_positive_risk_score_const(target_path, input)
            }
            TransformOp::Concat { parts, .. } if is_rs => parts
                .iter()
                .find_map(|p| transform_has_non_positive_risk_score_const(target_path, p)),
            TransformOp::Object { fields } | TransformOp::ObjectArray { fields } => {
                for (k, sub) in fields {
                    let child = if target_path.is_empty() {
                        k.clone()
                    } else {
                        format!("{target_path}.{k}")
                    };
                    if let Some(hit) = transform_has_non_positive_risk_score_const(&child, sub) {
                        return Some(hit);
                    }
                }
                None
            }
            _ => None,
        }
    }

    fn output_has_non_positive_risk_score(val: &Value, prefix: &str) -> Option<(String, String)> {
        match val {
            Value::Object(map) => {
                for (k, v) in map {
                    // Never inspect raw source payloads preserved under top-level `unmapped` or `raw_data`.
                    if prefix.is_empty() && (k == "unmapped" || k == "raw_data") {
                        continue;
                    }
                    let path = if prefix.is_empty() {
                        k.clone()
                    } else {
                        format!("{prefix}.{k}")
                    };
                    if k == "risk_score" && !v.is_null() {
                        if json_num_is_non_positive(v) {
                            return Some((path, v.to_string()));
                        }
                    } else if let Some(hit) = output_has_non_positive_risk_score(v, &path) {
                        return Some(hit);
                    }
                }
                None
            }
            Value::Array(arr) => {
                for item in arr {
                    if let Some(hit) = output_has_non_positive_risk_score(item, prefix) {
                        return Some(hit);
                    }
                }
                None
            }
            _ => None,
        }
    }

    let mut bad_ir_paths: BTreeSet<String> = BTreeSet::new();
    for branch in &ir.router.branches {
        for binding in &branch.bindings {
            if let Some(hit) =
                transform_has_non_positive_risk_score_const(&binding.target_path, &binding.transform)
            {
                bad_ir_paths.insert(hit);
            }
        }
    }
    if !bad_ir_paths.is_empty() {
        let paths: Vec<&str> = bad_ir_paths.iter().map(String::as_str).collect();
        errors.push(lint_diag(
            "SEM-010",
            paths[0],
            format!(
                "IR binds a non-positive constant (<= 0) to {}",
                paths.join(", ")
            ),
            Some(
                "Never bind a constant `0` or non-positive value to `risk_score`; omit `risk_score` unless the event carries an explicit positive numeric risk/threat score (> 0)."
                    .to_string(),
            ),
        ));
    }

    let mut bad_output_count = 0usize;
    let mut first_bad: Option<(String, String)> = None;
    for out in outputs {
        if out.get("_runtime_error").is_some() {
            continue;
        }
        if let Some(hit) = output_has_non_positive_risk_score(out, "") {
            bad_output_count += 1;
            if first_bad.is_none() {
                first_bad = Some(hit);
            }
        }
    }
    if bad_output_count > 0 {
        let (path, sample_val) = first_bad.unwrap_or_else(|| ("risk_score".to_string(), "0".to_string()));
        errors.push(lint_diag(
            "SEM-010",
            &path,
            format!(
                "{bad_output_count}/{} parsed events emitted non-positive `{path} = {sample_val}`",
                outputs.len()
            ),
            Some(
                "Never emit `risk_score = 0` or negative values; guard assignments so `risk_score` is only set when > 0 and delete/omit it otherwise."
                    .to_string(),
            ),
        ));
    }
}

/// Inspects observed meaningful values of `segments` on a branch:
/// - `None`: no meaningful values were observed (path absent/null/empty/`"-"`).
/// - `Some(true)`: at least one meaningful value was observed and every one is finite numeric `<= 0`.
/// - `Some(false)`: at least one observed meaningful value is positive numeric or non-numeric.
fn source_values_all_non_positive_numeric(
    clusters: &[&SubClusterProfile],
    parsed_raws: &[Option<Value>],
    indices: &[usize],
    segments: &[String],
) -> Option<bool> {
    let mut saw_any = false;
    for &idx in indices {
        if let Some(Some(raw_val)) = parsed_raws.get(idx) {
            if let Some(v) = get_json_segments(raw_val, segments) {
                if !value_is_meaningful(v) {
                    continue;
                }
                saw_any = true;
                let non_pos = match v {
                    Value::Number(n) => n
                        .as_f64()
                        .is_some_and(|f| f.is_finite() && (f as i64) <= 0),
                    Value::String(s) => s
                        .trim()
                        .parse::<f64>()
                        .ok()
                        .is_some_and(|f| f.is_finite() && (f as i64) <= 0),
                    _ => false,
                };
                if !non_pos {
                    return Some(false);
                }
            }
        }
    }
    if saw_any {
        return Some(true);
    }
    let dotted = segments.join(".");
    let mut saw_cluster = false;
    for sc in clusters {
        if let Some(fp) = sc.fields.get(&dotted) {
            for sv in &fp.sample_values {
                let t = sv.trim();
                if t.is_empty() || t == "-" {
                    continue;
                }
                saw_cluster = true;
                let non_pos = t
                    .parse::<f64>()
                    .ok()
                    .is_some_and(|f| f.is_finite() && (f as i64) <= 0);
                if !non_pos {
                    return Some(false);
                }
            }
        }
    }
    saw_cluster.then_some(true)
}

/// `FAB-001`: Emit a Gate-4 warning whenever a required OCSF attribute (or required `at_least_one`
/// identifier) was populated solely with a compiler-synthesized placeholder default (`"unknown"`,
/// `"Unknown"`, `"0.0.0.0"`, `"n/a"`, `"none"`, `"unknown@unknown.invalid"`, or pure zero-enum
/// object fallback) that does not appear as a distinct token in the raw input.
fn check_fab001_fabricated_required_defaults(
    ir: &OcsfParserIr,
    raw_samples: &[String],
    outputs: &[Value],
    contract: &crate::contract::OcsfContract,
    warnings: &mut Vec<Diagnostic>,
) {
    let mut class_totals: BTreeMap<u32, usize> = BTreeMap::new();
    let mut class_alo_cache: BTreeMap<u32, HashSet<String>> = BTreeMap::new();
    let mut fabricated_hits: BTreeMap<(u32, String), (usize, String)> = BTreeMap::new();

    let bound_targets_by_class: BTreeMap<u32, HashSet<String>> = {
        let mut map: BTreeMap<u32, HashSet<String>> = BTreeMap::new();
        for branch in &ir.router.branches {
            let set = map.entry(branch.class_uid).or_default();
            for b in &branch.bindings {
                set.insert(strip_array_indices(&b.target_path));
                if let Some(canon) = crate::vrl_compiler::canonicalize_target_path(
                    contract,
                    branch.class_uid,
                    &b.target_path,
                ) {
                    set.insert(strip_array_indices(canon));
                }
            }
        }
        map
    };

    for (idx, out) in outputs.iter().enumerate() {
        if out.get("_runtime_error").is_some() {
            continue;
        }
        let Some(class_uid) = out
            .get("class_uid")
            .and_then(Value::as_u64)
            .and_then(|u| u32::try_from(u).ok())
        else {
            continue;
        };
        if class_uid == 0 {
            continue;
        }
        *class_totals.entry(class_uid).or_insert(0) += 1;

        let raw_line = raw_samples.get(idx).map(String::as_str).unwrap_or("");
        let alo_set = class_alo_cache.entry(class_uid).or_insert_with(|| {
            contract
                .grounding_card(class_uid)
                .map(|card| card.constraints_at_least_one.into_iter().collect())
                .unwrap_or_default()
        });

        let mut mapped_leaves = Vec::new();
        collect_mapped_ocsf_leaves(out, "", &mut mapped_leaves);
        let mut seen_in_sample: BTreeSet<String> = BTreeSet::new();

        for (leaf_path, val_str) in &mapped_leaves {
            let top = leaf_path.split('.').next().unwrap_or("");
            if ENVELOPE_FIELDS.contains(&top) || leaf_path == "time" || leaf_path == "status" {
                continue;
            }
            let norm_path = strip_array_indices(leaf_path);
            let trimmed = val_str.trim();

            if crate::vrl_compiler::is_compiler_placeholder_str(trimmed)
                && !raw_contains_distinct_token(raw_line, trimmed)
            {
                let top_clean = top.split('[').next().unwrap_or(top);
                let parent_requires_leaf = norm_path.rsplit_once('.').is_some_and(|(parent, leaf_k)| {
                    contract
                        .object_rule_at_path(class_uid, parent)
                        .is_some_and(|rule| {
                            rule.non_defaultable_required_attrs.iter().any(|k| k == leaf_k)
                                || rule.at_least_one.iter().any(|k| k == leaf_k)
                        })
                });
                let is_required_attr =
                    crate::vrl_compiler::is_compiler_fallback_required_path(class_uid, &norm_path)
                        || contract.is_path_required(class_uid, &norm_path)
                        || contract.is_path_required(class_uid, top_clean)
                        || alo_set.contains(top_clean)
                        || parent_requires_leaf;
                if is_required_attr && seen_in_sample.insert(norm_path.clone()) {
                    let entry = fabricated_hits
                        .entry((class_uid, norm_path))
                        .or_insert_with(|| (0, trimmed.to_string()));
                    entry.0 += 1;
                }
            }
        }

        // Also detect compiler zero-enum-only fallbacks on required objects (`1005 module`, `4009 direction_id`).
        if class_uid == 1005 {
            let bound = bound_targets_by_class
                .get(&1005)
                .is_some_and(|s| s.contains("module.load_type_id"));
            if !bound {
                if let Some(Value::Object(m)) = out.get("module") {
                    if m.len() == 1 && m.get("load_type_id").and_then(Value::as_i64) == Some(0) {
                        let key = (1005u32, "module.load_type_id".to_string());
                        if seen_in_sample.insert(key.1.clone()) {
                            let entry = fabricated_hits
                                .entry(key)
                                .or_insert_with(|| (0, "0".to_string()));
                            entry.0 += 1;
                        }
                    }
                }
            }
        }
        if class_uid == 4009 {
            let bound = bound_targets_by_class
                .get(&4009)
                .is_some_and(|s| s.contains("direction_id"));
            if !bound && out.get("direction_id").and_then(Value::as_i64) == Some(0) {
                let key = (4009u32, "direction_id".to_string());
                if seen_in_sample.insert(key.1.clone()) {
                    let entry = fabricated_hits
                        .entry(key)
                        .or_insert_with(|| (0, "0".to_string()));
                    entry.0 += 1;
                }
            }
        }
    }

    for ((class_uid, attr_path), (fab_count, example_val)) in fabricated_hits {
        let total = *class_totals.get(&class_uid).unwrap_or(&fab_count);
        warnings.push(lint_diag(
            "FAB-001",
            attr_path.clone(),
            format!(
                "Required OCSF attribute `{attr_path}` (class {class_uid}) was populated solely with compiler placeholder default {example_val:?} on {fab_count}/{total} event(s)"
            ),
            Some(format!(
                "Bind `{attr_path}` from an actual raw log field (or verify class {class_uid} classification) instead of relying on fabricated placeholder defaults."
            )),
        ));
    }
}

fn strip_array_indices(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut in_bracket = false;
    for ch in path.chars() {
        match ch {
            '[' => in_bracket = true,
            ']' => in_bracket = false,
            _ if !in_bracket => out.push(ch),
            _ => {}
        }
    }
    out
}

/// Returns `true` when `token` literally appears in `raw_line` as a distinct token (case-insensitive)
/// so genuinely logged values like `"user":"unknown"` or `"src_ip":"0.0.0.0"` are distinguished
/// from compiler-fabricated defaults and substrings like `"10.0.0.0"` or `"someone"`.
fn raw_contains_distinct_token(raw_line: &str, token: &str) -> bool {
    let tok = token.trim();
    if tok.is_empty() || raw_line.is_empty() {
        return false;
    }
    let raw_lc = raw_line.to_ascii_lowercase();
    let tok_lc = tok.to_ascii_lowercase();
    let raw_bytes = raw_lc.as_bytes();
    let tok_len = tok_lc.len();
    let is_ip_like = tok_lc.bytes().all(|b| b.is_ascii_digit() || b == b'.');

    let mut search_from = 0usize;
    while let Some(rel) = raw_lc[search_from..].find(&tok_lc) {
        let start = search_from + rel;
        let end = start + tok_len;
        let before_ok = if start == 0 {
            true
        } else {
            let b = raw_bytes[start - 1];
            if is_ip_like {
                !b.is_ascii_digit() && b != b'.'
            } else {
                !b.is_ascii_alphanumeric() && b != b'_'
            }
        };
        let after_ok = if end >= raw_bytes.len() {
            true
        } else {
            let b = raw_bytes[end];
            if is_ip_like {
                !b.is_ascii_digit() && b != b'.'
            } else {
                !b.is_ascii_alphanumeric() && b != b'_'
            }
        };
        if before_ok && after_ok {
            return true;
        }
        search_from = start + 1;
    }
    false
}

fn is_non_creditable_blank_sentinel(s: &str) -> bool {
    let t = s.trim();
    t.is_empty() || t == "-" || t.eq_ignore_ascii_case("null")
}

/// Returns `true` when an emitted leaf `(leaf_path, val_str)` is a compiler-synthesized
/// placeholder literal or zero-enum placeholder that must NOT receive entity coverage credit.
fn is_fabricated_placeholder_leaf(leaf_path: &str, val_str: &str, raw_line: &str) -> bool {
    let trimmed = val_str.trim();
    if crate::vrl_compiler::is_compiler_placeholder_str(trimmed)
        && !raw_contains_distinct_token(raw_line, trimmed)
    {
        return true;
    }
    if trimmed == "0" {
        let last_seg = leaf_path.rsplit('.').next().unwrap_or(leaf_path);
        if last_seg.ends_with("_id")
            || (leaf_path == "process.pid" && !raw_contains_distinct_token(raw_line, "0"))
        {
            return true;
        }
    }
    false
}

fn value_is_meaningful_for_coverage(v: &Value, raw_line: &str) -> bool {
    match v {
        Value::Null => false,
        Value::String(s) => {
            let t = s.trim();
            !is_non_creditable_blank_sentinel(t)
                && !(crate::vrl_compiler::is_compiler_placeholder_str(t)
                    && !raw_contains_distinct_token(raw_line, t))
        }
        Value::Array(arr) => arr
            .iter()
            .any(|item| value_is_meaningful_for_coverage(item, raw_line)),
        Value::Object(map) => map
            .values()
            .any(|val| value_is_meaningful_for_coverage(val, raw_line)),
        Value::Number(_) | Value::Bool(_) => true,
    }
}

/// `SEM006` (`SilentNullAndCoverage`, Part B): Compute `entity_coverage_score` (`0.0..=1.0`,
/// weighting [`HIGH_SIGNAL_HUNT_COLUMNS`] `2x`) and `unmapped_ratio` (`0.0..=1.0`).
/// Never rewards compiler-fabricated placeholder defaults (`"unknown"`, `"Unknown"`, `"n/a"`,
/// `"none"`, `"0.0.0.0"`, `*_id == 0`) unless literally present as a distinct token in raw input.
fn compute_coverage_and_unmapped(
    profile: &FeedProfile,
    ir: &OcsfParserIr,
    raw_samples: &[String],
    parsed_raws: &[Option<Value>],
    outputs: &[Value],
    silent_null_targets: &HashSet<String>,
    contract: &crate::contract::OcsfContract,
) -> (f64, f64) {
    if outputs.is_empty() {
        return (0.0, 0.0);
    }

    let bound_source_paths: HashSet<String> = collect_all_ir_source_paths(ir);

    let mut total_raw_leaves = 0usize;
    let mut unmapped_raw_leaves = 0usize;
    let mut weighted_covered = 0.0_f64;
    let mut weighted_total = 0.0_f64;

    // Fallback counters when raw samples are non-JSON (e.g. syslog / Apache combined).
    let mut fallback_mapped_leaves = 0usize;
    let mut fallback_unmapped_leaves = 0usize;

    for (idx, out) in outputs.iter().enumerate() {
        let raw_line = raw_samples.get(idx).map(String::as_str).unwrap_or("");
        let mut mapped_leaves = Vec::new();
        collect_mapped_ocsf_leaves(out, "", &mut mapped_leaves);

        let mut mapped_value_tokens = HashSet::new();
        for (leaf_path, v) in &mapped_leaves {
            if is_fabricated_placeholder_leaf(leaf_path, v, raw_line)
                || is_non_creditable_blank_sentinel(v)
            {
                continue;
            }
            let norm = v.trim().to_ascii_lowercase();
            if !norm.is_empty() {
                mapped_value_tokens.insert(norm.clone());
                let base = path_basename(&norm);
                if !base.is_empty() {
                    mapped_value_tokens.insert(base);
                }
            }
        }

        // Compute covered entity weight for this output: high-signal hunt columns (plus core SaaS,
        // email, finding, and `evidences.<high_signal>` fields) get 2.0x; other non-envelope mapped
        // OCSF attributes get 1.0x. Synthesized placeholder literals receive 0.0x credit.
        let out_class_uid = out
            .get("class_uid")
            .and_then(Value::as_u64)
            .unwrap_or(0) as u32;
        let mut out_covered_weight = 0.0_f64;
        let mut counted_high_signal: HashSet<String> = HashSet::new();
        for &col in HIGH_SIGNAL_HUNT_COLUMNS
            .iter()
            .chain(SAAS_HIGH_SIGNAL_COLUMNS.iter())
        {
            let check_populated = |path: &str| -> bool {
                get_json_path(out, path).is_some_and(|v| {
                    if col == "status_id" || col == "disposition_id" {
                        v.as_i64().is_some_and(|n| n > 0)
                    } else {
                        value_is_meaningful_for_coverage(v, raw_line)
                    }
                })
            };
            if check_populated(col) {
                out_covered_weight += 2.0;
                counted_high_signal.insert(col.to_string());
            }
            // Symmetric 2.0x credit for high-signal entities wrapped inside `evidences[]` (e.g. class 2004).
            if !col.starts_with("finding_info.")
                && !col.starts_with("policy.")
                && !col.starts_with("email")
                && col != "status_id"
                && col != "disposition_id"
            {
                let ev_col = format!("evidences.{col}");
                if check_populated(&ev_col) {
                    out_covered_weight += 2.0;
                    counted_high_signal.insert(ev_col);
                }
            }
        }
        for (path, val_str) in &mapped_leaves {
            let top = path.split('.').next().unwrap_or("");
            if ENVELOPE_FIELDS.contains(&top) || path == "time" {
                continue;
            }
            if is_fabricated_placeholder_leaf(path, val_str, raw_line)
                || is_non_creditable_blank_sentinel(val_str)
            {
                continue;
            }
            let norm_out_path = normalize_source_path_for_coverage(path);
            if counted_high_signal.iter().any(|hs| {
                path == hs
                    || norm_out_path == *hs
                    || path.starts_with(&format!("{hs}."))
                    || path.starts_with(&format!("{hs}["))
                    || norm_out_path.starts_with(&format!("{hs}."))
            }) {
                continue;
            }
            out_covered_weight += 1.0;
        }

        let mut out_missed_weight = 0.0_f64;

        if let Some(Some(raw_val)) = parsed_raws.get(idx) {
            let mut raw_leaves = Vec::new();
            collect_non_empty_json_leaves(raw_val, "", &mut raw_leaves);
            let has_time = out.get("time").and_then(Value::as_i64).is_some();
            // First pass: evaluate direct/token representation and record normalized represented paths
            // so duplicated raw/labeled echo subtrees (e.g. `msg.header.*` alongside mapped
            // `msg.normalizedHeader.*`) are never double-penalized.
            let mut leaf_flags: Vec<bool> = Vec::with_capacity(raw_leaves.len());
            let mut represented_norm_paths: HashSet<String> = HashSet::new();
            for (raw_path, raw_str) in &raw_leaves {
                let rep = is_raw_leaf_represented(
                    raw_path,
                    raw_str,
                    &bound_source_paths,
                    ir,
                    out,
                    &mapped_value_tokens,
                    has_time,
                    contract,
                );
                if rep {
                    represented_norm_paths.insert(normalize_source_path_for_coverage(raw_path));
                }
                leaf_flags.push(rep);
            }

            // Deduplicate missed schema paths per sample so multi-element JSON arrays
            // (e.g. Okta `target[0..N]`, `request.ipChain[0..N]`) do not multiply penalty by N.
            let mut penalized_paths: HashSet<String> = HashSet::new();

            for ((raw_path, raw_str), rep) in raw_leaves.iter().zip(leaf_flags.into_iter()) {
                total_raw_leaves += 1;
                let norm_missed = normalize_source_path_for_coverage(raw_path);
                let native_ocsf_preserved = matches!(
                    ir.framing.format,
                    crate::types::DetectedFormat::NativeOcsf
                ) && out_class_uid > 0
                    && (ENVELOPE_FIELDS.contains(&raw_path.split('.').next().unwrap_or(""))
                        || raw_path == "time"
                        || raw_path.starts_with("unmapped.")
                        || get_json_path(out, raw_path).is_some_and(value_is_meaningful));
                let represented = rep
                    || native_ocsf_preserved
                    || is_duplicate_echo_of_mapped(&norm_missed, &represented_norm_paths);
                if !represented {
                    unmapped_raw_leaves += 1;
                    if penalized_paths.insert(norm_missed) {
                        out_missed_weight += raw_leaf_signal_weight(
                            profile,
                            raw_path,
                            raw_str,
                            out_class_uid,
                            contract,
                        );
                    }
                }
            }
        } else {
            // Non-JSON raw log: inspect `unmapped` object (which now retains only genuinely
            // unmapped vendor fields after `vrl_compiler` strips consumed raw paths) vs mapped
            // non-envelope leaves, still guarding against duplicate value echoes or hand-written VRL.
            let mut unmapped_sub = Vec::new();
            if let Some(unmapped_val) = out.get("unmapped") {
                collect_non_empty_json_leaves(unmapped_val, "", &mut unmapped_sub);
            }
            let has_time = out.get("time").and_then(Value::as_i64).is_some();
            let non_env_mapped = mapped_leaves
                .iter()
                .filter(|(p, v)| {
                    !ENVELOPE_FIELDS.contains(&p.split('.').next().unwrap_or(""))
                        && !is_fabricated_placeholder_leaf(p, v, raw_line)
                        && !is_non_creditable_blank_sentinel(v)
                })
                .count();
            fallback_mapped_leaves += non_env_mapped;
            for (u_path, u_val) in &unmapped_sub {
                if is_syslog_header_framing(profile, u_path) {
                    continue;
                }
                let represented = is_raw_leaf_represented(
                    u_path,
                    u_val,
                    &bound_source_paths,
                    ir,
                    out,
                    &mapped_value_tokens,
                    has_time,
                    contract,
                );
                if !represented {
                    fallback_unmapped_leaves += 1;
                    out_missed_weight +=
                        raw_leaf_signal_weight(profile, u_path, u_val, out_class_uid, contract);
                }
            }
            // For non-JSON raw logs (no raw JSON leaf inventory), penalize silently nulled
            // bindings explicitly in the coverage denominator.
            for target in silent_null_targets {
                if !get_json_path(out, target).is_some_and(value_is_meaningful) {
                    let w = if HIGH_SIGNAL_HUNT_COLUMNS.contains(&target.as_str()) {
                        2.0
                    } else {
                        1.0
                    };
                    out_missed_weight += w;
                }
            }
        }

        weighted_covered += out_covered_weight;
        weighted_total += out_covered_weight + out_missed_weight;
    }

    let unmapped_ratio = if total_raw_leaves > 0 {
        (unmapped_raw_leaves as f64 / total_raw_leaves as f64).clamp(0.0, 1.0)
    } else if fallback_mapped_leaves + fallback_unmapped_leaves > 0 {
        (fallback_unmapped_leaves as f64
            / (fallback_mapped_leaves + fallback_unmapped_leaves) as f64)
            .clamp(0.0, 1.0)
    } else {
        // Non-JSON logs with zero mapped fields and zero unmapped fields are effectively unmapped.
        if weighted_covered == 0.0 {
            1.0
        } else {
            0.0
        }
    };

    let entity_coverage_score = if weighted_total > 0.0 {
        (weighted_covered / weighted_total).clamp(0.0, 1.0)
    } else {
        0.0
    };

    (entity_coverage_score, unmapped_ratio)
}

/// Exempt wire-protocol header framing fields that carry transport/parser directives rather than
/// security telemetry from coverage and unmapped-ratio penalties:
/// - Syslog (RFC 5424 / RFC 3164): `procid`, `msgid`
/// - CEF: `cefVersion` (always wire version `0`)
/// - LEEF: `leef_version`, `devTimeFormat` (wire version & timestamp parser format hint)
fn is_syslog_header_framing(profile: &FeedProfile, u_path: &str) -> bool {
    let leaf = u_path
        .rsplit('.')
        .next()
        .unwrap_or(u_path)
        .to_ascii_lowercase();
    match profile.format {
        crate::types::DetectedFormat::Syslog => matches!(leaf.as_str(), "procid" | "msgid"),
        crate::types::DetectedFormat::Cef => matches!(leaf.as_str(), "cefversion"),
        crate::types::DetectedFormat::Leef => matches!(leaf.as_str(), "leef_version" | "devtimeformat"),
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn is_raw_leaf_represented(
    raw_path: &str,
    raw_str: &str,
    bound_source_paths: &HashSet<String>,
    ir: &OcsfParserIr,
    out: &Value,
    mapped_value_tokens: &HashSet<String>,
    has_time: bool,
    contract: &crate::contract::OcsfContract,
) -> bool {
    // 1. Direct binding from this raw path whose target is populated in `out`.
    let norm_raw_path = normalize_source_path_for_coverage(raw_path);
    if bound_source_paths.contains(raw_path) || bound_source_paths.contains(&norm_raw_path) {
        for branch in &ir.router.branches {
            for b in &branch.bindings {
                let sources = primary_source_paths(&b.transform);
                let src_matches = sources.iter().any(|s| {
                    let joined = s.join(".");
                    joined == raw_path
                        || normalize_source_path_for_coverage(&joined) == norm_raw_path
                });
                if src_matches {
                    let canon_target = crate::vrl_compiler::canonicalize_target_path(
                        contract,
                        branch.class_uid,
                        &b.target_path,
                    );
                    if get_json_path(out, &b.target_path).is_some_and(value_is_meaningful)
                        || canon_target
                            .is_some_and(|ct| get_json_path(out, ct).is_some_and(value_is_meaningful))
                    {
                        return true;
                    }
                }
            }
            if let Some(time_op) = &branch.time {
                if has_time
                    && primary_source_paths(time_op).iter().any(|s| {
                        let joined = s.join(".");
                        joined == raw_path
                            || normalize_source_path_for_coverage(&joined) == norm_raw_path
                    })
                {
                    return true;
                }
            }
            if let Some(status_rule) = &branch.status {
                if primary_source_paths(&status_rule.source).iter().any(|s| {
                    let joined = s.join(".");
                    joined == raw_path
                        || normalize_source_path_for_coverage(&joined) == norm_raw_path
                }) && (out.get("status_id").is_some() || out.get("disposition_id").is_some())
                {
                    return true;
                }
            }
            if let Some(sev_op) = &branch.severity_source {
                if primary_source_paths(sev_op).iter().any(|s| {
                    let joined = s.join(".");
                    joined == raw_path
                        || normalize_source_path_for_coverage(&joined) == norm_raw_path
                }) && out.get("severity_id").is_some()
                {
                    return true;
                }
            }
            if let ActivityRule::Mapped { source, .. } = &branch.activity {
                if primary_source_paths(source).iter().any(|s| {
                    let joined = s.join(".");
                    joined == raw_path
                        || normalize_source_path_for_coverage(&joined) == norm_raw_path
                }) && out.get("activity_id").is_some()
                {
                    return true;
                }
            }
        }
    }

    // 2. Discriminator or branch match_field_path (e.g., Sysmon event_id, FortiGate type/subtype)
    // determines class_uid/activity_id.
    let classified = out.get("class_uid").and_then(Value::as_u64).is_some_and(|c| c != 0);
    if classified {
        if let Some(disc) = &ir.router.discriminator_path {
            let disc_joined = disc.join(".");
            if disc_joined == raw_path
                || normalize_source_path_for_coverage(&disc_joined) == norm_raw_path
            {
                return true;
            }
        }
        for branch in &ir.router.branches {
            for cond in &branch.match_conditions {
                if let Some(fp) = cond.field_path() {
                    let fp_joined = fp.join(".");
                    if fp_joined == raw_path
                        || normalize_source_path_for_coverage(&fp_joined) == norm_raw_path
                    {
                        return true;
                    }
                }
            }
        }
    }

    // 3. Value match against mapped (non-unmapped, non-raw_data) OCSF leaf values.
    let norm = raw_str.trim().to_ascii_lowercase();
    if norm.is_empty() {
        return true;
    }
    if mapped_value_tokens.contains(&norm) {
        return true;
    }
    let base = path_basename(&norm);
    if !base.is_empty() && mapped_value_tokens.contains(&base) {
        return true;
    }
    // Check host:port, KV hash (`SHA256=abcd...`), URL components, or RFC-5322 `<email>` /
    // `<msgid>` / quoted/delimited wrappers extracted into mapped leaves.
    if norm.contains(':') || norm.contains('=') || norm.contains('/') {
        for tok in mapped_value_tokens {
            if tok.len() >= 4 && (norm.contains(tok.as_str()) || tok.contains(norm.as_str())) {
                return true;
            }
        }
    } else if norm.contains('<')
        || norm.contains('@')
        || norm.contains(',')
        || norm.contains(';')
        || norm.contains('"')
        || norm.contains(' ')
    {
        for tok in mapped_value_tokens {
            if tok.len() >= 5 && norm.contains(tok.as_str()) {
                return true;
            }
        }
    }
    // Timestamp leaf represented via `time`.
    has_time && looks_like_timestamp_field(raw_path, raw_str)
}

/// Detect duplicated raw/labeled/original echo leaves whose canonical normalized sibling is already
/// mapped on the same event (e.g. `msg.header.from` when `msg.normalizedheader.from` is mapped, or
/// `msgparts.labeledname` when `msgparts.detectedname` is mapped). Never exempts anything unless
/// its normalized twin is actually represented!
fn is_duplicate_echo_of_mapped(
    norm_path: &str,
    represented_norm_paths: &HashSet<String>,
) -> bool {
    if let Some((prefix, rest)) = norm_path.split_once(".header.") {
        if represented_norm_paths.contains(&format!("{prefix}.normalizedheader.{rest}"))
            || represented_norm_paths.contains(&format!("{prefix}.normalized_header.{rest}"))
        {
            return true;
        }
    }
    if let Some((prefix, rest)) = norm_path.split_once(".normalizedheader.") {
        if represented_norm_paths.contains(&format!("{prefix}.header.{rest}")) {
            return true;
        }
    }
    if let Some((parent, leaf)) = norm_path.rsplit_once('.') {
        for (raw_pfx, norm_pfx) in [
            ("labeled", "detected"),
            ("labeled_", "detected_"),
            ("raw_", ""),
            ("original_", ""),
            ("orig_", ""),
        ] {
            if let Some(stem) = leaf.strip_prefix(raw_pfx) {
                if !stem.is_empty()
                    && represented_norm_paths.contains(&format!("{parent}.{norm_pfx}{stem}"))
                {
                    return true;
                }
            }
        }
    }
    false
}

fn raw_leaf_signal_weight(
    profile: &FeedProfile,
    raw_path: &str,
    raw_val: &str,
    class_uid: u32,
    contract: &crate::contract::OcsfContract,
) -> f64 {
    let path_lower = normalize_source_path_for_coverage(raw_path);
    let leaf = path_lower.rsplit('.').next().unwrap_or(path_lower.as_str());

    // 0. Contract-impossible protocol subtrees: if raw path carries `*.tls.*` / `*.cert.*`
    //    and the target OCSF class has NO `tls` (or `evidences.tls`) attribute in the active
    //    OCSF contract (e.g. class `4009 Email Activity`), preserve losslessly in `unmapped`
    //    with zero Gate-5 penalty instead of demanding an impossible binding.
    let is_tls_subtree = path_lower.starts_with("tls.")
        || path_lower.contains(".tls.")
        || path_lower.starts_with("cert.")
        || path_lower.contains(".cert.");
    if is_tls_subtree
        && class_uid != 0
        && !contract.attribute_exists(class_uid, "tls")
        && !contract.attribute_exists(class_uid, "evidences.tls")
    {
        return 0.0;
    }

    // 0b. High-signal scoped OTel / GenAI / MCP / trace / container nested paths checked BEFORE
    //     low-signal boilerplate rules (which exempt bare Zeek `uid` but must never hide nested
    //     `ai_agent.uid`, `trace.uid`, `span.uid`, `pod.uid`, or `gen_ai.*`/`mcp.*`).
    if path_lower.contains('.') {
        let is_scoped_ai_or_container = path_lower.starts_with("gen_ai.")
            || path_lower.contains(".gen_ai.")
            || path_lower.starts_with("mcp.")
            || path_lower.contains(".mcp.")
            || path_lower.ends_with(".container.name")
            || path_lower.ends_with(".container.id")
            || path_lower.ends_with(".pod.name")
            || path_lower.ends_with(".pod.uid")
            || path_lower.ends_with(".ai_model.name")
            || path_lower.ends_with(".ai_model.ai_provider")
            || path_lower.ends_with(".ai_agent.name")
            || path_lower.ends_with(".ai_agent.uid")
            || path_lower.ends_with(".ai_capability.name")
            || path_lower.ends_with(".ai_status.stop_reason")
            || path_lower.ends_with(".ai_status.permission_result");
        if is_scoped_ai_or_container {
            return 2.0;
        }
        let is_scoped_trace = path_lower.ends_with(".trace_id")
            || path_lower.ends_with(".span_id")
            || path_lower == "trace.id"
            || path_lower == "trace.uid"
            || path_lower == "span.id"
            || path_lower == "span.uid";
        if is_scoped_trace && (class_uid == 0 || contract.attribute_exists(class_uid, "trace")) {
            return 2.0;
        }
    }

    // 1. Exclude verbose SaaS debug/telemetry/envelope boilerplate subtrees FIRST so vendor-internal
    //    diagnostics, ISP metadata, and proxy-chain echoes (which belong in `unmapped`, e.g. Okta
    //    `debugContext.debugData.*`, `securityContext.*`, `request.ipChain.*`, `transaction.*`)
    //    never drown out core security entity coverage.
    //    Also exempt Azure Log Analytics ingestion table-name column (`Type: "*_CL"` / native table)
    //    since it identifies the SIEM storage table rather than an event security entity.
    if raw_path == "Type"
        && (raw_val.ends_with("_CL")
            || raw_val.starts_with("ASim")
            || raw_val.starts_with("Corelight_")
            || matches!(
                raw_val,
                "CommonSecurityLog"
                    | "Syslog"
                    | "SecurityEvent"
                    | "AWSCloudTrail"
                    | "AuditLogs"
                    | "SigninLogs"
                    | "DeviceProcessEvents"
                    | "DeviceNetworkEvents"
                    | "DeviceFileEvents"
                    | "DeviceLogonEvents"
                    | "DeviceEvents"
                    | "EmailEvents"
                    | "CloudAppEvents"
                    | "IdentityLogonEvents"
                    | "BehaviorAnalytics"
                    | "SecurityAlert"
                    | "SecurityIncident"
                    | "DnsEvents"
                    | "W3CIISLog"
                    | "AzureActivity"
                    | "AzureDiagnostics"
                    | "OfficeActivity"
            ))
    {
        return 0.0;
    }
    if is_low_signal_saas_boilerplate(&path_lower, leaf) {
        return 0.0;
    }

    // 1b. Structural non-entity classifier/engine score matrices & MIME/WinEventLog envelope flags:
    //     only exempt when the value itself has NO security entity shape (not IP/URL/email/hash/path).
    let val_trim = raw_val.trim();
    let looks_like_entity = val_trim.parse::<IpAddr>().is_ok()
        || val_trim.starts_with("http://")
        || val_trim.starts_with("https://")
        || (val_trim.len() == 64 && val_trim.bytes().all(|b| b.is_ascii_hexdigit()))
        || (val_trim.contains('@') && val_trim.contains('.') && !val_trim.contains(' '));
    if !looks_like_entity
        && (path_lower.contains(".scores.")
            || path_lower.contains(".classifiers.")
            || path_lower.starts_with("pps.")
            || leaf.contains("defsversion")
            || leaf.contains("engineversion")
            || matches!(
                leaf,
                "structureid"
                    | "structure_id"
                    | "database64"
                    | "data_base64"
                    | "isvirtual"
                    | "is_virtual"
                    | "iscorrupted"
                    | "is_corrupted"
                    | "istimedout"
                    | "is_timed_out"
                    | "isarchive"
                    | "is_archive"
                    | "isprotected"
                    | "is_protected"
                    | "isdeleted"
                    | "is_deleted"
                    | "isrewritten"
                    | "is_rewritten"
                    | "resolvestatus"
                    | "resolve_status"
                    | "cipherbits"
                    | "cipher_bits"
                    | "fromhashed"
                    | "from_hashed"
                    | "rcptshashed"
                    | "rcpts_hashed"
                    | "isfinal"
                    | "is_final"
                    | "suborgs"
                    | "routes"
                    | "qid"
                    | "usertype"
                    | "recordnumber"
                    | "opcode"
                    | "sourcename"
                    | "taskcategory"
                    | "logname"
                    | "key_length"
                    | "token_elevation_type"
                    | "impersonation_level"
            )
            || (matches!(profile.format, crate::types::DetectedFormat::SectionKv)
                && matches!(leaf, "eventtype" | "type" | "keywords" | "logon_guid")))
    {
        return 0.0;
    }

    // Optional SaaS geo enrichment leaves carry lower weight than primary actor/endpoint/target entities.
    if path_lower.ends_with(".geographicalcontext.city")
        || path_lower.ends_with(".geographicalcontext.country")
    {
        return 0.5;
    }

    // 2. Check Stage-1 empirical field profile if available.
    for cluster in &profile.sub_clusters {
        if let Some(fp) = cluster.fields.get(raw_path) {
            if fp.ip_ratio >= 0.5
                || fp.url_ratio >= 0.5
                || fp.http_method_ratio >= 0.5
                || fp.http_status_ratio >= 0.5
                || fp.sha256_ratio >= 0.5
                || fp.kv_hash_ratio >= 0.5
                || fp.file_path_ratio >= 0.5
                || fp.win_path_ratio >= 0.5
                || fp.domain_ratio >= 0.5
                || fp.domain_user_ratio >= 0.5
                || fp.email_ratio >= 0.5
                || fp.outcome_ratio >= 0.5
            {
                return 2.0;
            }
        }
    }

    // 3. Check high-signal hunt column name hints or value shapes (avoid noisy substring traps like
    //    `postalcode` matching `code` or `dthash` matching `hash`).
    const HIGH_SIGNAL_EXACT: &[&str] = &[
        "ip", "srcip", "dstip", "src_ip", "dst_ip", "dest_ip", "client_ip", "clientip",
        "ipaddress", "host", "hostname", "computer", "computername", "devname", "domain",
        "user", "username", "targetusername", "account", "principal", "process", "image",
        "cmd", "command", "commandline", "cmd_line", "file", "filename", "filepath", "path",
        "hash", "hashes", "sha256", "sha256hashdata", "md5", "method", "http_method", "url",
        "uri", "full_url", "status", "status_code", "rcode", "query", "qname", "operation",
        "eventname", "alternateid", "result",
        // AI / LLM / MCP / GenAI (OCSF 1.10.0 `ai_operation` profile)
        "model", "model_id", "modelid", "model_name", "ai_model", "llm_model",
        "ai_provider", "model_provider", "llm_provider", "custom_llm_provider",
        "agent", "agent_name", "agent_id", "ai_agent", "agent_uid",
        "tool", "tool_name", "mcp_tool", "capability", "capability_name", "ai_capability",
        "mcp_server", "mcp_transport",
        "stop_reason", "finish_reason", "finish_reasons", "permission_result", "permission_decision",
        "guardrail_action", "guardrail_result",
        "prompt_tokens", "completion_tokens", "input_tokens", "output_tokens", "total_tokens",
        "inputtokencount", "outputtokencount", "tokens_in", "tokens_out",
        "ai_role", "prompt_text", "response_text",
        // Container / Kubernetes / Cloud / OSINT / LB / Proxy / Classification
        "container_name", "container_id", "container_uid", "container_image", "container_image_name",
        "pod_name", "pod_uid", "pod_uuid", "namespace_pid", "orchestrator",
        "cloud_provider", "cloud_region", "aws_region", "awsregion", "account_id", "accountid",
        "subscription_id", "project_id",
        "ioc_value", "indicator_value", "threat_feed", "tlp",
        "lb_name", "load_balancer", "x_forwarded_for", "xff", "proxy_ip",
        "data_classification", "sensitivity_label", "confidentiality",
    ];
    let is_trace_leaf = matches!(leaf, "trace_id" | "traceid" | "traceparent" | "span_id" | "spanid");
    if HIGH_SIGNAL_EXACT.contains(&leaf)
        || (is_trace_leaf && (class_uid == 0 || contract.attribute_exists(class_uid, "trace")))
        || raw_val.parse::<IpAddr>().is_ok()
        || raw_val.starts_with("http://")
        || raw_val.starts_with("https://")
    {
        return 2.0;
    }
    1.0
}

fn is_low_signal_saas_boilerplate(path_lower: &str, leaf: &str) -> bool {
    // Windows Event XML `<System>` envelope boilerplate & XML namespace declarations
    if leaf == "@xmlns" || leaf.starts_with("@xmlns:") || path_lower.starts_with("_envelope.") {
        return true;
    }
    if path_lower.starts_with("event.system.")
        && (matches!(
            leaf,
            "version"
                | "opcode"
                | "task"
                | "keywords"
                | "correlation"
                | "eventrecordid"
                | "level"
                | "channel"
                | "@name"
                | "@guid"
                | "@processid"
                | "@threadid"
                | "@userid"
                | "name"
                | "guid"
                | "processid"
                | "threadid"
                | "userid"
        ) || path_lower.starts_with("event.system.provider.")
            || path_lower.starts_with("event.system.execution.")
            || path_lower.starts_with("event.system.security."))
    {
        return true;
    }

    // Kubernetes pod/node labels & annotations (`*_labels.*`, `*.labels.*`, `*.annotations.*`,
    // `pod_labels.*`, `k8s.*_labels.*`, `*_annotations.*`).
    let mut seg_iter = path_lower.split('.').peekable();
    while let Some(seg) = seg_iter.next() {
        if seg_iter.peek().is_some()
            && (seg == "labels"
                || seg == "annotations"
                || seg.ends_with("_labels")
                || seg.ends_with("_annotations"))
        {
            return true;
        }
    }

    // OpenTelemetry envelope boilerplate (`scope.*`, `instrumentation_scope.*`, `flags`, `dropped_*_count`).
    if path_lower.starts_with("scope.")
        || path_lower.contains(".scope.")
        || path_lower.starts_with("instrumentation_scope.")
        || path_lower.contains(".instrumentation_scope.")
        || path_lower.starts_with("instrumentationscope.")
        || path_lower.contains(".instrumentationscope.")
        || path_lower == "body.kind"
        || leaf == "flags"
        || leaf == "schema_url"
        || leaf == "aggregation_temporality"
        || leaf == "aggregation_temporality_id"
        || leaf == "exemplars"
        || leaf == "monotonic"
        || leaf == "kind_id"
        || leaf == "severity_number"
        || leaf == "entity_refs"
        || leaf == "parent_span_id"
        || (leaf.starts_with("dropped_") && leaf.ends_with("_count"))
    {
        return true;
    }

    // Zeek / DNS / netfilter / auditd low-level wire header bitflags, packet counters, & kernel registers.
    if matches!(
        leaf,
        "aa"
            | "ra"
            | "rd"
            | "tc"
            | "z"
            | "missed_bytes"
            | "local_orig"
            | "local_resp"
            | "history"
            | "orig_pkts"
            | "resp_pkts"
            | "orig_ip_bytes"
            | "resp_ip_bytes"
            | "uid"
            | "tunnel_parents"
            // Netfilter / iptables IP/TCP wire header fields (no OCSF equivalent)
            | "tos"
            | "prec"
            | "ttl"
            | "window"
            | "seq"
            | "ack"
            | "physin"
            | "physout"
            | "flowlbl"
            | "hoplimit"
            | "urgp"
            | "res"
            | "df"
            // Linux auditd kernel register & capability bitfields (no OCSF equivalent)
            | "a0"
            | "a1"
            | "a2"
            | "a3"
            | "cap_fp"
            | "cap_fi"
            | "cap_fe"
            | "cap_fver"
            | "cap_frootid"
            | "rdev"
            | "dev"
            | "inode"
            | "item"
            | "items"
            | "ses"
            | "fsgid"
            | "fsuid"
            | "egid"
            | "euid"
            | "sgid"
            | "suid"
            | "nametype"
            // Suricata / Zeek wire bookkeeping & TLS/RDP/X509 low-level metadata
            | "pcap_cnt"
            | "tx_id"
            | "pkt_src"
            | "ts_progress"
            | "tc_progress"
            | "corelight_shunted"
            | "cert_chain_fps"
            | "cert_count"
            | "cert_permanent"
            | "cert_type"
            | "client_channels"
            | "channels_joined"
            | "desktop_height"
            | "desktop_width"
            | "encryption_level"
            | "encryption_method"
            | "cshka"
            | "curve"
            | "hassh"
            | "hasshalgorithms"
            | "hasshserver"
            | "hasshserveralgorithms"
            | "hasshversion"
            // Firewall/IPS internal policy/interface UUIDs & vendor risk/productivity indices
            | "snortversionid"
            | "generatorid"
            | "signaturerevision"
            | "inlineresultid"
            | "inlineresultreasonid"
            | "priorityid"
            | "realmid"
            | "instanceid"
            | "eventmicrosecond"
            | "firstpacketsecond"
            | "clientapplicationid"
            | "applicationid"
            | "webapplicationid"
            | "initiatorcountryid"
            | "initiatorcontinentcode"
            | "initiatorcountrycode"
            // Linux eBPF / container / task runtime flags & kernel thread IDs
            | "in_init_tree"
            | "zombie"
            | "tid"
            | "tgid"
            | "batch"
            | "parent_exec_id"
            | "workload"
            | "workload_kind"
            | "ancestors"
            | "magic"
            // Cloud/SecurityHub/EDR schema & internal sensor telemetry
            | "schemaversion"
            | "recordstate"
            | "workflowstate"
            | "processedat"
            | "updatedat"
            | "productarn"
            | "companyname"
            | "productname"
            | "configbuild"
            | "configstatehash"
            | "effectivetransmissionclass"
            | "entitlements"
            | "contextthreadid"
            | "requesttype"
            | "event_platform"
            | "fdr_event_type"
            | "cid"
            // Azure Log Analytics / Sentinel workspace collector storage & billing columns
            | "managementgroupname"
            | "mg"
            | "_itemid"
            | "_billedsize"
            | "_isbillable"
            | "_subscriptionid"
            | "_resourceid"
            | "tablename"
            | "rawdata"
            | "sourcesystem"
            | "tenantid"
            // Corelight / Zeek v3 sensor capture & wire-bookkeeping columns
            | "capture_source"
            | "is_orig"
            | "fuid"
            | "kuid"
            | "conn_uids"
            | "last_active_interval"
            | "last_active_session"
            | "long_conns"
            | "write_ts"
            | "reserved"
            | "annotations"
            | "index_range"
            | "entropy"
            | "attribute_id"
    ) || leaf.ends_with("productivityindex")
        || leaf.ends_with("riskindex")
        || leaf.ends_with("interfaceuuid")
        || leaf.ends_with("zoneuuid")
        || leaf.ends_with("policyuuid")
        || leaf.ends_with("policyrevuuid")
        || leaf.starts_with("capture_metadata_")
        || leaf.starts_with("id_orig_h_n")
        || leaf.starts_with("id_resp_h_n")
        || ((leaf.starts_with("devicecustom")
            || leaf.starts_with("flexstring")
            || leaf.starts_with("flexdate")
            || leaf.starts_with("cs")
            || leaf.starts_with("cn")
            || leaf.starts_with("c6a")
            || leaf.starts_with("cfp"))
            && leaf.ends_with("label")
            && leaf.len() >= 8)
        || matches!(
            leaf,
            "src_latitude"
                | "src_longitude"
                | "dst_latitude"
                | "dst_longitude"
                | "latitude"
                | "longitude"
                | "lat"
                | "lng"
                | "src_timezone"
                | "dst_timezone"
                | "src_geoip_src"
                | "dst_geoip_src"
                | "user_generated"
                | "bypass_traffic"
                | "css_color"
        )
        || path_lower.starts_with("feature_contribution.")
        || path_lower.starts_with("feature_differences.")
        || path_lower.starts_with("feature_importance.")
        || path_lower.starts_with("feature_values.")
        || leaf.starts_with("aisecurity")
        || leaf.starts_with("edgepathing")
        || leaf.starts_with("edgecolo")
        || leaf.starts_with("edgecf")
        || leaf.starts_with("cache")
        || leaf.starts_with("botdetection")
        || leaf.starts_with("bottags")
        || leaf.starts_with("botscore")
        || leaf.starts_with("icann_")
        || path_lower.starts_with("productfields.")
        || path_lower.starts_with("metadata.flow")
        || path_lower.starts_with("alert.metadata.")
        || path_lower == "alert.gid"
        || path_lower == "alert.rev"
        || path_lower.starts_with("basic_constraints.")
        || path_lower.starts_with("certificate.")
        || path_lower.starts_with("data_channel.")
        || path_lower.contains(".namespaces.")
        || path_lower.contains(".orig_h_name.")
        || path_lower.contains(".resp_h_name.")
        || path_lower.ends_with(".severity.normalized")
        || path_lower == "workflow.status"
        || matches!(
            leaf,
            "clienttcprttms"
                | "clientmtlsauthstatus"
                | "clienttlskeyexchangegroup"
                | "clientipclass"
                | "clientlatitude"
                | "clientlongitude"
                | "clientregioncode"
                | "clientdevicetype"
                | "clientasndescription"
                | "clientrequestsource"
                | "counter"
                | "epoch"
        )
    {
        return true;
    }

    // Vendor internal risk-index / entitlement / schema revision boilerplate.
    if leaf.ends_with("_version")
        || leaf.starts_with("entitlement_")
        || leaf.ends_with("_risk_index")
        || leaf.ends_with("riskindex")
        || leaf.ends_with("productivityindex")
        || matches!(
            leaf,
            "schema_version"
                | "schemaversion"
                | "risk_index"
                | "record_type"
                | "recordtype"
                | "event_version"
        )
    {
        return true;
    }

    path_lower.starts_with("debugcontext.")
        || path_lower.starts_with("transaction.")
        || path_lower.starts_with("request.ipchain.")
        || path_lower.starts_with("securitycontext.")
        || path_lower.contains(".geolocation.")
        || path_lower.ends_with(".geographicalcontext.postalcode")
        || path_lower.ends_with(".geographicalcontext.state")
        || path_lower.contains("postalcode")
        || path_lower.contains("dthash")
        || matches!(
            path_lower,
            "client.zone"
                | "client.device"
                | "client.id"
                | "client.useragent.os"
                | "client.useragent.browser"
                | "authenticationcontext.authenticationprovider"
                | "authenticationcontext.authenticationstep"
                | "authenticationcontext.credentialprovider"
                | "authenticationcontext.credentialtype"
                | "authenticationcontext.externalsessionid"
                | "authenticationcontext.rootsessionid"
                | "authenticationcontext.interface"
                | "actor.type"
                | "target.type"
        )
        || path_lower.starts_with("authenticationcontext.issuer.")
        || matches!(
            leaf,
            "version"
                | "legacyeventtype"
                | "uuid"
                | "eventversion"
                | "eventcategory"
                | "managementevent"
        )
}

/// Normalize dotted/bracketed source paths for coverage matching:
/// - `target[0].alternateId` / `target.0.alternateId` / `target[].alternateId` -> `target.alternateid`
/// - `actor.alternateId` -> `actor.alternateid`
fn normalize_source_path_for_coverage(path: &str) -> String {
    let mut parts: Vec<String> = Vec::new();
    for dot_part in path.split('.').filter(|s| !s.is_empty()) {
        if dot_part == "*" {
            continue;
        }
        let mut rest = dot_part;
        while let Some(open) = rest.find('[') {
            let head = &rest[..open];
            if !head.is_empty() && head != "*" && !head.bytes().all(|b| b.is_ascii_digit()) {
                parts.push(head.to_ascii_lowercase());
            }
            if let Some(close_rel) = rest[open + 1..].find(']') {
                let inner = &rest[open + 1..open + 1 + close_rel];
                if !inner.is_empty() && inner != "*" && !inner.bytes().all(|b| b.is_ascii_digit()) {
                    parts.push(inner.to_ascii_lowercase());
                }
                rest = &rest[open + 1 + close_rel + 1..];
            } else {
                let tail = &rest[open..];
                if !tail.is_empty() {
                    parts.push(tail.to_ascii_lowercase());
                }
                rest = "";
                break;
            }
        }
        if !rest.is_empty() && rest != "*" && !rest.bytes().all(|b| b.is_ascii_digit()) {
            parts.push(rest.to_ascii_lowercase());
        }
    }
    parts.join(".")
}

fn looks_like_timestamp_field(raw_path: &str, raw_val: &str) -> bool {
    let bytes = raw_val.as_bytes();
    if bytes.len() >= 19
        && (bytes[4] == b'-' || bytes[4] == b'/')
        && bytes[7] == bytes[4]
        && (bytes[10] == b'T' || bytes[10] == b' ')
        && bytes[13] == b':'
        && bytes[16] == b':'
        && bytes[0..4].iter().all(u8::is_ascii_digit)
    {
        return true;
    }
    let leaf = raw_path
        .rsplit('.')
        .next()
        .unwrap_or(raw_path)
        .to_ascii_lowercase();
    let name_hint = leaf.contains("time")
        || leaf.contains("date")
        || matches!(leaf.as_str(), "ts" | "@timestamp" | "published" | "created" | "occurred");
    if !name_hint {
        return false;
    }
    raw_val.contains('T')
        || (raw_val.len() >= 19 && raw_val.as_bytes().get(4) == Some(&b'-'))
        || (raw_val.len() >= 14
            && (raw_val.contains('/') || raw_val.contains('-'))
            && raw_val.contains(':'))
        || (raw_val.len() >= 9 && raw_val.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
}

fn extract_kv_array_lookup_spec(op: &TransformOp) -> Option<(&[String], &str, &str, &str)> {
    match op {
        TransformOp::KvArrayLookup {
            array_path,
            key_field,
            key_value,
            value_field,
        } => Some((
            array_path.as_slice(),
            key_field.as_str(),
            key_value.as_str(),
            value_field.as_str(),
        )),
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
        | TransformOp::HashEntryArray { input, .. } => extract_kv_array_lookup_spec(input),
        _ => None,
    }
}

fn kv_entry_matches(obj: &serde_json::Map<String, Value>, key_field: &str, key_value: &str) -> bool {
    let alt_kf = if let Some(stripped) = key_field.strip_prefix('@') {
        stripped.to_string()
    } else {
        format!("@{key_field}")
    };
    obj.get(key_field)
        .or_else(|| obj.get(alt_kf.as_str()))
        .map(scalar_to_string)
        .is_some_and(|s| s == key_value)
}

fn kv_entry_value_meaningful(obj: &serde_json::Map<String, Value>, value_field: &str) -> bool {
    let alt_vf = match value_field {
        "#text" => Some("text"),
        "text" => Some("#text"),
        _ => None,
    };
    obj.get(value_field)
        .or_else(|| alt_vf.and_then(|f| obj.get(f)))
        .is_some_and(value_is_meaningful)
}

fn kv_array_entry_non_empty_rate(
    clusters: &[&SubClusterProfile],
    parsed_raws: &[Option<Value>],
    indices: &[usize],
    array_path: &[String],
    key_field: &str,
    key_value: &str,
    value_field: &str,
) -> f64 {
    let mut seen = 0usize;
    let mut non_empty = 0usize;
    for &idx in indices {
        if let Some(Some(raw_val)) = parsed_raws.get(idx) {
            seen += 1;
            if let Some(container) = get_json_segments(raw_val, array_path) {
                let matched = match container {
                    Value::Array(items) => items.iter().any(|item| {
                        item.as_object().is_some_and(|obj| {
                            kv_entry_matches(obj, key_field, key_value)
                                && kv_entry_value_meaningful(obj, value_field)
                        })
                    }),
                    Value::Object(obj) => {
                        kv_entry_matches(obj, key_field, key_value)
                            && kv_entry_value_meaningful(obj, value_field)
                    }
                    _ => false,
                };
                if matched {
                    non_empty += 1;
                }
            }
        }
    }
    if seen > 0 {
        return non_empty as f64 / seen as f64;
    }

    // Fallback: look up virtual KV path in profiled clusters (checking both #text and text).
    let arr_dotted = array_path.join(".");
    let alt_vf = match value_field {
        "#text" => Some("text"),
        "text" => Some("#text"),
        _ => None,
    };
    let primary_virt = format!("{arr_dotted}[{key_field}={key_value}].{value_field}");
    let alt_virt = alt_vf.map(|vf| format!("{arr_dotted}[{key_field}={key_value}].{vf}"));
    let mut total_samples = 0usize;
    let mut total_non_empty = 0usize;
    for sc in clusters {
        let sc_denom = sc.sample_count;
        let fp = sc
            .fields
            .get(&primary_virt)
            .or_else(|| alt_virt.as_deref().and_then(|p| sc.fields.get(p)));
        if let Some(fp) = fp {
            total_samples += sc_denom.max(fp.total_seen);
            let all_sentinel =
                !fp.sample_values.is_empty() && fp.sample_values.iter().all(|v| is_sentinel_str(v));
            if !all_sentinel {
                total_non_empty += fp.non_empty_count;
            }
        } else {
            total_samples += sc_denom;
        }
    }
    if total_samples == 0 {
        0.0
    } else {
        total_non_empty as f64 / total_samples as f64
    }
}

fn collect_all_ir_source_paths(ir: &OcsfParserIr) -> HashSet<String> {
    let mut set = HashSet::new();
    let mut insert_op = |op: &TransformOp| {
        for p in primary_source_paths(op) {
            let joined = p.join(".");
            set.insert(normalize_source_path_for_coverage(&joined));
            set.insert(joined);
        }
        if let Some((arr_path, kf, kv, vf)) = extract_kv_array_lookup_spec(op) {
            let virt = format!("{}[{kf}={kv}].{vf}", arr_path.join("."));
            set.insert(normalize_source_path_for_coverage(&virt));
            set.insert(virt);
        }
    };
    for branch in &ir.router.branches {
        for b in &branch.bindings {
            insert_op(&b.transform);
        }
        if let Some(time_op) = &branch.time {
            insert_op(time_op);
        }
        if let Some(status) = &branch.status {
            insert_op(&status.source);
        }
        if let Some(sev) = &branch.severity_source {
            insert_op(sev);
        }
        if let ActivityRule::Mapped { source, .. } = &branch.activity {
            insert_op(source);
        }
    }
    set
}

fn collect_mapped_ocsf_leaves(val: &Value, prefix: &str, out: &mut Vec<(String, String)>) {
    collect_mapped_ocsf_leaves_depth(val, prefix, 0, out);
}

fn collect_mapped_ocsf_leaves_depth(
    val: &Value,
    prefix: &str,
    depth: usize,
    out: &mut Vec<(String, String)>,
) {
    if depth >= MAX_JSON_DEPTH {
        return;
    }
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                if prefix.is_empty() && (k == "unmapped" || k == "raw_data") {
                    continue;
                }
                let next = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                collect_mapped_ocsf_leaves_depth(v, &next, depth + 1, out);
            }
        }
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                let next = format!("{prefix}[{idx}]");
                collect_mapped_ocsf_leaves_depth(item, &next, depth + 1, out);
            }
        }
        Value::Null => {}
        Value::String(s) => {
            if !s.trim().is_empty() && !prefix.is_empty() {
                out.push((prefix.to_string(), s.clone()));
            }
        }
        Value::Number(n) => {
            if !prefix.is_empty() {
                out.push((prefix.to_string(), n.to_string()));
            }
        }
        Value::Bool(b) => {
            if !prefix.is_empty() {
                out.push((prefix.to_string(), b.to_string()));
            }
        }
    }
}

fn collect_non_empty_json_leaves(val: &Value, prefix: &str, out: &mut Vec<(String, String)>) {
    collect_non_empty_json_leaves_depth(val, prefix, 0, out);
}

fn extract_kv_leaf_entry(
    map: &serde_json::Map<String, Value>,
) -> Option<(&str, &str, &str, &Value)> {
    let entry = crate::profiler::extract_kv_object_entry(map)?;
    let (vf, val) = entry.value_pair?;
    Some((entry.key_field, entry.key_value, vf, val))
}

fn collect_non_empty_json_leaves_depth(
    val: &Value,
    prefix: &str,
    depth: usize,
    out: &mut Vec<(String, String)>,
) {
    if depth >= MAX_JSON_DEPTH {
        return;
    }
    match val {
        Value::Object(map) => {
            // Single-object XML KV collapse (e.g. `<Data Name="K">V</Data>` collapsed to object):
            // emit virtual KV path `prefix[@Name=K].#text` instead of a bogus `@Name` key leaf.
            if !prefix.is_empty()
                && (map.contains_key("@Name") || map.contains_key("@Key") || map.contains_key("@key"))
            {
                if let Some((kf, kv, vf, v)) = extract_kv_leaf_entry(map) {
                    let s = scalar_to_string(v);
                    if !is_sentinel_str(&s) {
                        out.push((format!("{prefix}[{kf}={kv}].{vf}"), s));
                    }
                    return;
                }
            }
            for (k, v) in map {
                let next = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                collect_non_empty_json_leaves_depth(v, &next, depth + 1, out);
            }
        }
        Value::Array(items) => {
            if !prefix.is_empty() && crate::profiler::is_kv_object_array(items) {
                for item in items {
                    if let Value::Object(m) = item {
                        if let Some((kf, kv, vf, v)) = extract_kv_leaf_entry(m) {
                            let s = scalar_to_string(v);
                            if !is_sentinel_str(&s) {
                                out.push((format!("{prefix}[{kf}={kv}].{vf}"), s));
                            }
                        }
                    }
                }
            } else {
                for item in items {
                    collect_non_empty_json_leaves_depth(item, prefix, depth + 1, out);
                }
            }
        }
        Value::Null => {}
        Value::String(s) => {
            if !is_sentinel_str(s) && !prefix.is_empty() {
                out.push((prefix.to_string(), s.clone()));
            }
        }
        Value::Number(n) => {
            if !prefix.is_empty() {
                out.push((prefix.to_string(), n.to_string()));
            }
        }
        Value::Bool(b) => {
            if !prefix.is_empty() {
                out.push((prefix.to_string(), b.to_string()));
            }
        }
    }
}

fn branch_matches_discriminator(
    branch: &BranchSpec,
    disc_val: &str,
    norm: Option<&crate::ir::DiscriminatorNormalize>,
) -> bool {
    if branch.match_values.iter().any(|mv| match norm {
        Some(n) => n.apply_to_match_literal(mv) == disc_val,
        None => mv == disc_val,
    }) {
        return true;
    }
    branch
        .match_conditions
        .iter()
        .any(|c| c.field_path().is_none() && c.matches_value_normalized(disc_val, norm))
}

fn branch_matches_sample(
    ir: &OcsfParserIr,
    branch: &BranchSpec,
    raw_line: Option<&str>,
    raw_json: Option<&Value>,
) -> bool {
    let norm = ir.router.discriminator_normalize.as_ref();
    let apply_norm = |raw_s: String| -> String {
        match norm {
            Some(n) => n.apply(&raw_s),
            None => raw_s,
        }
    };
    if let Some(disc_path) = &ir.router.discriminator_path {
        if let Some(val) = raw_json.and_then(|v| get_json_segments(v, disc_path)) {
            let s = apply_norm(scalar_to_string(val));
            if branch_matches_discriminator(branch, &s, norm) {
                return true;
            }
        }
    }
    for cond in &branch.match_conditions {
        let candidate = match cond.field_path() {
            Some(fp) => raw_json
                .and_then(|v| get_json_segments(v, fp))
                .map(scalar_to_string)
                .filter(|s| !s.is_empty())
                .or_else(|| raw_line.map(str::to_string)),
            None => ir
                .router
                .discriminator_path
                .as_ref()
                .and_then(|dp| raw_json.and_then(|v| get_json_segments(v, dp)))
                .map(|v| apply_norm(scalar_to_string(v)))
                .or_else(|| raw_line.map(str::to_string)),
        };
        if let Some(cand) = candidate {
            if cond.matches_value_normalized(&cand, norm) {
                return true;
            }
        }
    }
    false
}

fn branch_sample_indices(
    profile: &FeedProfile,
    ir: &OcsfParserIr,
    branch: &BranchSpec,
    raw_samples: &[String],
    parsed_raws: &[Option<Value>],
    outputs: &[Value],
) -> Vec<usize> {
    let total = parsed_raws.len().max(outputs.len());
    if ir.router.branches.len() <= 1 {
        return (0..total).collect();
    }
    if !branch.has_match_criteria() {
        // Explicit default/fallback branch alongside conditional branches: only inspect samples
        // NOT routed to any conditional branch so drift-repair fallback branches don't false-positive.
        let mut matched_elsewhere: HashSet<usize> = HashSet::new();
        let norm = ir
            .router
            .discriminator_normalize
            .as_ref()
            .or(profile.discriminator_normalize.as_ref());
        let renorm_cluster_dv = ir.router.discriminator_normalize.is_some()
            && profile.discriminator_normalize != ir.router.discriminator_normalize;
        for other in &ir.router.branches {
            if !other.has_match_criteria() {
                continue;
            }
            for sc in &profile.sub_clusters {
                if let Some(dv) = sc.discriminator_value.as_deref() {
                    let eff = if renorm_cluster_dv {
                        ir.router.discriminator_normalize.as_ref().map(|n| n.apply(dv))
                    } else {
                        None
                    };
                    let cand = eff.as_deref().unwrap_or(dv);
                    if branch_matches_discriminator(other, cand, norm) {
                        for &idx in &sc.sample_indices {
                            if idx < total {
                                matched_elsewhere.insert(idx);
                            }
                        }
                    }
                }
            }
            for idx in 0..total {
                let raw_line = raw_samples.get(idx).map(String::as_str);
                let raw_json = parsed_raws.get(idx).and_then(Option::as_ref);
                if branch_matches_sample(ir, other, raw_line, raw_json) {
                    matched_elsewhere.insert(idx);
                }
            }
        }
        let unmatched: Vec<usize> = (0..total)
            .filter(|i| !matched_elsewhere.contains(i))
            .collect();
        return if unmatched.is_empty() {
            (0..total).collect()
        } else {
            unmatched
        };
    }

    // 1. Try matching profiled sub-clusters by discriminator_value (supporting match_values + BranchMatch).
    let norm = ir
        .router
        .discriminator_normalize
        .as_ref()
        .or(profile.discriminator_normalize.as_ref());
    let renorm_cluster_dv = ir.router.discriminator_normalize.is_some()
        && profile.discriminator_normalize != ir.router.discriminator_normalize;
    let mut from_profile = Vec::new();
    for sc in &profile.sub_clusters {
        if let Some(dv) = sc.discriminator_value.as_deref() {
            let eff = if renorm_cluster_dv {
                ir.router.discriminator_normalize.as_ref().map(|n| n.apply(dv))
            } else {
                None
            };
            let cand = eff.as_deref().unwrap_or(dv);
            if branch_matches_discriminator(branch, cand, norm) {
                for &idx in &sc.sample_indices {
                    if idx < total {
                        from_profile.push(idx);
                    }
                }
            }
        }
    }
    if !from_profile.is_empty() {
        from_profile.sort_unstable();
        from_profile.dedup();
        return from_profile;
    }

    // 2. Try evaluating discriminator_path / match_conditions directly on parsed raw JSON or raw lines.
    let mut from_raw = Vec::new();
    for idx in 0..total {
        let raw_line = raw_samples.get(idx).map(String::as_str);
        let raw_json = parsed_raws.get(idx).and_then(Option::as_ref);
        if branch_matches_sample(ir, branch, raw_line, raw_json) {
            from_raw.push(idx);
        }
    }
    if !from_raw.is_empty() {
        return from_raw;
    }

    // 3. Fallback: outputs matching branch.class_uid.
    outputs
        .iter()
        .enumerate()
        .filter(|(_, o)| {
            o.get("class_uid").and_then(Value::as_u64) == Some(u64::from(branch.class_uid))
        })
        .map(|(i, _)| i)
        .collect()
}

fn matching_sub_clusters<'a>(
    profile: &'a FeedProfile,
    ir: &OcsfParserIr,
    branch: &BranchSpec,
) -> Vec<&'a SubClusterProfile> {
    if profile.sub_clusters.is_empty() {
        return Vec::new();
    }
    if profile.sub_clusters.len() == 1 || !branch.has_match_criteria() {
        return profile.sub_clusters.iter().collect();
    }
    let norm = ir
        .router
        .discriminator_normalize
        .as_ref()
        .or(profile.discriminator_normalize.as_ref());
    let renorm_cluster_dv = ir.router.discriminator_normalize.is_some()
        && profile.discriminator_normalize != ir.router.discriminator_normalize;
    let matched: Vec<&SubClusterProfile> = profile
        .sub_clusters
        .iter()
        .filter(|sc| {
            sc.discriminator_value.as_deref().is_some_and(|dv| {
                let eff = if renorm_cluster_dv {
                    ir.router.discriminator_normalize.as_ref().map(|n| n.apply(dv))
                } else {
                    None
                };
                let cand = eff.as_deref().unwrap_or(dv);
                branch_matches_discriminator(branch, cand, norm)
            })
        })
        .collect();
    if matched.is_empty() {
        profile.sub_clusters.iter().collect()
    } else {
        matched
    }
}

fn matching_sub_cluster<'a>(
    profile: &'a FeedProfile,
    ir: &OcsfParserIr,
    branch: &BranchSpec,
) -> Option<&'a SubClusterProfile> {
    if profile.sub_clusters.len() == 1 {
        return profile.sub_clusters.first();
    }
    if branch.has_match_criteria() {
        let norm = ir
            .router
            .discriminator_normalize
            .as_ref()
            .or(profile.discriminator_normalize.as_ref());
        let renorm_cluster_dv = ir.router.discriminator_normalize.is_some()
            && profile.discriminator_normalize != ir.router.discriminator_normalize;
        if let Some(found) = profile.sub_clusters.iter().find(|sc| {
            sc.discriminator_value.as_deref().is_some_and(|dv| {
                let eff = if renorm_cluster_dv {
                    ir.router.discriminator_normalize.as_ref().map(|n| n.apply(dv))
                } else {
                    None
                };
                let cand = eff.as_deref().unwrap_or(dv);
                branch_matches_discriminator(branch, cand, norm)
            })
        }) {
            return Some(found);
        }
    }
    None
}

fn parse_kv_line_to_json(line: &str) -> Option<Value> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Strip optional bare `<PRI>` syslog prefix (e.g. FortiGate `<189>date=...`).
    let body = trimmed
        .strip_prefix('<')
        .and_then(|rest| {
            let close = rest.find('>')?;
            if (1..=3).contains(&close) && rest[..close].bytes().all(|b| b.is_ascii_digit()) {
                Some(rest[close + 1..].trim_start())
            } else {
                None
            }
        })
        .unwrap_or(trimmed);

    let bytes = body.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut map = serde_json::Map::new();

    while i < len {
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len {
            break;
        }
        let key_start = i;
        while i < len
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
        {
            i += 1;
        }
        if i >= len || bytes[i] != b'=' || i == key_start {
            // Skip non-KV token cleanly.
            while i < len && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            continue;
        }
        let key = &body[key_start..i];
        i += 1; // skip '='

        let val = if i < len && bytes[i] == b'"' {
            i += 1; // skip opening quote
            let mut s = String::new();
            while i < len {
                let ch = body[i..].chars().next()?;
                i += ch.len_utf8();
                if ch == '\\' && i < len {
                    let next_ch = body[i..].chars().next()?;
                    i += next_ch.len_utf8();
                    s.push(next_ch);
                } else if ch == '"' {
                    break;
                } else {
                    s.push(ch);
                }
            }
            s
        } else {
            let val_start = i;
            while i < len && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            body[val_start..i].to_string()
        };

        if !key.is_empty()
            && key.len() <= 64
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        {
            map.insert(key.to_string(), Value::String(val));
        }
    }

    if map.len() >= 2 {
        Some(Value::Object(map))
    } else {
        None
    }
}

fn target_null_rate(branch_outputs: &[&Value], target_path: &str) -> f64 {
    if branch_outputs.is_empty() {
        return 0.0;
    }
    let null_count = branch_outputs
        .iter()
        .filter(|out| !get_json_path(out, target_path).is_some_and(value_is_present_not_blank))
        .count();
    null_count as f64 / branch_outputs.len() as f64
}

fn value_is_present_not_blank(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::String(s) => {
            let t = s.trim();
            !t.is_empty() && t != "-"
        }
        Value::Array(arr) => !arr.is_empty(),
        Value::Object(map) => !map.is_empty(),
        Value::Number(_) | Value::Bool(_) => true,
    }
}

fn source_non_empty_rate(
    clusters: &[&SubClusterProfile],
    parsed_raws: &[Option<Value>],
    indices: &[usize],
    segments: &[String],
) -> f64 {
    // 1. Prefer exact per-branch parsed samples (JSON or KeyValue) over `indices` so optional
    //    per-subtype keys (like Fortinet `ui`) are measured against the true branch denominator.
    let mut seen = 0usize;
    let mut non_empty = 0usize;
    for &idx in indices {
        if let Some(Some(raw_val)) = parsed_raws.get(idx) {
            seen += 1;
            if get_json_segments(raw_val, segments).is_some_and(value_is_meaningful) {
                non_empty += 1;
            }
        }
    }
    if seen > 0 {
        return non_empty as f64 / seen as f64;
    }

    // 2. Fallback: aggregate across all matching sub-clusters using `sample_count` (never just
    //    `fp.total_seen`, which only counts samples where an optional key happened to appear!).
    let dotted = segments.join(".");
    let mut total_samples = 0usize;
    let mut total_non_empty = 0usize;
    for sc in clusters {
        let sc_denom = sc.sample_count;
        if let Some(fp) = sc.fields.get(&dotted) {
            total_samples += sc_denom.max(fp.total_seen);
            let all_sentinel = !fp.sample_values.is_empty()
                && fp.sample_values.iter().all(|v| is_sentinel_str(v));
            if !all_sentinel {
                total_non_empty += fp.non_empty_count;
            }
        } else {
            total_samples += sc_denom;
        }
    }
    if total_samples == 0 {
        0.0
    } else {
        total_non_empty as f64 / total_samples as f64
    }
}

fn find_likely_casing_or_prefix_match(
    clusters: &[&SubClusterProfile],
    parsed_raws: &[Option<Value>],
    indices: &[usize],
    primary_segs: &[String],
) -> Option<(String, f64)> {
    let primary_dotted = primary_segs.join(".");
    let primary_leaf = primary_segs.last()?.as_str();

    // 1. Prefer exact parsed samples across the branch's routed `indices` first.
    let mut path_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut total_parsed = 0usize;
    for &idx in indices {
        if let Some(Some(raw_val)) = parsed_raws.get(idx) {
            total_parsed += 1;
            let mut leaves = Vec::new();
            collect_non_empty_json_leaves(raw_val, "", &mut leaves);
            let unique_paths: HashSet<String> = leaves.into_iter().map(|(p, _)| p).collect();
            for p in unique_paths {
                *path_counts.entry(p).or_insert(0) += 1;
            }
        }
    }
    if total_parsed > 0 {
        for (path, count) in &path_counts {
            if path != &primary_dotted && path.eq_ignore_ascii_case(&primary_dotted) {
                let rate = *count as f64 / total_parsed as f64;
                if rate >= 0.80 {
                    return Some((path.clone(), rate));
                }
            }
        }
        let mut leaf_matches: Vec<(String, f64)> = path_counts
            .into_iter()
            .filter_map(|(path, count)| {
                if path == primary_dotted {
                    return None;
                }
                let leaf = path.rsplit('.').next().unwrap_or(&path);
                let rate = count as f64 / total_parsed as f64;
                if rate >= 0.80 && leaf.eq_ignore_ascii_case(primary_leaf) {
                    Some((path, rate))
                } else {
                    None
                }
            })
            .collect();
        if leaf_matches.len() == 1 {
            return leaf_matches.pop();
        }
        return None;
    }

    // 2. Fallback: aggregate across matching FeedProfile sub-clusters using `sample_count`.
    let total_cluster_samples: usize = clusters.iter().map(|sc| sc.sample_count).sum();
    if total_cluster_samples == 0 && clusters.is_empty() {
        return None;
    }
    let mut agg_non_empty: BTreeMap<String, (usize, usize, String)> = BTreeMap::new();
    for sc in clusters {
        for (path, fp) in &sc.fields {
            let entry = agg_non_empty
                .entry(path.clone())
                .or_insert_with(|| (0, 0, fp.leaf_name.clone()));
            let all_sentinel = !fp.sample_values.is_empty()
                && fp.sample_values.iter().all(|v| is_sentinel_str(v));
            if !all_sentinel {
                entry.0 += fp.non_empty_count;
            }
            entry.1 += sc.sample_count.max(fp.total_seen);
        }
    }

    for (path, (ne, seen_denom, _)) in &agg_non_empty {
        let denom = total_cluster_samples.max(*seen_denom);
        if path != &primary_dotted && path.eq_ignore_ascii_case(&primary_dotted) && denom > 0 {
            let rate = *ne as f64 / denom as f64;
            if rate >= 0.80 {
                return Some((path.clone(), rate));
            }
        }
    }
    let mut leaf_candidates: Vec<(String, f64)> = agg_non_empty
        .into_iter()
        .filter_map(|(path, (ne, seen_denom, leaf_name))| {
            let denom = total_cluster_samples.max(seen_denom);
            if path == primary_dotted || denom == 0 {
                return None;
            }
            let rate = ne as f64 / denom as f64;
            if rate >= 0.80 && leaf_name.eq_ignore_ascii_case(primary_leaf) {
                Some((path, rate))
            } else {
                None
            }
        })
        .collect();
    if leaf_candidates.len() == 1 {
        return leaf_candidates.pop();
    }

    None
}

fn is_satisfied_by_guard_sibling(
    binding: &FieldBinding,
    primary_segs: &[String],
    all_bindings: &[FieldBinding],
    null_rates: &[f64],
) -> bool {
    let is_ip_guard = matches!(binding.transform, TransformOp::IpGuard { .. });
    let is_host_guard = matches!(binding.transform, TransformOp::HostnameGuard { .. });
    if !is_ip_guard && !is_host_guard {
        return false;
    }
    for (idx, other) in all_bindings.iter().enumerate() {
        let complementary = (is_ip_guard && matches!(other.transform, TransformOp::HostnameGuard { .. }))
            || (is_host_guard && matches!(other.transform, TransformOp::IpGuard { .. }));
        if !complementary {
            continue;
        }
        let other_paths = primary_source_paths(&other.transform);
        if other_paths.first().is_some_and(|p| p == primary_segs)
            && null_rates[idx] < 1.0 - f64::EPSILON
        {
            return true;
        }
    }
    false
}

fn primary_source_paths(op: &TransformOp) -> Vec<Vec<String>> {
    op.all_source_paths()
}

fn collect_http_methods(
    profile: &FeedProfile,
    ir: &OcsfParserIr,
    branch: &BranchSpec,
    indices: &[usize],
    raw_samples: &[String],
    parsed_raws: &[Option<Value>],
    outputs: &[Value],
) -> BTreeSet<String> {
    const METHOD_KEYS: &[&str] = &[
        "http_method",
        "httpmethod",
        "method",
        "request_method",
        "requestmethod",
        "cs_method",
        "verb",
        "http_verb",
    ];
    let mut methods = BTreeSet::new();

    for &idx in indices {
        if let Some(Some(raw_val)) = parsed_raws.get(idx) {
            for (_, v) in find_json_leaves_ci(raw_val, METHOD_KEYS) {
                let up = v.trim().to_ascii_uppercase();
                if HTTP_METHODS.contains(&up.as_str()) {
                    methods.insert(up);
                }
            }
        } else if let Some(raw_line) = raw_samples.get(idx) {
            if let Some(m) = extract_http_method_from_text(raw_line) {
                methods.insert(m);
            }
        }
        if let Some(out) = outputs.get(idx) {
            if let Some(m) = get_json_str(out, "http_request.http_method") {
                let up = m.trim().to_ascii_uppercase();
                if HTTP_METHODS.contains(&up.as_str()) {
                    methods.insert(up);
                }
            }
        }
    }

    if methods.len() < 2 {
        if let Some(sc) = matching_sub_cluster(profile, ir, branch) {
            for fp in sc.fields.values() {
                if fp.http_method_ratio >= 0.5 {
                    for sv in &fp.sample_values {
                        let up = sv.trim().to_ascii_uppercase();
                        if HTTP_METHODS.contains(&up.as_str()) {
                            methods.insert(up);
                        }
                    }
                }
            }
        }
    }

    methods
}

fn extract_http_method_from_text(line: &str) -> Option<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r#"(?:"|\b)(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE)\s+(?:/|https?://|[A-Za-z0-9._-]+:\d+)"#)
            .expect("valid HTTP method regex")
    });
    re.captures(line)
        .and_then(|caps| caps.get(1))
        .map(|m| m.as_str().to_string())
}

fn normalize_auth_activity_token(token: &str) -> String {
    match token.trim().to_ascii_lowercase().as_str() {
        "4624" | "4625" | "4648" | "logon" | "login" | "signin" | "sign_in"
        | "user.session.start" => "logon".to_string(),
        "4634" | "4647" | "logoff" | "logout" | "signout" | "sign_out" | "user.session.end" => {
            "logoff".to_string()
        }
        "4768" | "authentication_ticket" | "tgt" => "auth_ticket".to_string(),
        "4769" | "service_ticket" | "tgs" => "service_ticket".to_string(),
        "4770" | "service_ticket_renew" => "ticket_renew".to_string(),
        "4771" | "preauth" => "preauth".to_string(),
        other => other.to_string(),
    }
}

fn collect_action_tokens(
    indices: &[usize],
    parsed_raws: &[Option<Value>],
    outputs: &[Value],
    raw_keys: &[&str],
    output_paths: &[&str],
) -> BTreeSet<String> {
    let mut actions = BTreeSet::new();
    for &idx in indices {
        if let Some(Some(raw_val)) = parsed_raws.get(idx) {
            for (_, v) in find_json_leaves_ci(raw_val, raw_keys) {
                let norm = v.trim().to_ascii_lowercase();
                if !is_sentinel_str(&norm) {
                    actions.insert(norm);
                }
            }
        }
        if let Some(out) = outputs.get(idx) {
            for &op in output_paths {
                if let Some(v) = get_json_str(out, op) {
                    let norm = v.trim().to_ascii_lowercase();
                    if !is_sentinel_str(&norm) {
                        actions.insert(norm);
                    }
                }
            }
        }
    }
    actions
}

fn extract_public_etld1(host: &str) -> Option<String> {
    let cleaned = normalize_host_token(host);
    if cleaned.is_empty() || cleaned.parse::<IpAddr>().is_ok() {
        return None;
    }
    if !cleaned
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
    {
        return None;
    }
    let labels: Vec<&str> = cleaned.split('.').filter(|l| !l.is_empty()).collect();
    if labels.len() < 2 {
        return None;
    }
    let tld = *labels.last()?;
    if tld.len() < 2 || !tld.chars().all(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    if INTERNAL_TLDS.contains(&tld) {
        return None;
    }
    let last_two = format!("{}.{}", labels[labels.len() - 2], tld);
    if MULTI_PART_PUBLIC_SUFFIXES.contains(&last_two.as_str()) {
        if labels.len() >= 3 {
            Some(format!("{}.{last_two}", labels[labels.len() - 3]))
        } else {
            None
        }
    } else {
        Some(last_two)
    }
}

fn extract_url_host(url: &str) -> Option<String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return None;
    }
    let after_scheme = if let Some((_, rest)) = trimmed.split_once("://") {
        rest
    } else if trimmed.starts_with('/') {
        return None;
    } else {
        trimmed
    };
    let authority = after_scheme
        .split(&['/', '?', '#'][..])
        .next()
        .unwrap_or("");
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    let normalized = normalize_host_token(host_port);
    if normalized.is_empty() {
        None
    } else {
        Some(normalized)
    }
}

fn normalize_host_token(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_brackets = if let Some(inner) = trimmed.strip_prefix('[') {
        inner.split(']').next().unwrap_or(inner)
    } else if let Some((h, port)) = trimmed.rsplit_once(':') {
        if !h.contains(':') && port.chars().all(|c| c.is_ascii_digit()) {
            h
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    without_brackets.trim_end_matches('.').to_ascii_lowercase()
}

fn find_json_leaves_ci(val: &Value, target_leaves_ci: &[&str]) -> Vec<(String, String)> {
    let mut results = Vec::new();
    find_json_leaves_ci_rec(val, "", target_leaves_ci, 0, &mut results);
    results
}

fn find_json_leaves_ci_rec(
    val: &Value,
    prefix: &str,
    target_leaves_ci: &[&str],
    depth: usize,
    out: &mut Vec<(String, String)>,
) {
    if depth >= MAX_JSON_DEPTH {
        return;
    }
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let next = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                if target_leaves_ci.iter().any(|t| k.eq_ignore_ascii_case(t)) {
                    let s = scalar_to_string(v);
                    if !s.is_empty() {
                        out.push((next.clone(), s));
                    }
                }
                if v.is_object() || v.is_array() {
                    find_json_leaves_ci_rec(v, &next, target_leaves_ci, depth + 1, out);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                find_json_leaves_ci_rec(item, prefix, target_leaves_ci, depth + 1, out);
            }
        }
        _ => {}
    }
}

fn get_json_path<'a>(val: &'a Value, dotted_path: &str) -> Option<&'a Value> {
    let mut cur = val;
    for seg in dotted_path.split('.') {
        if seg.is_empty() {
            return None;
        }
        if let Some(open) = seg.find('[') {
            let key = &seg[..open];
            if key.contains(']') {
                return None;
            }
            if !key.is_empty() {
                cur = match cur {
                    Value::Object(map) => map.get(key)?,
                    Value::Array(items) => items.iter().find_map(|item| item.get(key))?,
                    _ => return None,
                };
            }
            let mut rest = &seg[open..];
            while !rest.is_empty() {
                let after_open = rest.strip_prefix('[')?;
                let close = after_open.find(']')?;
                let idx: usize = after_open[..close].parse().ok()?;
                cur = cur.as_array()?.get(idx)?;
                rest = &after_open[close + 1..];
            }
            continue;
        }
        if seg.contains(']') {
            return None;
        }
        cur = match cur {
            Value::Object(map) => map.get(seg)?,
            Value::Array(items) => items.iter().find_map(|item| item.get(seg))?,
            _ => return None,
        };
    }
    Some(cur)
}

fn get_json_segments<'a>(val: &'a Value, segments: &[String]) -> Option<&'a Value> {
    if let Some(exact) = get_json_segments_exact(val, segments) {
        return Some(exact);
    }
    // Forgiving fallback for dotted (`"client.geographicalContext.city"`) or bracketed (`"target[0].displayName"`) segments.
    if segments.iter().any(|s| s.contains('.') || s.contains('[')) {
        let mut expanded = Vec::new();
        for seg in segments {
            for dot_part in seg.split('.').filter(|p| !p.is_empty()) {
                let mut rest = dot_part;
                while let Some(open) = rest.find('[') {
                    if open > 0 {
                        expanded.push(rest[..open].to_string());
                    }
                    if let Some(close_rel) = rest[open + 1..].find(']') {
                        expanded.push(rest[open + 1..open + 1 + close_rel].to_string());
                        rest = &rest[open + 1 + close_rel + 1..];
                    } else {
                        expanded.push(rest[open..].to_string());
                        rest = "";
                        break;
                    }
                }
                if !rest.is_empty() {
                    expanded.push(rest.to_string());
                }
            }
        }
        return get_json_segments_exact(val, &expanded);
    }
    None
}

fn get_json_segments_exact<'a>(val: &'a Value, segments: &[String]) -> Option<&'a Value> {
    let mut cur = val;
    for (idx, seg) in segments.iter().enumerate() {
        cur = match cur {
            Value::Object(map) => map.get(seg.as_str())?,
            Value::Array(items) => {
                if seg == "*" {
                    let rest = &segments[idx + 1..];
                    if rest.is_empty() {
                        return items.iter().find(|item| value_is_meaningful(item));
                    }
                    return items.iter().find_map(|item| {
                        get_json_segments_exact(item, rest).filter(|v| value_is_meaningful(v))
                    });
                } else if let Ok(i) = seg.parse::<usize>() {
                    items.get(i)?
                } else {
                    items.iter().find_map(|item| item.get(seg.as_str()))?
                }
            }
            _ => return None,
        };
    }
    Some(cur)
}

fn get_json_str<'a>(val: &'a Value, dotted_path: &str) -> Option<&'a str> {
    get_json_path(val, dotted_path)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !is_sentinel_str(s))
}

fn value_is_meaningful(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::String(s) => !is_sentinel_str(s),
        Value::Array(arr) => !arr.is_empty(),
        Value::Object(map) => !map.is_empty(),
        Value::Number(_) | Value::Bool(_) => true,
    }
}

fn scalar_to_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.trim().to_string(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => String::new(),
    }
}

fn is_sentinel_str(s: &str) -> bool {
    let t = s.trim();
    t.is_empty()
        || t == "-"
        || t.eq_ignore_ascii_case("null")
        || t.eq_ignore_ascii_case("n/a")
        || t.eq_ignore_ascii_case("none")
}

fn is_system_or_sentinel_user(s: &str) -> bool {
    let norm = s.trim().to_ascii_lowercase();
    is_sentinel_str(&norm)
        || matches!(
            norm.as_str(),
            "system"
                | "nt authority\\system"
                | "nt authority/system"
                | "local system"
                | "localsystem"
                | "local service"
                | "nt authority\\local service"
                | "network service"
                | "nt authority\\network service"
                | "anonymous logon"
        )
}

fn principal_matches(actual: &str, expected: &str) -> bool {
    let a = strip_domain_prefix(actual);
    let e = strip_domain_prefix(expected);
    actual.trim().eq_ignore_ascii_case(expected.trim()) || (!a.is_empty() && a == e)
}

fn strip_domain_prefix(user: &str) -> String {
    let trimmed = user.trim();
    let after_slash = trimmed
        .rsplit_once('\\')
        .or_else(|| trimmed.rsplit_once('/'))
        .map(|(_, u)| u)
        .unwrap_or(trimmed);
    let before_at = after_slash
        .split_once('@')
        .map(|(u, _)| u)
        .unwrap_or(after_slash);
    before_at.to_ascii_lowercase()
}

fn path_basename(path: &str) -> String {
    path.trim()
        .rsplit(['\\', '/'])
        .find(|seg| !seg.is_empty())
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn process_matches(out_val: &str, raw_val: &str) -> bool {
    let o = out_val.trim();
    let r = raw_val.trim();
    if o.is_empty() || r.is_empty() {
        return false;
    }
    o.eq_ignore_ascii_case(r) || path_basename(o) == path_basename(r)
}

fn lint_diag(
    code: impl Into<String>,
    attribute_path: impl Into<String>,
    message: impl Into<String>,
    suggestion: Option<String>,
) -> Diagnostic {
    Diagnostic {
        gate: GATE_LINTER.to_string(),
        code: code.into(),
        attribute_path: attribute_path.into(),
        message: message.into(),
        suggestion,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{FramingSpec, RouterSpec};
    use crate::types::{DetectedFormat, EnvelopeKind, FieldShapeProfile};
    use serde_json::json;

    fn make_ir(branches: Vec<BranchSpec>, discriminator_path: Option<Vec<String>>) -> OcsfParserIr {
        OcsfParserIr {
            parser_name: "test_parser".into(),
            source_type: "test".into(),
            vendor_name: "Acme".into(),
            product_name: "Test".into(),
            ocsf_version: "1.9.0".into(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path,
                discriminator_normalize: None,
                branches,
            },
            golden_samples: Vec::new(),
        }
    }

    fn http_branch(activity: ActivityRule, bindings: Vec<FieldBinding>) -> BranchSpec {
        BranchSpec {
            name: "http".into(),
            match_values: Vec::new(),
            match_conditions: Vec::new(),
            class_uid: 4002,
            class_name: "HTTP Activity".into(),
            category_uid: 4,
            category_name: "Network Activity".into(),
            activity,
            time: None,
            status: None,
            severity_source: None,
            bindings,
            explicit_profiles: Vec::new(),
        }
    }

    #[test]
    fn sem001_flags_external_etld1_diversity_and_url_host_on_device_and_passes_clean_hosts() {
        let ir = make_ir(
            vec![http_branch(
                ActivityRule::Mapped {
                    source: TransformOp::Path {
                        segments: vec!["method".into()],
                    },
                    cases: BTreeMap::new(),
                    default_id: 3,
                    default_name: "Get".into(),
                },
                vec![],
            )],
            None,
        );
        let profile = FeedProfile::default();

        // Trigger via >=2 public eTLD+1 domains on device.hostname
        let bad_outputs = vec![
            json!({"class_uid": 4002, "device": {"hostname": "docs.google.com"}}),
            json!({"class_uid": 4002, "device": {"hostname": "amazon.com"}}),
            json!({"class_uid": 4002, "device": {"hostname": "learn.microsoft.com"}}),
        ];
        let rep = lint_batch(&profile, &ir, &[], &bad_outputs, None);
        assert!(!rep.passed);
        assert!(rep.errors.iter().any(|e| e.code == "SEM001" && e.gate == "gate4_linter"));

        // Trigger via single domain matching http_request.url.url_string host
        let url_match_outputs = vec![json!({
            "class_uid": 4002,
            "device": {"hostname": "api.github.com"},
            "http_request": {"url": {"url_string": "https://api.github.com/repos"}}
        })];
        let rep2 = lint_batch(&profile, &ir, &[], &url_match_outputs, None);
        assert!(!rep2.passed);
        assert!(rep2.errors.iter().any(|e| e.code == "SEM001"));

        // Clean pass: internal reporting hosts in same domain or .local
        let clean_outputs = vec![
            json!({
                "class_uid": 4002,
                "device": {"hostname": "proxy-01.corp.local"},
                "dst_endpoint": {"hostname": "docs.google.com"},
                "http_request": {"http_method": "GET", "url": {"url_string": "https://docs.google.com/a"}}
            }),
            json!({
                "class_uid": 4002,
                "device": {"hostname": "proxy-02.corp.local"},
                "dst_endpoint": {"hostname": "amazon.com"},
                "http_request": {"http_method": "POST", "url": {"url_string": "https://amazon.com/b"}}
            }),
        ];
        let rep3 = lint_batch(&profile, &ir, &[], &clean_outputs, None);
        assert!(rep3.passed, "{:?}", rep3.errors);
    }

    #[test]
    fn sem002_catches_missing_or_swapped_auth_principal_and_passes_when_target_mapped() {
        let ir = make_ir(
            vec![BranchSpec {
                name: "auth".into(),
                match_values: Vec::new(),
                match_conditions: Vec::new(),
                class_uid: 3002,
                class_name: "Authentication".into(),
                category_uid: 3,
                category_name: "Identity & Access Management".into(),
                activity: ActivityRule::Constant {
                    activity_id: 1,
                    activity_name: "Logon".into(),
                },
                time: None,
                status: None,
                severity_source: None,
                bindings: vec![],
                explicit_profiles: Vec::new(),
            }],
            None,
        );
        let profile = FeedProfile::default();
        let raw = vec![json!({
            "event_id": 4624,
            "event_data": {
                "SubjectUserName": "NT AUTHORITY\\SYSTEM",
                "TargetUserName": "alice.smith"
            }
        })
        .to_string()];

        // Bug 1: put SYSTEM into user.name
        let swapped = vec![json!({"class_uid": 3002, "user": {"name": "NT AUTHORITY\\SYSTEM"}})];
        let rep = lint_batch(&profile, &ir, &raw, &swapped, None);
        assert!(!rep.passed);
        let err = rep.errors.iter().find(|e| e.code == "SEM002").expect("SEM002");
        assert!(
            err.suggestion
                .as_deref()
                .unwrap_or("")
                .contains("event_data.TargetUserName"),
            "{:?}",
            err
        );

        // Bug 2: omitted user.name completely
        let missing = vec![json!({"class_uid": 3002, "service": {"name": "Windows"}})];
        let rep_miss = lint_batch(&profile, &ir, &raw, &missing, None);
        assert!(!rep_miss.passed);
        assert!(rep_miss.errors.iter().any(|e| e.code == "SEM002"));

        // Clean pass: TargetUserName -> user.name, SubjectUserName -> actor.user.name
        let good = vec![json!({
            "class_uid": 3002,
            "user": {"name": "alice.smith"},
            "actor": {"user": {"name": "NT AUTHORITY\\SYSTEM"}}
        })];
        let rep_ok = lint_batch(&profile, &ir, &raw, &good, None);
        assert!(rep_ok.passed, "{:?}", rep_ok.errors);
    }

    #[test]
    fn sem003_catches_missing_and_swapped_process_lineage_and_passes_clean() {
        let ir = make_ir(
            vec![BranchSpec {
                name: "proc".into(),
                match_values: Vec::new(),
                match_conditions: Vec::new(),
                class_uid: 1007,
                class_name: "Process Activity".into(),
                category_uid: 1,
                category_name: "System Activity".into(),
                activity: ActivityRule::Constant {
                    activity_id: 1,
                    activity_name: "Launch".into(),
                },
                time: None,
                status: None,
                severity_source: None,
                bindings: vec![],
                explicit_profiles: Vec::new(),
            }],
            None,
        );
        let profile = FeedProfile::default();
        let raw = vec![json!({
            "event_data": {
                "ParentImage": "C:\\Windows\\System32\\cmd.exe",
                "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
            }
        })
        .to_string()];

        // Bug 1: swapped parent into process and child into parent_process
        let swapped = vec![json!({
            "class_uid": 1007,
            "process": {
                "name": "cmd.exe",
                "file": {"path": "C:\\Windows\\System32\\cmd.exe"},
                "parent_process": {"name": "powershell.exe"}
            }
        })];
        let rep_swap = lint_batch(&profile, &ir, &raw, &swapped, None);
        assert!(!rep_swap.passed);
        assert!(rep_swap.errors.iter().any(|e| e.code == "SEM003"));

        // Bug 2: missing parent lineage
        let no_parent = vec![json!({
            "class_uid": 1007,
            "process": {
                "name": "powershell.exe",
                "file": {"path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"}
            }
        })];
        let rep_np = lint_batch(&profile, &ir, &raw, &no_parent, None);
        assert!(!rep_np.passed);
        assert!(rep_np.errors.iter().any(|e| e.code == "SEM003"));

        // Clean pass: child in process.*, parent in actor.process.*
        let clean = vec![json!({
            "class_uid": 1007,
            "process": {
                "name": "powershell.exe",
                "file": {"path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"}
            },
            "actor": {
                "process": {"name": "cmd.exe", "file": {"path": "C:\\Windows\\System32\\cmd.exe"}}
            }
        })];
        let rep_ok = lint_batch(&profile, &ir, &raw, &clean, None);
        assert!(rep_ok.passed, "{:?}", rep_ok.errors);
    }

    #[test]
    fn sem004_flags_constant_activity_across_multiple_http_methods_and_api_actions() {
        let profile = FeedProfile::default();
        let raw_http = vec![
            json!({"method": "GET", "url": "https://a.example/1"}).to_string(),
            json!({"method": "POST", "url": "https://a.example/2"}).to_string(),
            json!({"method": "CONNECT", "url": "https://a.example:443"}).to_string(),
        ];
        let outputs_const = vec![
            json!({"class_uid": 4002, "activity_id": 3, "http_request": {"http_method": "GET"}}),
            json!({"class_uid": 4002, "activity_id": 3, "http_request": {"http_method": "POST"}}),
            json!({"class_uid": 4002, "activity_id": 3, "http_request": {"http_method": "CONNECT"}}),
        ];
        let const_ir = make_ir(
            vec![http_branch(
                ActivityRule::Constant {
                    activity_id: 3,
                    activity_name: "Get".into(),
                },
                vec![],
            )],
            None,
        );
        let rep_err = lint_batch(&profile, &const_ir, &raw_http, &outputs_const, None);
        assert!(!rep_err.passed);
        assert!(rep_err.errors.iter().any(|e| e.code == "SEM004"));

        // Clean pass with ActivityRule::Mapped
        let mapped_ir = make_ir(
            vec![http_branch(
                ActivityRule::Mapped {
                    source: TransformOp::Path {
                        segments: vec!["method".into()],
                    },
                    cases: BTreeMap::from([
                        ("get".into(), (3, "Get".into())),
                        ("post".into(), (6, "Post".into())),
                        ("connect".into(), (1, "Connect".into())),
                    ]),
                    default_id: 99,
                    default_name: "Other".into(),
                },
                vec![],
            )],
            None,
        );
        let rep_ok = lint_batch(&profile, &mapped_ir, &raw_http, &outputs_const, None);
        assert!(rep_ok.passed, "{:?}", rep_ok.errors);

        // API (6003) constant activity emits Warning
        let api_ir = make_ir(
            vec![BranchSpec {
                name: "api".into(),
                match_values: Vec::new(),
                match_conditions: Vec::new(),
                class_uid: 6003,
                class_name: "API Activity".into(),
                category_uid: 6,
                category_name: "Application Activity".into(),
                activity: ActivityRule::Constant {
                    activity_id: 99,
                    activity_name: "Other".into(),
                },
                time: None,
                status: None,
                severity_source: None,
                bindings: vec![],
                explicit_profiles: Vec::new(),
            }],
            None,
        );
        let raw_api = vec![
            json!({"eventName": "CreateBucket"}).to_string(),
            json!({"eventName": "DeleteBucket"}).to_string(),
        ];
        let out_api = vec![
            json!({"class_uid": 6003, "activity_id": 99, "api": {"operation": "CreateBucket"}}),
            json!({"class_uid": 6003, "activity_id": 99, "api": {"operation": "DeleteBucket"}}),
        ];
        let rep_api = lint_batch(&profile, &api_ir, &raw_api, &out_api, None);
        assert!(rep_api.passed);
        assert!(rep_api.warnings.iter().any(|w| w.code == "SEM004"));
    }

    /// FABLE wave 2: action tokens are gathered from several raw keys, so a single-operation
    /// API branch whose events carry a login channel (`source.method` = `API` / `Dashboard`)
    /// used to report "2 distinct operations". When the CRUD verb mapping shows every
    /// classifiable token is one activity, `Constant` is already right and SEM004 stays quiet.
    /// Distinct CRUD activities, or several tokens the mapping cannot classify, still warn.
    #[test]
    fn sem004_api_activity_counts_crud_activities_not_raw_tokens_from_unrelated_keys() {
        let profile = FeedProfile::default();
        let api_branch = |activity_id: u32, activity_name: &str| BranchSpec {
            name: "api".into(),
            match_values: Vec::new(),
            match_conditions: Vec::new(),
            class_uid: 6003,
            class_name: "API Activity".into(),
            category_uid: 6,
            category_name: "Application Activity".into(),
            activity: ActivityRule::Constant {
                activity_id,
                activity_name: activity_name.into(),
            },
            time: None,
            status: None,
            severity_source: None,
            bindings: vec![],
            explicit_profiles: Vec::new(),
        };
        let lint = |ir: &OcsfParserIr, raws: &[Value], ops: &[&str], activity_id: u32| {
            let raw: Vec<String> = raws.iter().map(Value::to_string).collect();
            let out: Vec<Value> = ops
                .iter()
                .map(|op| json!({"class_uid": 6003, "activity_id": activity_id, "api": {"operation": op}}))
                .collect();
            lint_batch(&profile, ir, &raw, &out, None)
                .warnings
                .iter()
                .any(|w| w.code == "SEM004")
        };

        let create_ir = make_ir(vec![api_branch(1, "Create")], None);
        let one_op = [
            json!({"type": "service_token.created", "source": {"method": "API"}}),
            json!({"type": "service_token.created", "source": {"method": "Dashboard"}}),
        ];
        assert!(
            !lint(&create_ir, &one_op, &["service_token.created", "service_token.created"], 1),
            "one CRUD activity plus an unrelated channel key must not warn"
        );

        let update_ir = make_ir(vec![api_branch(3, "Update")], None);
        let mixed = [
            json!({"type": "config.secrets.update", "source": {"method": "API"}}),
            json!({"type": "security.secret_read", "source": {"method": "Dashboard"}}),
        ];
        assert!(
            lint(&update_ir, &mixed, &["config.secrets.update", "security.secret_read"], 3),
            "Update + Read under one constant must still warn"
        );

        let other_ir = make_ir(vec![api_branch(99, "Other")], None);
        let unclassified = [json!({"action": "frobnicate"}), json!({"action": "zorp"})];
        assert!(
            lint(&other_ir, &unclassified, &["frobnicate", "zorp"], 99),
            "operations the CRUD mapping cannot classify keep the old warning"
        );
    }

    #[test]
    fn sem005_verifies_garbage_base_event_fallback() {
        let ir = make_ir(vec![], None);
        let profile = FeedProfile::default();

        // Bogus 4002 on garbage fails SEM005
        let bad_garbage = json!({"class_uid": 4002, "raw_data": "<<<garbage>>>"});
        let rep_bad = lint_batch(&profile, &ir, &[], &[], Some(&bad_garbage));
        assert!(!rep_bad.passed);
        assert!(rep_bad.errors.iter().any(|e| e.code == "SEM005" && e.attribute_path == "class_uid"));

        // Missing raw_data fails SEM005
        let no_raw = json!({"class_uid": 0, "raw_data": ""});
        let rep_no_raw = lint_batch(&profile, &ir, &[], &[], Some(&no_raw));
        assert!(!rep_no_raw.passed);
        assert!(rep_no_raw.errors.iter().any(|e| e.code == "SEM005" && e.attribute_path == "raw_data"));

        // Valid Base Event fallback passes
        let good = json!({"class_uid": 0, "category_uid": 0, "raw_data": "<<<garbage>>>"});
        let rep_ok = lint_batch(&profile, &ir, &[], &[], Some(&good));
        assert!(rep_ok.passed, "{:?}", rep_ok.errors);
    }

    #[test]
    fn sem006_catches_silent_case_mismatch_nulls_and_computes_weighted_coverage() {
        let mut fields = BTreeMap::new();
        fields.insert(
            "event_data.CommandLine".into(),
            FieldShapeProfile {
                path: "event_data.CommandLine".into(),
                path_segments: vec!["event_data".into(), "CommandLine".into()],
                leaf_name: "commandline".into(),
                total_seen: 4,
                non_empty_count: 4,
                ..FieldShapeProfile::default()
            },
        );
        let profile = FeedProfile {
            total_samples: 4,
            sub_clusters: vec![SubClusterProfile {
                cluster_id: "c0".into(),
                sample_indices: vec![0, 1, 2, 3],
                sample_count: 4,
                fields,
                ..SubClusterProfile::default()
            }],
            ..FeedProfile::default()
        };

        // Binding uses wrong casing `event_data.commandline` -> silent null!
        let ir = make_ir(
            vec![BranchSpec {
                name: "proc".into(),
                match_values: Vec::new(),
                match_conditions: Vec::new(),
                class_uid: 1007,
                class_name: "Process Activity".into(),
                category_uid: 1,
                category_name: "System Activity".into(),
                activity: ActivityRule::Constant {
                    activity_id: 1,
                    activity_name: "Launch".into(),
                },
                time: None,
                status: None,
                severity_source: None,
                bindings: vec![
                    FieldBinding {
                        target_path: "process.cmd_line".into(),
                        transform: TransformOp::Path {
                            segments: vec!["event_data".into(), "commandline".into()],
                        },
                        omit_if_empty: true,
                    },
                    FieldBinding {
                        target_path: "process.name".into(),
                        transform: TransformOp::Basename {
                            input: Box::new(TransformOp::Path {
                                segments: vec!["event_data".into(), "Image".into()],
                            }),
                        },
                        omit_if_empty: true,
                    },
                ],
                explicit_profiles: Vec::new(),
            }],
            None,
        );

        let raw: Vec<String> = (0..4)
            .map(|i| {
                json!({
                    "event_data": {
                        "Image": "C:\\Windows\\cmd.exe",
                        "CommandLine": format!("cmd.exe /c echo {i}"),
                        "vendor_seq": i
                    }
                })
                .to_string()
            })
            .collect();
        let outputs: Vec<Value> = (0..4)
            .map(|_| {
                json!({
                    "class_uid": 1007,
                    "process": {"name": "cmd.exe"}
                })
            })
            .collect();

        let rep = lint_batch(&profile, &ir, &raw, &outputs, None);
        assert!(!rep.passed);
        let sn = rep
            .errors
            .iter()
            .find(|e| e.code == "SEM006_SILENT_NULL")
            .expect("SEM006_SILENT_NULL");
        assert_eq!(sn.attribute_path, "process.cmd_line");
        assert!(
            sn.suggestion
                .as_deref()
                .unwrap_or("")
                .contains("event_data.CommandLine"),
            "{:?}",
            sn
        );
        assert!(rep.entity_coverage_score > 0.0 && rep.entity_coverage_score < 0.7);
        assert!(rep.unmapped_ratio > 0.3);

        // Now fix the binding casing and populate `process.cmd_line` -> passes with high score!
        let mut fixed_ir = ir.clone();
        fixed_ir.router.branches[0].bindings[0].transform = TransformOp::Path {
            segments: vec!["event_data".into(), "CommandLine".into()],
        };
        let fixed_outputs: Vec<Value> = (0..4)
            .map(|i| {
                json!({
                    "class_uid": 1007,
                    "process": {
                        "name": "cmd.exe",
                        "cmd_line": format!("cmd.exe /c echo {i}")
                    }
                })
            })
            .collect();
        let rep_fixed = lint_batch(&profile, &fixed_ir, &raw, &fixed_outputs, None);
        assert!(rep_fixed.passed, "{:?}", rep_fixed.errors);
        assert!(
            rep_fixed.entity_coverage_score > 0.75,
            "score={}",
            rep_fixed.entity_coverage_score
        );
        assert!(
            rep_fixed.unmapped_ratio < 0.4,
            "unmapped={}",
            rep_fixed.unmapped_ratio
        );
    }

    #[test]
    fn sem004_handles_apache_text_logs_and_windows_4624_4625_without_false_positives() {
        let profile = FeedProfile::default();

        // Apache combined text logs with GET, HEAD, POST, PUT trigger SEM004 Error on Constant activity
        let apache_raw = vec![
            r#"29.15.180.247 - - [26/Nov/2026:23:35:42 +0000] "GET /admin HTTP/1.1" 502 1327 "-" "curl/8.5.0""#.to_string(),
            r#"189.81.34.239 - - [26/Nov/2026:23:35:42 +0000] "HEAD /api/v1/events HTTP/1.1" 200 31240 "-" "curl/8.5.0""#.to_string(),
            r#"159.238.174.167 - - [26/Nov/2026:23:35:42 +0000] "POST /assets/img/logo.png HTTP/1.1" 200 30420 "-" "curl/8.5.0""#.to_string(),
        ];
        let apache_out = vec![
            json!({"class_uid": 4002, "activity_id": 3}),
            json!({"class_uid": 4002, "activity_id": 3}),
            json!({"class_uid": 4002, "activity_id": 3}),
        ];
        let http_const_ir = make_ir(
            vec![http_branch(
                ActivityRule::Constant {
                    activity_id: 3,
                    activity_name: "Get".into(),
                },
                vec![],
            )],
            None,
        );
        let rep_apache = lint_batch(&profile, &http_const_ir, &apache_raw, &apache_out, None);
        assert!(!rep_apache.passed);
        assert!(rep_apache.errors.iter().any(|e| e.code == "SEM004"));

        // Windows 4624 + 4625 are both Logon (activity_id = 1) -> NO false-positive SEM004 warning!
        let auth_ir = make_ir(
            vec![BranchSpec {
                name: "auth".into(),
                match_values: Vec::new(),
                match_conditions: Vec::new(),
                class_uid: 3002,
                class_name: "Authentication".into(),
                category_uid: 3,
                category_name: "Identity & Access Management".into(),
                activity: ActivityRule::Constant {
                    activity_id: 1,
                    activity_name: "Logon".into(),
                },
                time: None,
                status: None,
                severity_source: None,
                bindings: vec![],
                explicit_profiles: Vec::new(),
            }],
            None,
        );
        let win_logon_raw = vec![
            json!({"event_id": 4624, "event_data": {"TargetUserName": "alice"}}).to_string(),
            json!({"event_id": 4625, "event_data": {"TargetUserName": "bob"}}).to_string(),
        ];
        let win_logon_out = vec![
            json!({"class_uid": 3002, "activity_id": 1, "status_id": 1, "user": {"name": "alice"}}),
            json!({"class_uid": 3002, "activity_id": 1, "status_id": 2, "user": {"name": "bob"}}),
        ];
        let rep_win = lint_batch(&profile, &auth_ir, &win_logon_raw, &win_logon_out, None);
        assert!(rep_win.passed, "{:?}", rep_win.errors);
        assert!(
            !rep_win.warnings.iter().any(|w| w.code == "SEM004"),
            "unexpected SEM004 warning on 4624+4625: {:?}",
            rep_win.warnings
        );

        // Mixed 4624 (Logon) + 4634 (Logoff) DOES emit SEM004 warning on Constant activity
        let win_mixed_raw = vec![
            json!({"event_id": 4624, "event_data": {"TargetUserName": "alice"}}).to_string(),
            json!({"event_id": 4634, "event_data": {"TargetUserName": "alice"}}).to_string(),
        ];
        let rep_win_mixed = lint_batch(&profile, &auth_ir, &win_mixed_raw, &win_logon_out, None);
        assert!(rep_win_mixed.passed);
        assert!(rep_win_mixed.warnings.iter().any(|w| w.code == "SEM004"));
    }

    #[test]
    fn sem006_guard_sibling_pair_does_not_false_positive() {
        let profile = FeedProfile::default();
        let ir = make_ir(
            vec![http_branch(
                ActivityRule::Constant {
                    activity_id: 3,
                    activity_name: "Get".into(),
                },
                vec![
                    FieldBinding {
                        target_path: "dst_endpoint.ip".into(),
                        transform: TransformOp::IpGuard {
                            input: Box::new(TransformOp::Path {
                                segments: vec!["dest".into()],
                            }),
                        },
                        omit_if_empty: true,
                    },
                    FieldBinding {
                        target_path: "dst_endpoint.hostname".into(),
                        transform: TransformOp::HostnameGuard {
                            input: Box::new(TransformOp::Path {
                                segments: vec!["dest".into()],
                            }),
                        },
                        omit_if_empty: true,
                    },
                ],
            )],
            None,
        );
        let raw = vec![
            json!({"dest": "93.184.216.34"}).to_string(),
            json!({"dest": "1.1.1.1"}).to_string(),
        ];
        let out = vec![
            json!({"class_uid": 4002, "activity_id": 3, "dst_endpoint": {"ip": "93.184.216.34"}}),
            json!({"class_uid": 4002, "activity_id": 3, "dst_endpoint": {"ip": "1.1.1.1"}}),
        ];
        let rep = lint_batch(&profile, &ir, &raw, &out, None);
        assert!(rep.passed, "{:?}", rep.errors);
    }

    #[test]
    fn sem006_does_not_false_positive_on_fortigate_reason_none_and_supports_branch_match() {
        // 1. FortiGate `"reason": "none"` bound to `status_detail` (whether omitted or kept as `"none"`)
        //    must NEVER false-positive `SEM006_SILENT_NULL`.
        let fgt_raw = vec![
            r#"<189>date=2024-10-30 time=09:54:00 devname="FGT" srcip=10.0.0.1 dstip=1.1.1.1 proto=6 action="accept" reason="none""#.to_string(),
            r#"<189>date=2024-10-30 time=09:54:01 devname="FGT" srcip=10.0.0.2 dstip=1.1.1.2 proto=6 action="accept" reason="none""#.to_string(),
        ];
        let profile = crate::profiler::profile_samples(&fgt_raw);
        let ir = make_ir(
            vec![BranchSpec {
                name: "fgt".into(),
                match_values: Vec::new(),
                match_conditions: Vec::new(),
                class_uid: 4001,
                class_name: "Network Activity".into(),
                category_uid: 4,
                category_name: "Network Activity".into(),
                activity: ActivityRule::Constant {
                    activity_id: 6,
                    activity_name: "Traffic".into(),
                },
                time: None,
                status: None,
                severity_source: None,
                bindings: vec![
                    FieldBinding {
                        target_path: "src_endpoint.ip".into(),
                        transform: TransformOp::Path {
                            segments: vec!["srcip".into()],
                        },
                        omit_if_empty: true,
                    },
                    FieldBinding {
                        target_path: "status_detail".into(),
                        transform: TransformOp::Path {
                            segments: vec!["reason".into()],
                        },
                        omit_if_empty: true,
                    },
                ],
                explicit_profiles: Vec::new(),
            }],
            None,
        );
        // Case A: output keeps `"status_detail": "none"`
        let out_with_none = vec![
            json!({"class_uid": 4001, "src_endpoint": {"ip": "10.0.0.1"}, "status_detail": "none"}),
            json!({"class_uid": 4001, "src_endpoint": {"ip": "10.0.0.2"}, "status_detail": "none"}),
        ];
        let rep_a = lint_batch(&profile, &ir, &fgt_raw, &out_with_none, None);
        assert!(
            !rep_a.errors.iter().any(|e| e.code == "SEM006_SILENT_NULL"),
            "reason=\"none\" emitted as status_detail=\"none\" must not trigger SEM006: {:?}",
            rep_a.errors
        );
        // Case B: output omits `status_detail` when source is sentinel `"none"`
        let out_omitted = vec![
            json!({"class_uid": 4001, "src_endpoint": {"ip": "10.0.0.1"}}),
            json!({"class_uid": 4001, "src_endpoint": {"ip": "10.0.0.2"}}),
        ];
        let rep_b = lint_batch(&profile, &ir, &fgt_raw, &out_omitted, None);
        assert!(
            !rep_b.errors.iter().any(|e| e.code == "SEM006_SILENT_NULL"),
            "reason=\"none\" omitted must not trigger SEM006: {:?}",
            rep_b.errors
        );

        // 2. BranchMatch::StartsWith / EqualsAny routes linter sample selection accurately
        let okta_raw = vec![
            json!({"eventType": "user.authentication.sso", "actor": {"alternateId": "alice@corp.com"}}).to_string(),
            json!({"eventType": "system.api_token.create", "actor": {"alternateId": "admin@corp.com"}}).to_string(),
        ];
        let okta_ir = make_ir(
            vec![BranchSpec {
                name: "okta_auth".into(),
                match_values: Vec::new(),
                match_conditions: vec![crate::ir::BranchMatch::StartsWith {
                    prefix: "user.authentication.".into(),
                    field_path: Some(vec!["eventType".into()]),
                }],
                class_uid: 3002,
                class_name: "Authentication".into(),
                category_uid: 3,
                category_name: "Identity & Access Management".into(),
                activity: ActivityRule::Constant {
                    activity_id: 1,
                    activity_name: "Logon".into(),
                },
                time: None,
                status: None,
                severity_source: None,
                bindings: vec![FieldBinding {
                    target_path: "user.name".into(),
                    transform: TransformOp::Path {
                        segments: vec!["actor".into(), "alternateId".into()],
                    },
                    omit_if_empty: true,
                }],
                explicit_profiles: Vec::new(),
            }],
            None,
        );
        let okta_out = vec![
            json!({"class_uid": 3002, "activity_id": 1, "user": {"name": "alice@corp.com"}}),
            json!({"class_uid": 0}),
        ];
        let rep_okta = lint_batch(&FeedProfile::default(), &okta_ir, &okta_raw, &okta_out, None);
        assert!(rep_okta.passed, "unexpected linter error: {:?}", rep_okta.errors);
    }

    #[test]
    fn sem006_optional_per_subtype_kv_key_like_fortinet_ui_does_not_false_positive() {
        // Real-world FortiGate batch mixing traffic/forward (no `ui`) + event/system (with `ui`).
        // A small model binds `ui` on a shared branch or event branch: `ui` is only present on
        // 1/5 (20%) of samples so output is null on 4/5 (80%), yet it is NOT a silent null!
        let fgt_mixed = vec![
            r#"<189>date=2024-10-30 time=09:54:00 devname="FGT" type="traffic" subtype="forward" srcip=10.0.0.1 dstip=1.1.1.1 proto=6 action="accept""#.to_string(),
            r#"<189>date=2024-10-30 time=09:54:01 devname="FGT" type="traffic" subtype="forward" srcip=10.0.0.2 dstip=1.1.1.2 proto=6 action="accept""#.to_string(),
            r#"<189>date=2024-10-30 time=09:54:02 devname="FGT" type="traffic" subtype="forward" srcip=10.0.0.3 dstip=1.1.1.3 proto=6 action="deny""#.to_string(),
            r#"<189>date=2024-10-30 time=09:54:03 devname="FGT" type="traffic" subtype="forward" srcip=10.0.0.4 dstip=1.1.1.4 proto=6 action="accept""#.to_string(),
            r#"<189>date=2024-10-30 time=09:54:04 devname="FGT" type="event" subtype="system" srcip=10.0.0.5 dstip=10.0.0.254 proto=6 action="login" ui="GUI(10.0.0.5)""#.to_string(),
        ];
        let profile = crate::profiler::profile_samples(&fgt_mixed);

        let ir = make_ir(
            vec![BranchSpec {
                name: "fgt_all".into(),
                match_values: Vec::new(),
                match_conditions: Vec::new(),
                class_uid: 4001,
                class_name: "Network Activity".into(),
                category_uid: 4,
                category_name: "Network Activity".into(),
                activity: ActivityRule::Constant {
                    activity_id: 6,
                    activity_name: "Traffic".into(),
                },
                time: None,
                status: None,
                severity_source: None,
                bindings: vec![
                    FieldBinding {
                        target_path: "src_endpoint.ip".into(),
                        transform: TransformOp::Path {
                            segments: vec!["srcip".into()],
                        },
                        omit_if_empty: true,
                    },
                    FieldBinding {
                        target_path: "app_name".into(),
                        transform: TransformOp::Path {
                            segments: vec!["ui".into()],
                        },
                        omit_if_empty: true,
                    },
                ],
                explicit_profiles: Vec::new(),
            }],
            None,
        );
        let outputs = vec![
            json!({"class_uid": 4001, "src_endpoint": {"ip": "10.0.0.1"}}),
            json!({"class_uid": 4001, "src_endpoint": {"ip": "10.0.0.2"}}),
            json!({"class_uid": 4001, "src_endpoint": {"ip": "10.0.0.3"}}),
            json!({"class_uid": 4001, "src_endpoint": {"ip": "10.0.0.4"}}),
            json!({"class_uid": 4001, "src_endpoint": {"ip": "10.0.0.5"}, "app_name": "GUI(10.0.0.5)"}),
        ];
        let rep = lint_batch(&profile, &ir, &fgt_mixed, &outputs, None);
        assert!(
            !rep.errors.iter().any(|e| e.code == "SEM006_SILENT_NULL"),
            "optional per-subtype KV key `ui` (present in 1/5) must not trigger SEM006_SILENT_NULL: {:?}",
            rep.errors
        );

        // Conversely, a truly present KV key (`srcip` in 5/5) that outputs null MUST still trigger SEM006!
        let broken_outputs: Vec<Value> = (0..5)
            .map(|_| json!({"class_uid": 4001}))
            .collect();
        let rep_broken = lint_batch(&profile, &ir, &fgt_mixed, &broken_outputs, None);
        assert!(
            rep_broken
                .errors
                .iter()
                .any(|e| e.code == "SEM006_SILENT_NULL" && e.attribute_path == "src_endpoint.ip"),
            "truly present KV key `srcip` nulled on 5/5 outputs must still fire SEM006: {:?}",
            rep_broken.errors
        );
    }

    #[test]
    fn nested_saas_json_okta_entity_coverage_exceeds_gate5_floor_when_core_entities_mapped() {
        // Realistic verbose Okta System Log payloads carrying debugContext, securityContext,
        // transaction, authenticationContext, request.ipChain, geographicalContext, and target[].
        let okta_samples = vec![
            json!({
                "uuid": "evt-001",
                "published": "2024-10-30T10:10:00.123Z",
                "version": "0",
                "eventType": "user.authentication.sso",
                "legacyEventType": "app.auth.sso",
                "displayMessage": "User single sign on to app Salesforce",
                "severity": "INFO",
                "outcome": { "result": "SUCCESS", "reason": "Verified" },
                "actor": { "id": "00u1", "type": "User", "alternateId": "alice@acme.com", "displayName": "Alice Smith" },
                "client": {
                    "id": "cli-1",
                    "ipAddress": "198.51.100.10",
                    "zone": "null",
                    "device": "Computer",
                    "userAgent": { "rawUserAgent": "Mozilla/5.0", "os": "Mac OS X", "browser": "CHROME" },
                    "geographicalContext": {
                        "city": "Boston",
                        "state": "Massachusetts",
                        "country": "United States",
                        "postalCode": "02101",
                        "geolocation": { "lat": 42.36, "lon": -71.05 }
                    }
                },
                "target": [
                    { "id": "0oa1", "type": "AppInstance", "alternateId": "Salesforce Prod", "displayName": "Salesforce" },
                    { "id": "00u9", "type": "User", "alternateId": "alice@acme.com", "displayName": "Alice Smith" }
                ],
                "securityContext": { "asNumber": 7922, "asOrg": "comcast", "isp": "comcast", "domain": "comcast.net", "isProxy": false },
                "authenticationContext": { "authenticationProvider": "OKTA_AUTHENTICATION_PROVIDER", "credentialProvider": "OKTA_CREDENTIAL_PROVIDER", "authenticationStep": 0 },
                "transaction": { "type": "WEB", "id": "tx-001" },
                "debugContext": { "debugData": { "requestId": "req-1", "requestUri": "/api/v1/authn", "dtHash": "abc123", "origin": "https://acme.okta.com" } },
                "request": { "ipChain": [{ "ip": "198.51.100.10", "version": "V4", "geographicalContext": { "city": "Boston", "country": "United States", "postalCode": "02101" } }] }
            })
            .to_string(),
        ];

        let profile = crate::profiler::profile_samples(&okta_samples);
        let ir = make_ir(
            vec![BranchSpec {
                name: "okta_auth".into(),
                match_values: vec!["user.authentication.sso".into()],
                match_conditions: Vec::new(),
                class_uid: 3002,
                class_name: "Authentication".into(),
                category_uid: 3,
                category_name: "Identity & Access Management".into(),
                activity: ActivityRule::Constant {
                    activity_id: 1,
                    activity_name: "Logon".into(),
                },
                time: Some(TransformOp::ParseTimestamp {
                    input: Box::new(TransformOp::Path {
                        segments: vec!["published".into()],
                    }),
                    format_hint: None,
                }),
                status: Some(crate::ir::StatusRule {
                    source: TransformOp::Path {
                        segments: vec!["outcome".into(), "result".into()],
                    },
                    failure_values: vec!["failure".into()],
                    success_values: vec!["success".into()],
                    emit_disposition: false,
                }),
                severity_source: Some(TransformOp::Path {
                    segments: vec!["severity".into()],
                }),
                bindings: vec![
                    FieldBinding {
                        target_path: "user.name".into(),
                        transform: TransformOp::Path {
                            segments: vec!["actor".into(), "alternateId".into()],
                        },
                        omit_if_empty: true,
                    },
                    FieldBinding {
                        target_path: "user.email_addr".into(),
                        transform: TransformOp::Path {
                            segments: vec!["actor".into(), "alternateId".into()],
                        },
                        omit_if_empty: true,
                    },
                    FieldBinding {
                        target_path: "user.uid".into(),
                        transform: TransformOp::Path {
                            segments: vec!["actor".into(), "id".into()],
                        },
                        omit_if_empty: true,
                    },
                    FieldBinding {
                        target_path: "src_endpoint.ip".into(),
                        transform: TransformOp::IpGuard {
                            input: Box::new(TransformOp::Path {
                                segments: vec!["client".into(), "ipAddress".into()],
                            }),
                        },
                        omit_if_empty: true,
                    },
                    FieldBinding {
                        target_path: "service.name".into(),
                        transform: TransformOp::Path {
                            segments: vec!["target[0].alternateId".into()],
                        },
                        omit_if_empty: true,
                    },
                    FieldBinding {
                        target_path: "status_detail".into(),
                        transform: TransformOp::Path {
                            segments: vec!["outcome".into(), "reason".into()],
                        },
                        omit_if_empty: true,
                    },
                    FieldBinding {
                        target_path: "message".into(),
                        transform: TransformOp::Path {
                            segments: vec!["displayMessage".into()],
                        },
                        omit_if_empty: true,
                    },
                ],
                explicit_profiles: Vec::new(),
            }],
            Some(vec!["eventType".into()]),
        );

        let good_out = vec![json!({
            "class_uid": 3002,
            "activity_id": 1,
            "severity_id": 1,
            "status_id": 1,
            "status": "Success",
            "status_detail": "Verified",
            "time": 1_730_283_000_123_i64,
            "message": "User single sign on to app Salesforce",
            "user": { "name": "alice@acme.com", "email_addr": "alice@acme.com", "uid": "00u1" },
            "src_endpoint": { "ip": "198.51.100.10" },
            "service": { "name": "Salesforce Prod" }
        })];
        let rep = lint_batch(&profile, &ir, &okta_samples, &good_out, None);
        assert!(rep.passed, "expected clean lint on Okta: {:?}", rep.errors);
        assert!(
            rep.entity_coverage_score >= 0.55,
            "mapped Okta core entities must exceed 0.55 Gate 5 floor, got {:.3}",
            rep.entity_coverage_score
        );

        // Minimal small-model Okta output mapping just the 4 core nested SaaS entities
        // (`actor.alternateId`, `client.ipAddress`, `target[].alternateId`, `outcome.result`)
        // plus timestamp + displayMessage must ALSO reliably clear the 0.55 Gate 5 floor!
        let minimal_small_model_out = vec![json!({
            "class_uid": 3002,
            "activity_id": 1,
            "severity_id": 1,
            "status_id": 1,
            "status": "Success",
            "time": 1_730_283_000_123_i64,
            "message": "User single sign on to app Salesforce",
            "user": { "name": "alice@acme.com" },
            "src_endpoint": { "ip": "198.51.100.10" },
            "service": { "name": "Salesforce Prod" }
        })];
        let min_rep = lint_batch(&profile, &ir, &okta_samples, &minimal_small_model_out, None);
        assert!(
            min_rep.entity_coverage_score >= 0.55,
            "minimal 4-entity small-model Okta mapping must clear 0.55 Gate 5 floor, got {:.3}",
            min_rep.entity_coverage_score
        );

        // Sanity check: an unmapped/stub Okta output (even with status_id: 0 Unknown) must STILL fail well below 0.55!
        let stub_out = vec![json!({
            "class_uid": 3002,
            "activity_id": 1,
            "status_id": 0,
            "time": 1_730_283_000_123_i64,
            "message": "User single sign on to app Salesforce"
        })];
        let stub_rep = lint_batch(&profile, &ir, &okta_samples, &stub_out, None);
        assert!(
            stub_rep.entity_coverage_score < 0.35,
            "stub Okta parser must stay well below 0.55 floor, got {:.3}",
            stub_rep.entity_coverage_score
        );
    }

    #[test]
    fn w12_sem006_only_fires_on_100pct_null_and_explains_parent_object_guard() {
        let raw: Vec<String> = (0..8)
            .map(|i| {
                json!({
                    "os_name": "macOS",
                    "actor_type": "User",
                    "host": if i == 0 { "ws-01" } else { "" },
                    "src_ip": format!("10.0.0.{}", i + 1)
                })
                .to_string()
            })
            .collect();
        let profile = crate::profiler::profile_samples(&raw);

        // 1. Partial null (7/8 = 87.5% null, 1/8 populated) MUST NOT trigger SEM006_SILENT_NULL.
        let ir = make_ir(
            vec![BranchSpec {
                name: "api".into(),
                match_values: Vec::new(),
                match_conditions: Vec::new(),
                class_uid: 6003,
                class_name: "API Activity".into(),
                category_uid: 6,
                category_name: "Application Activity".into(),
                activity: ActivityRule::Constant {
                    activity_id: 2,
                    activity_name: "Read".into(),
                },
                time: None,
                status: None,
                severity_source: None,
                bindings: vec![
                    FieldBinding {
                        target_path: "device.os.name".into(),
                        transform: TransformOp::Path {
                            segments: vec!["os_name".into()],
                        },
                        omit_if_empty: true,
                    },
                    FieldBinding {
                        target_path: "actor.user.type".into(),
                        transform: TransformOp::Path {
                            segments: vec!["actor_type".into()],
                        },
                        omit_if_empty: true,
                    },
                ],
                explicit_profiles: Vec::new(),
            }],
            None,
        );

        let partial_out: Vec<Value> = (0..8)
            .map(|i| {
                if i == 0 {
                    json!({
                        "class_uid": 6003,
                        "device": { "hostname": "ws-01", "os": { "name": "macOS" } },
                        "actor": { "user": { "name": "alice", "type": "User" } }
                    })
                } else {
                    json!({ "class_uid": 6003 })
                }
            })
            .collect();
        let rep_partial = lint_batch(&profile, &ir, &raw, &partial_out, None);
        assert!(
            !rep_partial
                .errors
                .iter()
                .any(|e| e.code == "SEM006_SILENT_NULL"),
            "partial null (87.5%) on optional fields must not trigger SEM006: {:?}",
            rep_partial.errors
        );

        // 2. 100% null because parent objects `device` and `actor.user` were dropped by object
        //    guards MUST fire SEM006 with explicit parent-object explanation + profiled keys!
        let all_null_out: Vec<Value> = (0..8).map(|_| json!({ "class_uid": 6003 })).collect();
        let rep_all = lint_batch(&profile, &ir, &raw, &all_null_out, None);
        let dev_diag = rep_all
            .errors
            .iter()
            .find(|e| e.code == "SEM006_SILENT_NULL" && e.attribute_path == "device.os.name")
            .expect("expected SEM006 on 100%-null device.os.name");
        let dev_sug = dev_diag.suggestion.as_deref().unwrap_or("");
        assert!(
            dev_sug.contains("Parent object `device` was dropped")
                && dev_sug.contains("Profiled keys:")
                && dev_sug.contains("os_name"),
            "expected parent-guard explanation + profiled keys, got: {dev_sug}"
        );
        let user_diag = rep_all
            .errors
            .iter()
            .find(|e| e.code == "SEM006_SILENT_NULL" && e.attribute_path == "actor.user.type")
            .expect("expected SEM006 on 100%-null actor.user.type");
        let user_sug = user_diag.suggestion.as_deref().unwrap_or("");
        assert!(
            user_sug.contains("Parent object `actor.user` was dropped"),
            "expected actor.user parent-guard explanation, got: {user_sug}"
        );
    }

    #[test]
    fn w14_wide_telemetry_boilerplate_calibration_preserves_hunt_column_2x_weighting() {
        let empty_profile = FeedProfile::default();
        let contract = crate::contract::OcsfContract::v1_10_0();

        // 1. K8s pod/node labels & annotations -> 0.0x
        for p in [
            "node_labels.beta.kubernetes.io/arch",
            "pod_labels.run",
            "process_exec.process.pod.pod_labels.app",
            "k8s.node_labels.zone",
            "resource.labels.cluster",
            "metadata.annotations.kubectl",
        ] {
            assert_eq!(
                raw_leaf_signal_weight(&empty_profile, p, "val", 1007, contract),
                0.0,
                "K8s boilerplate {p} must be down-weighted"
            );
        }

        // 2. OTel envelope boilerplate -> 0.0x
        for p in [
            "scope.name",
            "scope.version",
            "instrumentation_scope.name",
            "flags",
            "dropped_attributes_count",
            "dropped_events_count",
        ] {
            assert_eq!(
                raw_leaf_signal_weight(&empty_profile, p, "val", 6003, contract),
                0.0,
                "OTel boilerplate {p} must be down-weighted"
            );
        }

        // 3. Zeek / DNS / network internal bitflags -> 0.0x
        for p in [
            "AA",
            "RA",
            "RD",
            "TC",
            "Z",
            "missed_bytes",
            "local_orig",
            "local_resp",
            "history",
            "orig_pkts",
            "resp_pkts",
            "orig_ip_bytes",
            "resp_ip_bytes",
            "uid",
            "tunnel_parents",
        ] {
            assert_eq!(
                raw_leaf_signal_weight(&empty_profile, p, "false", 4003, contract),
                0.0,
                "Zeek/DNS bitflag {p} must be down-weighted"
            );
        }

        // 4. Vendor internal risk-index / entitlement / schema revision boilerplate -> 0.0x
        for p in [
            "schema_version",
            "event_version",
            "nginx_version",
            "entitlement_id",
            "risk_index",
            "ApplicationRiskIndex",
            "record_type",
        ] {
            assert_eq!(
                raw_leaf_signal_weight(&empty_profile, p, "1", 4001, contract),
                0.0,
                "vendor boilerplate {p} must be down-weighted"
            );
        }

        // 4b. Contract-impossible `tls` subtree on 4009 -> 0.0x, while preserved (> 0) on 4002!
        assert_eq!(
            raw_leaf_signal_weight(&empty_profile, "connection.tls.inbound.cipher", "AES256", 4009, contract),
            0.0,
            "class 4009 has no tls attribute in OCSF 1.10.0 contract"
        );
        assert!(
            raw_leaf_signal_weight(&empty_profile, "connection.tls.inbound.cipher", "AES256", 4002, contract) > 0.0,
            "class 4002 DOES have tls in OCSF 1.10.0 contract"
        );

        // 5. High-signal hunt columns MUST remain strictly 2.0x!
        for (p, v) in [
            ("src_ip", "198.51.100.1"),
            ("dst_ip", "203.0.113.5"),
            ("user", "alice"),
            ("query", "evil.example.com"),
            ("process.cmd_line", "/bin/sh -c id"),
        ] {
            assert_eq!(
                raw_leaf_signal_weight(&empty_profile, p, v, 4001, contract),
                2.0,
                "high-signal hunt field {p} must stay 2.0x"
            );
        }
        assert!(HIGH_SIGNAL_HUNT_COLUMNS.contains(&"src_endpoint.ip"));
        assert!(SAAS_HIGH_SIGNAL_COLUMNS.contains(&"user.email_addr"));
    }

    #[test]
    fn sem007_flags_firewall_5tuple_misclassified_as_3002_without_false_positives_on_real_auth() {
        let ir = make_ir(
            vec![BranchSpec {
                name: "auth".into(),
                match_values: Vec::new(),
                match_conditions: Vec::new(),
                class_uid: 3002,
                class_name: "Authentication".into(),
                category_uid: 3,
                category_name: "Identity & Access Management".into(),
                activity: ActivityRule::Constant {
                    activity_id: 1,
                    activity_name: "Logon".into(),
                },
                time: None,
                status: None,
                severity_source: None,
                bindings: Vec::new(),
                explicit_profiles: Vec::new(),
            }],
            None,
        );

        // 1. Misclassified firewall packet logs (5-tuple ports + raw packet tokens, compiler placeholder user) -> MUST flag SEM-007!
        let fw_raws = vec![
            "2026-11-27T12:00:01Z fw01 forward: in:ether1 out:wan proto=TCP 10.0.0.10:54321->198.51.100.5:443 len=60 SYN".to_string(),
            "2026-11-27T12:00:02Z fw01 drop: in:ether1 out:wan proto=TCP 10.0.0.11:54322->198.51.100.6:443 len=60 ACK".to_string(),
            "2026-11-27T12:00:03Z fw01 nat: in:ether1 out:wan proto=UDP 10.0.0.12:54323->8.8.8.8:53 len=72".to_string(),
        ];
        let fw_outs = vec![
            json!({"class_uid": 3002, "time": 1795694401000i64, "user": {"name": "unknown"}, "src_endpoint": {"ip": "10.0.0.10", "port": 54321}, "dst_endpoint": {"ip": "198.51.100.5", "port": 443}}),
            json!({"class_uid": 3002, "time": 1795694402000i64, "user": {"name": "unknown"}, "src_endpoint": {"ip": "10.0.0.11", "port": 54322}, "dst_endpoint": {"ip": "198.51.100.6", "port": 443}}),
            json!({"class_uid": 3002, "time": 1795694403000i64, "user": {"name": "unknown"}, "src_endpoint": {"ip": "10.0.0.12", "port": 54323}, "dst_endpoint": {"ip": "8.8.8.8", "port": 53}}),
        ];
        let rep_bad = lint_batch(&FeedProfile::default(), &ir, &fw_raws, &fw_outs, None);
        assert!(
            rep_bad.errors.iter().any(|e| e.code == "SEM-007"),
            "expected SEM-007 on firewall traffic classified as 3002, got errors={:?}",
            rep_bad.errors
        );

        // 2. Real SSH/auth event WITH both src/dst ports AND real user / auth keywords -> MUST NOT flag SEM-007!
        let auth_raws = vec![
            "2026-11-27T12:00:01Z srv01 sshd[1234]: Accepted publickey for alice from 10.0.0.10 port 54321 ssh2".to_string(),
            "2026-11-27T12:00:02Z srv01 vaultwarden: Invalid admin token from 10.0.0.11".to_string(),
        ];
        let auth_outs = vec![
            json!({"class_uid": 3002, "time": 1795694401000i64, "user": {"name": "alice"}, "src_endpoint": {"ip": "10.0.0.10", "port": 54321}, "dst_endpoint": {"ip": "10.0.0.1", "port": 22}}),
            json!({"class_uid": 3002, "time": 1795694402000i64, "user": {"name": "unknown"}, "src_endpoint": {"ip": "10.0.0.11", "port": 54322}, "dst_endpoint": {"ip": "10.0.0.1", "port": 443}}),
        ];
        let rep_ok = lint_batch(&FeedProfile::default(), &ir, &auth_raws, &auth_outs, None);
        assert!(
            !rep_ok.errors.iter().any(|e| e.code == "SEM-007"),
            "real 3002 auth logs must not trigger SEM-007: {:?}",
            rep_ok.errors
        );
    }

    #[test]
    fn sem008_flags_auth_login_misclassified_as_4001_without_false_positives_on_network_flows() {
        let ir = make_ir(
            vec![BranchSpec {
                name: "net".into(),
                match_values: Vec::new(),
                match_conditions: Vec::new(),
                class_uid: 4001,
                class_name: "Network Activity".into(),
                category_uid: 4,
                category_name: "Network Activity".into(),
                activity: ActivityRule::Constant {
                    activity_id: 1,
                    activity_name: "Open".into(),
                },
                time: None,
                status: None,
                severity_source: None,
                bindings: Vec::new(),
                explicit_profiles: Vec::new(),
            }],
            None,
        );

        // 1. Cowrie SSH honeypot & sshd login events misclassified as 4001 -> MUST flag SEM-008!
        let cowrie_raws = vec![
            r#"{"eventid":"cowrie.login.failed","username":"root","password":"toor","src_ip":"198.51.100.7","dst_port":2222,"timestamp":"2026-11-27T12:00:01Z"}"#.to_string(),
            r#"{"eventid":"cowrie.login.success","username":"admin","password":"secret","src_ip":"198.51.100.8","dst_port":2222,"timestamp":"2026-11-27T12:00:02Z"}"#.to_string(),
            "Nov 27 12:00:03 srv sshd[99]: Failed password for invalid user oracle from 198.51.100.9 port 44123 ssh2".to_string(),
        ];
        let cowrie_outs = vec![
            json!({"class_uid": 4001, "time": 1795694401000i64, "src_endpoint": {"ip": "198.51.100.7"}, "dst_endpoint": {"port": 2222}}),
            json!({"class_uid": 4001, "time": 1795694402000i64, "src_endpoint": {"ip": "198.51.100.8"}, "dst_endpoint": {"port": 2222}}),
            json!({"class_uid": 4001, "time": 1795694403000i64, "src_endpoint": {"ip": "198.51.100.9"}, "dst_endpoint": {"port": 22}}),
        ];
        let rep_bad = lint_batch(&FeedProfile::default(), &ir, &cowrie_raws, &cowrie_outs, None);
        assert!(
            rep_bad.errors.iter().any(|e| e.code == "SEM-008"),
            "expected SEM-008 on login telemetry classified as 4001, got errors={:?}",
            rep_bad.errors
        );

        // 2. Real firewall flow with user + bytes + action=allow -> MUST NOT flag SEM-008!
        let fw_raws = vec![
            r#"{"msg":"login portal traffic","user":"alice","src_ip":"10.0.0.1","dst_ip":"198.51.100.5","bytes":1420,"packets":12,"action":"allow","timestamp":"2026-11-27T12:00:01Z"}"#.to_string(),
            r#"{"msg":"login portal traffic","user":"bob","src_ip":"10.0.0.2","dst_ip":"198.51.100.6","bytes":980,"packets":8,"action":"deny","timestamp":"2026-11-27T12:00:02Z"}"#.to_string(),
        ];
        let fw_outs = vec![
            json!({"class_uid": 4001, "time": 1795694401000i64, "src_endpoint": {"ip": "10.0.0.1"}, "dst_endpoint": {"ip": "198.51.100.5"}, "traffic": {"bytes": 1420, "packets": 12}}),
            json!({"class_uid": 4001, "time": 1795694402000i64, "src_endpoint": {"ip": "10.0.0.2"}, "dst_endpoint": {"ip": "198.51.100.6"}, "traffic": {"bytes": 980, "packets": 8}}),
        ];
        let rep_ok = lint_batch(&FeedProfile::default(), &ir, &fw_raws, &fw_outs, None);
        assert!(
            !rep_ok.errors.iter().any(|e| e.code == "SEM-008"),
            "firewall flow with bytes/action must not trigger SEM-008: {:?}",
            rep_ok.errors
        );
    }

    #[test]
    fn sem009_flags_constant_or_nonpositive_time_collapse_on_five_plus_distinct_timestamps() {
        let ir = make_ir(
            vec![BranchSpec {
                name: "vpc".into(),
                match_values: Vec::new(),
                match_conditions: Vec::new(),
                class_uid: 4001,
                class_name: "Network Activity".into(),
                category_uid: 4,
                category_name: "Network Activity".into(),
                activity: ActivityRule::Constant {
                    activity_id: 6,
                    activity_name: "Traffic".into(),
                },
                time: None,
                status: None,
                severity_source: None,
                bindings: Vec::new(),
                explicit_profiles: Vec::new(),
            }],
            None,
        );

        // 5 AWS VPC Flow Log lines with distinct epoch seconds (1732708801..1732708805)
        let vpc_raws: Vec<String> = (1..=5)
            .map(|i| {
                format!(
                    "2 123456789012 eni-abc123 10.0.0.{i} 198.51.100.{i} 5432{i} 443 6 10 800 {} {} ACCEPT OK",
                    1_732_708_800 + i * 10,
                    1_732_708_860 + i * 10
                )
            })
            .collect();

        // 1. All 5 collapse to identical constant `time` -> MUST flag SEM-009!
        let const_outs: Vec<Value> = (1..=5)
            .map(|i| {
                json!({
                    "class_uid": 4001,
                    "time": 1_732_708_800_000_i64,
                    "src_endpoint": {"ip": format!("10.0.0.{i}")},
                    "dst_endpoint": {"ip": format!("198.51.100.{i}")}
                })
            })
            .collect();
        let rep_const = lint_batch(&FeedProfile::default(), &ir, &vpc_raws, &const_outs, None);
        assert!(
            rep_const.errors.iter().any(|e| e.code == "SEM-009"),
            "expected SEM-009 on constant time collapse, got {:?}",
            rep_const.errors
        );

        // 2. All 5 emit `time <= 0` -> MUST flag SEM-009!
        let zero_outs: Vec<Value> = (1..=5)
            .map(|i| {
                json!({
                    "class_uid": 4001,
                    "time": 0,
                    "src_endpoint": {"ip": format!("10.0.0.{i}")}
                })
            })
            .collect();
        let rep_zero = lint_batch(&FeedProfile::default(), &ir, &vpc_raws, &zero_outs, None);
        assert!(
            rep_zero.errors.iter().any(|e| e.code == "SEM-009"),
            "expected SEM-009 on time <= 0 collapse, got {:?}",
            rep_zero.errors
        );

        // 3. Distinct parsed timestamps -> ZERO SEM-009 errors!
        let good_outs: Vec<Value> = (1..=5)
            .map(|i| {
                json!({
                    "class_uid": 4001,
                    "time": (1_732_708_800_i64 + i * 10) * 1000,
                    "src_endpoint": {"ip": format!("10.0.0.{i}")},
                    "dst_endpoint": {"ip": format!("198.51.100.{i}")}
                })
            })
            .collect();
        let rep_good = lint_batch(&FeedProfile::default(), &ir, &vpc_raws, &good_outs, None);
        assert!(
            !rep_good.errors.iter().any(|e| e.code == "SEM-009"),
            "distinct parsed times must not trigger SEM-009: {:?}",
            rep_good.errors
        );

        // 4. Fewer than 5 samples (< 5) -> MUST NOT trigger SEM-009!
        let rep_small = lint_batch(
            &FeedProfile::default(),
            &ir,
            &vpc_raws[..4],
            &const_outs[..4],
            None,
        );
        assert!(
            !rep_small.errors.iter().any(|e| e.code == "SEM-009"),
            "< 5 samples must not trigger SEM-009: {:?}",
            rep_small.errors
        );
    }

    #[test]
    fn b3_fabricated_defaults_get_zero_coverage_credit_and_emit_fab001_warning() {
        let ir = make_ir(
            vec![BranchSpec {
                name: "auth".into(),
                match_values: Vec::new(),
                match_conditions: Vec::new(),
                class_uid: 3002,
                class_name: "Authentication".into(),
                category_uid: 3,
                category_name: "Identity & Access Management".into(),
                activity: ActivityRule::Constant {
                    activity_id: 1,
                    activity_name: "Logon".into(),
                },
                time: None,
                status: None,
                severity_source: None,
                bindings: Vec::new(),
                explicit_profiles: Vec::new(),
            }],
            None,
        );

        // Raw sample has real src_ip="10.0.0.0" (note: NOT "0.0.0.0"!) and no user/hostname
        let raw = vec![
            r#"{"ts":"2026-11-27T12:00:00Z","src_ip":"10.0.0.0","msg":"invalid token"}"#.to_string(),
        ];
        // Output populated ONLY with fabricated placeholders ("unknown", "0.0.0.0", "n/a", "none", type_id=0)
        let out_fabricated = vec![json!({
            "class_uid": 3002,
            "time": 1795694400000i64,
            "user": {"name": "unknown"},
            "src_endpoint": {"ip": "0.0.0.0"},
            "device": {"hostname": "Unknown", "type_id": 0},
            "service": {"name": "n/a"},
            "status_detail": "none"
        })];

        let rep_fab = lint_batch(&FeedProfile::default(), &ir, &raw, &out_fabricated, None);
        assert_eq!(
            rep_fab.entity_coverage_score, 0.0,
            "fabricated placeholders must receive 0.0 entity coverage credit, got {}",
            rep_fab.entity_coverage_score
        );
        assert!(
            rep_fab.warnings.iter().any(|w| w.code == "FAB-001" && w.attribute_path == "user.name"),
            "expected FAB-001 warning on fabricated user.name, got warnings={:?}",
            rep_fab.warnings
        );
        assert!(
            rep_fab.warnings.iter().any(|w| w.code == "FAB-001" && w.attribute_path == "src_endpoint.ip"),
            "expected FAB-001 warning on fabricated src_endpoint.ip=0.0.0.0 (must not match 10.0.0.0), got warnings={:?}",
            rep_fab.warnings
        );

        // When raw literally carries distinct tokens "unknown" and "0.0.0.0", they ARE genuine tokens:
        let raw_literal = vec![
            r#"{"ts":"2026-11-27T12:00:00Z","src_ip":"0.0.0.0","user":"unknown","msg":"login attempt"}"#.to_string(),
        ];
        let out_literal = vec![json!({
            "class_uid": 3002,
            "time": 1795694400000i64,
            "user": {"name": "unknown"},
            "src_endpoint": {"ip": "0.0.0.0"}
        })];
        let rep_lit = lint_batch(&FeedProfile::default(), &ir, &raw_literal, &out_literal, None);
        assert!(
            rep_lit.entity_coverage_score > 0.5,
            "literal raw tokens 'unknown' and '0.0.0.0' must earn coverage credit, got {}",
            rep_lit.entity_coverage_score
        );
        assert!(
            !rep_lit.warnings.iter().any(|w| w.code == "FAB-001"),
            "literal raw tokens must not emit FAB-001 warnings, got {:?}",
            rep_lit.warnings
        );
    }

    #[test]
    fn nan6226_fable_r1_get_json_path_chained_brackets_and_malformed_rejection() {
        let doc = json!({
            "resources": [{"type": "cell", "uid": "id-1"}],
            "matrix": [[10, 20], [30, 40]]
        });
        assert_eq!(get_json_path(&doc, "resources[0].type"), Some(&json!("cell")));
        assert_eq!(get_json_path(&doc, "matrix[1][0]"), Some(&json!(30)));
        assert_eq!(get_json_path(&doc, "resources[0]foo"), None);
        assert_eq!(get_json_path(&doc, "resources[0"), None);
        assert_eq!(get_json_path(&doc, "resources[]"), None);
        assert_eq!(get_json_path(&doc, "resources[abc]"), None);
        assert_eq!(get_json_path(&doc, "resources]0["), None);
        assert_eq!(get_json_path(&doc, "matrix[0][1]bar"), None);
    }

    #[test]
    fn nan_6256_sem010_catches_hardcoded_and_emitted_zero_risk_score() {
        let raw = vec![
            r#"{"ts":"2026-12-27T19:00:00Z","alert_id":"a1","title":"Test","risk_score":0}"#
                .to_string(),
        ];

        // 1) Hardcoded IR Constant `risk_score = 0` triggers SEM-010 even if output omits it.
        let ir_const_zero = make_ir(
            vec![BranchSpec {
                name: "finding".into(),
                match_values: Vec::new(),
                match_conditions: Vec::new(),
                class_uid: 2004,
                class_name: "Detection Finding".into(),
                category_uid: 2,
                category_name: "Findings".into(),
                activity: ActivityRule::Constant {
                    activity_id: 1,
                    activity_name: "Create".into(),
                },
                time: None,
                status: None,
                severity_source: None,
                bindings: vec![FieldBinding {
                    target_path: "risk_score".into(),
                    transform: TransformOp::Constant { value: json!(0) },
                    omit_if_empty: true,
                }],
                explicit_profiles: Vec::new(),
            }],
            None,
        );
        let clean_out = vec![json!({
            "class_uid": 2004,
            "time": 1_798_398_000_000_i64,
            "finding_info": {"uid": "a1", "title": "Test"}
        })];
        let rep_const = lint_batch(&FeedProfile::default(), &ir_const_zero, &raw, &clean_out, None);
        assert!(
            rep_const
                .errors
                .iter()
                .any(|e| e.code == "SEM-010" && e.attribute_path == "risk_score"),
            "expected SEM-010 on hardcoded Constant(0) risk_score binding: {:?}",
            rep_const.errors
        );

        // 2) Runtime emitted `risk_score = 0` or negative triggers SEM-010.
        let ir_clean = make_ir(
            vec![BranchSpec {
                name: "finding".into(),
                match_values: Vec::new(),
                match_conditions: Vec::new(),
                class_uid: 2004,
                class_name: "Detection Finding".into(),
                category_uid: 2,
                category_name: "Findings".into(),
                activity: ActivityRule::Constant {
                    activity_id: 1,
                    activity_name: "Create".into(),
                },
                time: None,
                status: None,
                severity_source: None,
                bindings: Vec::new(),
                explicit_profiles: Vec::new(),
            }],
            None,
        );
        let zero_out = vec![json!({
            "class_uid": 2004,
            "time": 1_798_398_000_000_i64,
            "finding_info": {"uid": "a1", "title": "Test"},
            "risk_score": 0
        })];
        let rep_zero = lint_batch(&FeedProfile::default(), &ir_clean, &raw, &zero_out, None);
        assert!(
            rep_zero
                .errors
                .iter()
                .any(|e| e.code == "SEM-010" && e.attribute_path == "risk_score"),
            "expected SEM-010 on emitted risk_score=0: {:?}",
            rep_zero.errors
        );

        // 3) Positive `risk_score = 85` and omitted `risk_score` produce ZERO SEM-010 errors.
        let pos_out = vec![json!({
            "class_uid": 2004,
            "time": 1_798_398_000_000_i64,
            "finding_info": {"uid": "a1", "title": "Test"},
            "risk_score": 85
        })];
        let rep_pos = lint_batch(&FeedProfile::default(), &ir_clean, &raw, &pos_out, None);
        assert!(
            !rep_pos.errors.iter().any(|e| e.code == "SEM-010"),
            "positive risk_score=85 must not trigger SEM-010: {:?}",
            rep_pos.errors
        );
        let rep_omitted = lint_batch(&FeedProfile::default(), &ir_clean, &raw, &clean_out, None);
        assert!(
            !rep_omitted.errors.iter().any(|e| e.code == "SEM-010"),
            "omitted risk_score must not trigger SEM-010: {:?}",
            rep_omitted.errors
        );

        // 4) Full verifier (Gate 4) rejects VRL that emits `.risk_score = 0`.
        let bad_vrl = r#"
            _raw = string!(.message)
            . = {
                "class_uid": 2004,
                "category_uid": 2,
                "activity_id": 1,
                "type_uid": 200401,
                "severity_id": 1,
                "time": 1798398000000,
                "metadata": {"version": "1.10.0", "product": {"name": "Test", "vendor_name": "Test"}},
                "finding_info": {"uid": "a1", "title": "Test"},
                "risk_score": 0,
                "raw_data": _raw
            }
        "#;
        let profile = crate::profiler::profile_samples(&raw);
        let verify_rep = crate::verifier::verify_parser(&profile, &ir_clean, bad_vrl, &raw);
        assert!(
            !verify_rep.passed && !verify_rep.gate4_linter_ok,
            "verify_parser Gate 4 must reject VRL emitting risk_score=0: {:?}",
            verify_rep.errors
        );
        assert!(
            verify_rep.errors.iter().any(|e| e.code == "SEM-010"),
            "verify_parser must report SEM-010 for risk_score=0: {:?}",
            verify_rep.errors
        );

        // 5) P0-1: `unmapped.risk_score = 0` and `raw_data` MUST NOT trigger SEM-010!
        let unmapped_zero_out = vec![json!({
            "class_uid": 2004,
            "time": 1_798_398_000_000_i64,
            "finding_info": {"uid": "a1", "title": "Test"},
            "unmapped": {"risk_score": 0, "nested": {"risk_score": 0}},
            "raw_data": "{\"risk_score\":0}"
        })];
        let rep_unmapped = lint_batch(&FeedProfile::default(), &ir_clean, &raw, &unmapped_zero_out, None);
        assert!(
            !rep_unmapped.errors.iter().any(|e| e.code == "SEM-010"),
            "unmapped.risk_score=0 must NEVER trigger SEM-010: {:?}",
            rep_unmapped.errors
        );

        // 6) P3-9: `EnumMap` mapping to 0 (in `table` or `default`) triggers SEM-010.
        let mut enum_table = BTreeMap::new();
        enum_table.insert("low".into(), json!(0));
        let ir_enum_zero = make_ir(
            vec![BranchSpec {
                name: "finding".into(),
                match_values: Vec::new(),
                match_conditions: Vec::new(),
                class_uid: 2004,
                class_name: "Detection Finding".into(),
                category_uid: 2,
                category_name: "Findings".into(),
                activity: ActivityRule::Constant {
                    activity_id: 1,
                    activity_name: "Create".into(),
                },
                time: None,
                status: None,
                severity_source: None,
                bindings: vec![FieldBinding {
                    target_path: "risk_score".into(),
                    transform: TransformOp::EnumMap {
                        input: Box::new(TransformOp::Path {
                            segments: vec!["sev".into()],
                        }),
                        table: enum_table,
                        default: json!(10),
                    },
                    omit_if_empty: true,
                }],
                explicit_profiles: Vec::new(),
            }],
            None,
        );
        let rep_enum = lint_batch(&FeedProfile::default(), &ir_enum_zero, &raw, &clean_out, None);
        assert!(
            rep_enum.errors.iter().any(|e| e.code == "SEM-010"),
            "EnumMap mapping to 0 must trigger SEM-010: {:?}",
            rep_enum.errors
        );

        // 7) P2-6: `Coalesce` binding where primary path is populated all-zero and fallback path is
        //    absent MUST be exempted from `SEM006_SILENT_NULL`.
        let ir_coalesce_zero = make_ir(
            vec![BranchSpec {
                name: "finding".into(),
                match_values: Vec::new(),
                match_conditions: Vec::new(),
                class_uid: 2004,
                class_name: "Detection Finding".into(),
                category_uid: 2,
                category_name: "Findings".into(),
                activity: ActivityRule::Constant {
                    activity_id: 1,
                    activity_name: "Create".into(),
                },
                time: None,
                status: None,
                severity_source: None,
                bindings: vec![FieldBinding {
                    target_path: "risk_score".into(),
                    transform: TransformOp::ToInt {
                        input: Box::new(TransformOp::Coalesce {
                            paths: vec![vec!["risk_score".into()], vec!["fallback_score".into()]],
                        }),
                    },
                    omit_if_empty: true,
                }],
                explicit_profiles: Vec::new(),
            }],
            None,
        );
        let rep_coalesce =
            lint_batch(&profile, &ir_coalesce_zero, &raw, &unmapped_zero_out, None);
        assert!(
            !rep_coalesce
                .errors
                .iter()
                .any(|e| e.code == "SEM006_SILENT_NULL" && e.attribute_path == "risk_score"),
            "Coalesce with populated all-zero primary + absent fallback must be exempted from SEM006_SILENT_NULL: {:?}",
            rep_coalesce.errors
        );
    }
}
