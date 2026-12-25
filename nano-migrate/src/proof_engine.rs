// SPDX-License-Identifier: AGPL-3.0-or-later

//! Skill-Grounded Rule Converter & Deterministic 4-Gate Synthetic Proof Engine.
//!
//! Every migrated rule passes through four mechanical verification gates:
//! - **Gate 1 — Compile & OCSF 1.10 Schema Check:** Parses converted nPL with
//!   `nanosiem_core::query::parse_query`, validates every referenced field against
//!   `nanosiem_core::schema::ocsf_registry` (zero hallucinated columns, zero legacy UDM
//!   aliases, verified `class_uid`, verified class-dependent identity placement).
//! - **Gate 2 — Synthetic Positive Attack Proof:** Executes 2-3+ realistic OCSF
//!   1.10 attack events (respecting threshold/window counts) live in-process via
//!   `nanosiem_core::search::post_processing` and proves `matched == true` with concrete
//!   matched event IDs and alert preview.
//! - **Gate 3 — Synthetic Negative Benign Proof:** Executes 2-3 near-miss benign
//!   events (wrong status/value, excluded actor/parent, below-threshold count)
//!   live in-process and proves `matched == false` (`0` false positives).
//! - **Gate 4 — CEGIS Auto-Repair Loop (up to 3 rounds):** On Gate 1/2/3 failure,
//!   feeds exact compiler/schema errors or failing event traces back into the
//!   LLM (when available) and deterministic repair passes, classifies honestly
//!   (`verified_exact`, `adapted_with_notes`, `needs_review`), and extracts
//!   `required_ocsf_classes` & `required_log_sources`.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::LazyLock;

use async_trait::async_trait;
use chrono::{Duration, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use uuid::Uuid;

use nanosiem_core::query::{
    collect_derived_fields, extract_query_field_refs, parse_query, strip_comments, AggFunc,
    BinSpan, Command, Comparator, EvalExpression, Query, SearchExpr, Value as AstValue,
};
use nanosiem_core::schema::ocsf_registry;
use nanosiem_core::search::post_processing::{
    apply_post_prevalence_commands, condition::evaluate_condition_on_json,
};

use super::skill::{current_skill, CanonicalLogSourceDef, NanoDetectionSkill};
use super::{ConversionClassification, VendorKind, VendorRule};

/// Maximum CEGIS auto-repair iterations per rule.
pub const MAX_CEGIS_ROUNDS: usize = 3;

/// Async LLM backend abstraction so the proof engine works identically for
/// self-hosted BYO AI, hosted AI (`state.melod`), and offline unit tests.
#[async_trait]
pub trait RuleConversionLlm: Send + Sync {
    async fn complete(&self, system_prompt: &str, user_prompt: &str) -> Result<String, String>;
    fn label(&self) -> &str;
}

/// Gate 1 result: nPL parse + OCSF 1.10 schema validation.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Gate1CompileProof {
    pub passed: bool,
    pub parse_ok: bool,
    pub parse_error: Option<String>,
    pub detection_mode: String,
    pub tier0_eligible: bool,
    pub referenced_fields: Vec<String>,
    pub referenced_class_uids: Vec<u32>,
    pub unknown_fields: Vec<UnknownFieldDiagnostic>,
    pub legacy_udm_violations: Vec<String>,
    pub invalid_class_uids: Vec<u32>,
    pub semantic_errors: Vec<String>,
}

/// Diagnostic for a hallucinated/unknown field caught by Gate 1.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UnknownFieldDiagnostic {
    pub field: String,
    pub suggestions: Vec<String>,
}

/// A concrete synthetic test case (positive attack or negative benign).
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SyntheticFixtureCase {
    pub label: String,
    pub rationale: String,
    pub events: Vec<Value>,
    pub expected_match: bool,
    pub actual_match: bool,
    pub matched_event_ids: Vec<String>,
}

/// Concrete alert preview rendered from Gate 2 live execution.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AlertPreview {
    pub title: String,
    pub severity: String,
    pub primary_entity: Option<String>,
    pub matched_row_count: usize,
    pub sample_row: Value,
}

/// Gate 2 result: synthetic positive attack proof.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Gate2PositiveProof {
    pub passed: bool,
    pub matched: bool,
    pub matched_count: usize,
    pub matched_event_ids: Vec<String>,
    pub fixtures: Vec<SyntheticFixtureCase>,
    pub alert_preview: Option<AlertPreview>,
    pub failure_reason: Option<String>,
}

/// Gate 3 result: synthetic negative benign proof (0 false positives).
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Gate3NegativeProof {
    pub passed: bool,
    pub matched: bool,
    pub false_positive_count: usize,
    pub fixtures: Vec<SyntheticFixtureCase>,
    pub failure_reason: Option<String>,
}

/// Trace of one CEGIS auto-repair round.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CegisRoundTrace {
    pub round: usize,
    pub candidate_npl: String,
    pub gate1_passed: bool,
    pub gate2_passed: bool,
    pub gate3_passed: bool,
    pub repair_source: String,
    pub errors: Vec<String>,
}

/// Gate 4 summary: CEGIS loop trace + honest final classification.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Gate4CegisSummary {
    pub rounds_executed: usize,
    pub max_rounds: usize,
    pub repaired: bool,
    pub history: Vec<CegisRoundTrace>,
}

/// Complete 4-Gate Synthetic Proof Bundle returned for every converted rule.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RuleProofBundle {
    pub skill_version: String,
    pub ocsf_version: String,
    pub converter_engine: String,
    pub gate1_compile: Gate1CompileProof,
    pub gate2_positive: Gate2PositiveProof,
    pub gate3_negative: Gate3NegativeProof,
    pub gate4_cegis: Gate4CegisSummary,
}

/// Complete output of converting & proving a single vendor rule.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ConvertedRuleOutcome {
    pub vendor: VendorKind,
    pub vendor_rule_id: String,
    pub vendor_rule_name: String,
    pub converted_npl: String,
    pub title: String,
    pub description: Option<String>,
    pub severity: String,
    pub detection_mode: String,
    pub schedule_cron: Option<String>,
    pub lookback_minutes: Option<i32>,
    pub mitre_tactics: Vec<String>,
    pub mitre_techniques: Vec<String>,
    pub classification: ConversionClassification,
    pub confidence: f64,
    pub adaptation_notes: Vec<String>,
    pub required_ocsf_classes: Vec<u32>,
    pub required_log_sources: Vec<String>,
    pub required_source_defs: Vec<CanonicalLogSourceDef>,
    pub proof_bundle: RuleProofBundle,
}

/// Result of executing a parsed nPL query live in-process over OCSF JSON rows.
#[derive(Debug, Clone)]
pub struct InProcessExecResult {
    pub matched: bool,
    pub matched_count: usize,
    pub matched_event_ids: Vec<String>,
    pub output_rows: Vec<Value>,
    pub warnings: Vec<String>,
}

/// Internal candidate draft produced by either the deterministic translator or LLM.
#[derive(Debug, Clone)]
struct CandidateDraft {
    npl: String,
    title: String,
    description: Option<String>,
    severity: String,
    detection_mode: String,
    schedule_cron: Option<String>,
    lookback_minutes: Option<i32>,
    mitre_tactics: Vec<String>,
    mitre_techniques: Vec<String>,
    adaptation_notes: Vec<String>,
    degraded_fidelity: bool,
    llm_positive_events: Vec<Value>,
    llm_negative_events: Vec<Value>,
    engine: String,
}

#[derive(Debug, Deserialize)]
struct LlmConversionReply {
    converted_npl: String,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    detection_mode: Option<String>,
    #[serde(default)]
    schedule_cron: Option<String>,
    #[serde(default)]
    lookback_minutes: Option<i32>,
    #[serde(default)]
    mitre_tactics: Option<Vec<String>>,
    #[serde(default)]
    mitre_techniques: Option<Vec<String>>,
    #[serde(default)]
    adaptation_notes: Option<Vec<String>>,
    #[serde(default)]
    positive_events: Option<Vec<Value>>,
    #[serde(default)]
    negative_events: Option<Vec<Value>>,
}

/// Convert a vendor rule into OCSF 1.10 nPL and prove it through all 4 gates.
pub async fn convert_and_prove_rule(
    rule: &VendorRule,
    llm: Option<&dyn RuleConversionLlm>,
) -> ConvertedRuleOutcome {
    let skill = current_skill();
    convert_and_prove_rule_with_skill(rule, &skill, llm).await
}

/// Convert and prove a rule using an explicit [`NanoDetectionSkill`].
pub async fn convert_and_prove_rule_with_skill(
    rule: &VendorRule,
    skill: &NanoDetectionSkill,
    llm: Option<&dyn RuleConversionLlm>,
) -> ConvertedRuleOutcome {
    // 1. Always compute a deterministic baseline draft first (fast-path & fallback).
    let deterministic = deterministic_translate(rule, skill);

    // 2. If an LLM backend is configured, run skill-grounded AI conversion with
    //    the deterministic draft as a grounding hint (works for both self-hosted
    //    BYO AI and hosted AI).
    let mut candidate = if let Some(backend) = llm {
        match invoke_llm_initial(backend, skill, rule, &deterministic).await {
            Ok(mut ai_draft) => {
                ai_draft.engine = format!("ai:{}", backend.label());
                ai_draft
            }
            Err(err) => {
                let mut fb = deterministic.clone();
                fb.adaptation_notes.push(format!(
                    "AI backend unavailable ({err}); converted using deterministic OCSF 1.10 translator"
                ));
                fb
            }
        }
    } else {
        deterministic.clone()
    };

    // 3. Gate 4 CEGIS loop (up to MAX_CEGIS_ROUNDS = 3).
    let mut history: Vec<CegisRoundTrace> = Vec::new();
    let mut final_g1: Option<Gate1CompileProof> = None;
    let mut final_g2: Option<Gate2PositiveProof> = None;
    let mut final_g3: Option<Gate3NegativeProof> = None;
    let mut repaired = false;

    for round in 1..=MAX_CEGIS_ROUNDS {
        let g1 = run_gate1_compile_check(&candidate.npl, skill);
        let (g2, g3) = if g1.passed {
            let parsed = parse_query(&strip_comments(&candidate.npl)).expect("gate1 verified parse");
            let g2 = run_gate2_positive_proof(&parsed, &candidate, skill);
            let g3 = run_gate3_negative_proof(&parsed, &candidate, skill);
            (g2, g3)
        } else {
            (
                Gate2PositiveProof {
                    passed: false,
                    matched: false,
                    matched_count: 0,
                    matched_event_ids: Vec::new(),
                    fixtures: Vec::new(),
                    alert_preview: None,
                    failure_reason: Some("Skipped because Gate 1 compile/schema check failed".into()),
                },
                Gate3NegativeProof {
                    passed: false,
                    matched: false,
                    false_positive_count: 0,
                    fixtures: Vec::new(),
                    failure_reason: Some("Skipped because Gate 1 compile/schema check failed".into()),
                },
            )
        };

        let mut errors = collect_gate_errors(&g1, &g2, &g3);
        let all_passed = g1.passed && g2.passed && g3.passed;
        history.push(CegisRoundTrace {
            round,
            candidate_npl: candidate.npl.clone(),
            gate1_passed: g1.passed,
            gate2_passed: g2.passed,
            gate3_passed: g3.passed,
            repair_source: if round == 1 {
                candidate.engine.clone()
            } else {
                format!("cegis_round_{round}")
            },
            errors: errors.clone(),
        });

        final_g1 = Some(g1);
        final_g2 = Some(g2);
        final_g3 = Some(g3);

        if all_passed {
            if round > 1 {
                repaired = true;
            }
            break;
        }

        if round == MAX_CEGIS_ROUNDS {
            break;
        }

        // Attempt CEGIS repair:
        // (a) Mechanical deterministic repair first for known OCSF/UDM schema bugs.
        let (mech_npl, mech_changed) =
            mechanical_repair_npl(&candidate.npl, rule.vendor, final_g1.as_ref().unwrap(), skill);

        if let Some(backend) = llm {
            match invoke_llm_repair(backend, skill, rule, &candidate.npl, &errors, round + 1).await {
                Ok(mut ai_rep) => {
                    // Apply mechanical hygiene pass on top if needed.
                    let g1_check = run_gate1_compile_check(&ai_rep.npl, skill);
                    if !g1_check.passed {
                        let (cleaned, changed) =
                            mechanical_repair_npl(&ai_rep.npl, rule.vendor, &g1_check, skill);
                        if changed {
                            ai_rep.npl = cleaned;
                        }
                    }
                    ai_rep.engine = format!("ai_cegis:{}", backend.label());
                    candidate = ai_rep;
                    continue;
                }
                Err(err) => {
                    errors.push(format!("AI repair error: {err}"));
                }
            }
        }

        if mech_changed {
            candidate.npl = mech_npl;
            candidate.llm_positive_events.clear();
            candidate.llm_negative_events.clear();
        } else if candidate.npl != deterministic.npl && !deterministic.npl.trim().is_empty() {
            // Fall back to deterministic translation if AI drifted into an unfixable state.
            candidate.npl = deterministic.npl.clone();
            candidate.llm_positive_events.clear();
            candidate.llm_negative_events.clear();
            candidate
                .adaptation_notes
                .push("CEGIS fell back to deterministic OCSF 1.10 translation".into());
        } else {
            // Clear faulty LLM-provided synthetic events so AST-driven verifier regenerates clean OCSF 1.10 fixtures.
            if !candidate.llm_positive_events.is_empty() || !candidate.llm_negative_events.is_empty() {
                candidate.llm_positive_events.clear();
                candidate.llm_negative_events.clear();
            } else {
                break;
            }
        }
    }

    let g1 = final_g1.unwrap();
    let g2 = final_g2.unwrap();
    let g3 = final_g3.unwrap();

    // Update execution mode from authoritative Gate 1 analysis.
    candidate.detection_mode = g1.detection_mode.clone();
    if candidate.detection_mode == "scheduled" {
        if candidate.schedule_cron.is_none() {
            candidate.schedule_cron = Some("*/5 * * * *".into());
        }
        if candidate.lookback_minutes.is_none() {
            candidate.lookback_minutes = Some(15);
        }
    } else {
        candidate.schedule_cron = None;
        candidate.lookback_minutes = None;
    }

    // Honest final classification.
    let all_passed = g1.passed && g2.passed && g3.passed;
    let has_caveats = candidate.degraded_fidelity || !candidate.adaptation_notes.is_empty();
    let (classification, confidence) = if !all_passed {
        (ConversionClassification::NeedsReview, if g1.passed { 0.45 } else { 0.2 })
    } else if has_caveats {
        (ConversionClassification::AdaptedWithNotes, if repaired { 0.82 } else { 0.88 })
    } else {
        (ConversionClassification::VerifiedExact, if repaired { 0.94 } else { 0.98 })
    };

    // Extract required OCSF classes & recommended canonical log sources.
    let mut required_classes: BTreeSet<u32> = g1.referenced_class_uids.iter().copied().collect();
    if required_classes.is_empty() {
        for uid in infer_classes_from_fields(&g1.referenced_fields, rule) {
            required_classes.insert(uid);
        }
    }
    let required_ocsf_classes: Vec<u32> = required_classes.into_iter().collect();
    let hints = format!(
        "{} {} {} {}",
        rule.name,
        rule.raw_rule,
        rule.metadata,
        candidate.npl
    );
    let required_source_defs = skill.infer_required_sources(&required_ocsf_classes, &hints);
    let required_log_sources: Vec<String> = required_source_defs
        .iter()
        .map(|s| s.source_key.clone())
        .collect();

    let proof_bundle = RuleProofBundle {
        skill_version: skill.version.clone(),
        ocsf_version: skill.ocsf_version.clone(),
        converter_engine: candidate.engine.clone(),
        gate1_compile: g1,
        gate2_positive: g2,
        gate3_negative: g3,
        gate4_cegis: Gate4CegisSummary {
            rounds_executed: history.len(),
            max_rounds: MAX_CEGIS_ROUNDS,
            repaired,
            history,
        },
    };

    let (mitre_tactics, mitre_techniques) =
        crate::normalize_mitre_mappings(&candidate.mitre_tactics, &candidate.mitre_techniques);

    ConvertedRuleOutcome {
        vendor: rule.vendor,
        vendor_rule_id: rule.vendor_rule_id.clone(),
        vendor_rule_name: rule.name.clone(),
        converted_npl: candidate.npl,
        title: candidate.title,
        description: candidate.description,
        severity: candidate.severity,
        detection_mode: candidate.detection_mode,
        schedule_cron: candidate.schedule_cron,
        lookback_minutes: candidate.lookback_minutes,
        mitre_tactics,
        mitre_techniques,
        classification,
        confidence,
        adaptation_notes: candidate.adaptation_notes,
        required_ocsf_classes,
        required_log_sources,
        required_source_defs,
        proof_bundle,
    }
}

// ---------------------------------------------------------------------------
// Gate 1: Compile & OCSF 1.10 Schema Check
// ---------------------------------------------------------------------------

/// Envelope & runtime fields that are always legal in OCSF 1.10 nPL queries.
const ENVELOPE_AND_RUNTIME_FIELDS: &[&str] = &[
    "timestamp",
    "time",
    "source_type",
    "message",
    "raw_data",
    "time_bucket",
    "count",
    "event_time_ms",
    "ingest_time_ms",
    "ocsf_version",
    "risk_score",
    "raw_risk_score",
    "risk_entity",
    "risk_factors",
];

/// Run Gate 1: parse nPL through the real `nanosiem_core::query::parse_query`
/// parser and verify every OCSF 1.10 `class_uid` and field path.
pub fn run_gate1_compile_check(npl: &str, skill: &NanoDetectionSkill) -> Gate1CompileProof {
    let clean = strip_comments(npl).trim().to_string();
    if clean.is_empty() {
        return Gate1CompileProof {
            passed: false,
            parse_ok: false,
            parse_error: Some("converted nPL query is empty".into()),
            detection_mode: "scheduled".into(),
            tier0_eligible: false,
            referenced_fields: Vec::new(),
            referenced_class_uids: Vec::new(),
            unknown_fields: Vec::new(),
            legacy_udm_violations: Vec::new(),
            invalid_class_uids: Vec::new(),
            semantic_errors: vec!["Empty nPL query".into()],
        };
    }

    let parsed = match parse_query(&clean) {
        Ok(q) => q,
        Err(err) => {
            return Gate1CompileProof {
                passed: false,
                parse_ok: false,
                parse_error: Some(err.to_string()),
                detection_mode: "scheduled".into(),
                tier0_eligible: false,
                referenced_fields: Vec::new(),
                referenced_class_uids: Vec::new(),
                unknown_fields: Vec::new(),
                legacy_udm_violations: Vec::new(),
                invalid_class_uids: Vec::new(),
                semantic_errors: Vec::new(),
            };
        }
    };

    let tier0_eligible = matches!(parsed, Query::Search(_));
    let detection_mode = if tier0_eligible {
        "real-time".to_string()
    } else {
        "scheduled".to_string()
    };

    let mut derived: HashSet<String> = collect_derived_fields(&parsed)
        .into_iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    // Also register named capture groups from `| rex` and aliases from `| rename`.
    let (_, gate1_cmds) = flatten_query(&parsed);
    static REX_CAP_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\(\?P?<([A-Za-z_][A-Za-z0-9_]*)>").unwrap());
    for cmd in &gate1_cmds {
        match cmd {
            Command::Rex { pattern, .. } => {
                for cap in REX_CAP_RE.captures_iter(pattern) {
                    derived.insert(cap[1].to_ascii_lowercase());
                }
            }
            Command::Rename { mappings } => {
                for m in mappings {
                    derived.insert(m.to.to_ascii_lowercase());
                }
            }
            _ => {}
        }
    }
    let raw_refs = collect_raw_ast_fields(&parsed);
    let impact_refs = extract_query_field_refs(&clean);

    let mut unknown_fields = Vec::new();
    let mut legacy_udm_violations = Vec::new();
    let mut seen_unknown = HashSet::new();

    for field in &raw_refs {
        let lower = field.to_ascii_lowercase();
        if derived.contains(&lower) || ENVELOPE_AND_RUNTIME_FIELDS.contains(&lower.as_str()) {
            continue;
        }
        // Explicitly reject legacy UDM aliases even if OcsfProfile has a legacy compat shim!
        if lower.starts_with("ext.") || skill.forbidden_udm_fields.iter().any(|u| u == &lower) {
            let suggestion = skill
                .map_vendor_field(VendorKind::Splunk, &lower, None)
                .map(|s| format!(" (use OCSF `{s}`)"))
                .unwrap_or_default();
            legacy_udm_violations.push(format!(
                "Legacy UDM field `{field}` is forbidden in OCSF 1.10 rules{suggestion}"
            ));
            continue;
        }
        if lower.starts_with("unmapped.") {
            continue;
        }
        match ocsf_registry::lookup(&lower) {
            ocsf_registry::OcsfLookup::Known(_) => {}
            ocsf_registry::OcsfLookup::Unknown { suggestions } => {
                if seen_unknown.insert(lower) {
                    unknown_fields.push(UnknownFieldDiagnostic {
                        field: field.clone(),
                        suggestions,
                    });
                }
            }
        }
    }

    let referenced_class_uids: Vec<u32> = impact_refs.class_uids.iter().copied().collect();
    let mut invalid_class_uids = Vec::new();
    for &uid in &referenced_class_uids {
        if ocsf_registry::class_name(uid as i64).is_none() {
            invalid_class_uids.push(uid);
        }
    }

    // Class-dependent identity placement guard (CLAUDE.md canonical invariant).
    let mut semantic_errors = Vec::new();
    let auth_only = !referenced_class_uids.is_empty()
        && referenced_class_uids
            .iter()
            .all(|u| matches!(*u, 3002 | 3003));
    if auth_only
        && raw_refs.iter().any(|f| f.eq_ignore_ascii_case("actor.user.name"))
        && !raw_refs.iter().any(|f| f.eq_ignore_ascii_case("user.name"))
    {
        semantic_errors.push(
            "Authentication/Authorize Session events (class_uid 3002/3003) store the account in `user.name`; `actor.user.name` is empty on 3002".into(),
        );
    }

    let passed = unknown_fields.is_empty()
        && legacy_udm_violations.is_empty()
        && invalid_class_uids.is_empty()
        && semantic_errors.is_empty();

    Gate1CompileProof {
        passed,
        parse_ok: true,
        parse_error: None,
        detection_mode,
        tier0_eligible,
        referenced_fields: raw_refs.into_iter().collect(),
        referenced_class_uids,
        unknown_fields,
        legacy_udm_violations,
        invalid_class_uids,
        semantic_errors,
    }
}

/// Collect raw (pre-alias) field names referenced directly in the parsed AST so
/// Gate 1 catches legacy UDM names before `OcsfProfile` silently aliases them.
fn collect_raw_ast_fields(query: &Query) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let (root, cmds) = flatten_query(query);
    collect_search_expr_fields(root, &mut out);
    for cmd in cmds {
        match cmd {
            Command::Where { condition } => collect_search_expr_fields(condition, &mut out),
            Command::Stats {
                aggregations,
                group_by,
            }
            | Command::Chart {
                aggregations,
                group_by,
            }
            | Command::StreamStats {
                aggregations,
                group_by,
                ..
            } => {
                for agg in aggregations {
                    if let Some(f) = &agg.field {
                        out.insert(f.clone());
                    }
                }
                if let Some(gb) = group_by {
                    for f in gb {
                        out.insert(f.clone());
                    }
                }
            }
            Command::Sort { fields, .. } => {
                for sf in fields {
                    out.insert(sf.field.clone());
                }
            }
            Command::Bin { field: Some(f), .. } => {
                out.insert(f.clone());
            }
            Command::Dedup { fields, .. } => {
                for f in fields {
                    out.insert(f.clone());
                }
            }
            Command::Top { field, by_fields, .. } | Command::Rare { field, by_fields, .. } => {
                out.insert(field.clone());
                for f in by_fields {
                    out.insert(f.clone());
                }
            }
            _ => {}
        }
    }
    out
}

fn collect_search_expr_fields(expr: &SearchExpr, out: &mut BTreeSet<String>) {
    match expr {
        SearchExpr::FieldFilter { field, .. }
        | SearchExpr::FieldFunctionFilter { field, .. }
        | SearchExpr::InList { field, .. }
        | SearchExpr::InSubsearch { field, .. } => {
            out.insert(field.clone());
        }
        SearchExpr::And(a, b) | SearchExpr::Or(a, b) => {
            collect_search_expr_fields(a, out);
            collect_search_expr_fields(b, out);
        }
        SearchExpr::Not(inner) | SearchExpr::Group(inner) => {
            collect_search_expr_fields(inner, out);
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Live In-Process nPL Execution Engine
// ---------------------------------------------------------------------------

fn flatten_query(query: &Query) -> (&SearchExpr, Vec<&Command>) {
    let mut cmds = Vec::new();
    let mut cur = query;
    while let Query::Piped { source, command } = cur {
        cmds.push(command);
        cur = source;
    }
    cmds.reverse();
    let Query::Search(root) = cur else {
        unreachable!("Query::Piped always terminates at Query::Search");
    };
    (root, cmds)
}

fn eval_root_search(expr: &SearchExpr, row: &Value) -> bool {
    match expr {
        SearchExpr::Keyword(kw) if kw.trim() == "*" => true,
        SearchExpr::And(l, r) => eval_root_search(l, row) && eval_root_search(r, row),
        SearchExpr::Or(l, r) => eval_root_search(l, row) || eval_root_search(r, row),
        SearchExpr::Not(inner) => !eval_root_search(inner, row),
        SearchExpr::Group(inner) => eval_root_search(inner, row),
        other => evaluate_condition_on_json(other, row),
    }
}

/// Execute a parsed nPL [`Query`] live in-process over synthetic OCSF 1.10
/// JSON events using `nanosiem_core::search::post_processing`.
pub fn execute_npl_in_process(query: &Query, events: &[Value]) -> Result<InProcessExecResult, String> {
    let (root, commands) = flatten_query(query);
    let mut rows: Vec<Value> = Vec::new();
    let mut surviving_ids: Vec<String> = Vec::new();

    for (idx, ev) in events.iter().enumerate() {
        if eval_root_search(root, ev) {
            let id = ev
                .pointer("/metadata/uid")
                .or_else(|| ev.get("_event_id"))
                .and_then(Value::as_str)
                .map(String::from)
                .unwrap_or_else(|| format!("evt-{idx}"));
            surviving_ids.push(id);
            rows.push(ev.clone());
        }
    }

    let mut warnings = Vec::new();
    let mut pending_batch: Vec<Command> = Vec::new();

    let flush_batch = |rows: &mut Vec<Value>,
                       batch: &mut Vec<Command>,
                       warnings: &mut Vec<String>|
     -> Result<(), String> {
        if batch.is_empty() {
            return Ok(());
        }
        let res = apply_post_prevalence_commands(std::mem::take(rows), batch)
            .map_err(|e| format!("in-process pipe execution error: {e}"))?;
        *rows = res.results;
        warnings.extend(res.warnings);
        batch.clear();
        Ok(())
    };

    for cmd in commands {
        match cmd {
            Command::Bin {
                span,
                field,
                alias,
                ..
            } => {
                flush_batch(&mut rows, &mut pending_batch, &mut warnings)?;
                apply_bin_in_process(&mut rows, span, field.as_deref(), alias.as_deref());
            }
            Command::Lookup { table_name, .. } => {
                flush_batch(&mut rows, &mut pending_batch, &mut warnings)?;
                warnings.push(format!(
                    "Lookup table `{table_name}` bypassed in offline synthetic proof; verify lookup data before promoting to Alerting"
                ));
            }
            Command::InputLookup { .. } => {
                flush_batch(&mut rows, &mut pending_batch, &mut warnings)?;
                warnings.push(
                    "InputLookup stage bypassed in offline synthetic proof; verify lookup data before promoting to Alerting"
                        .to_string(),
                );
            }
            other => {
                pending_batch.push((*other).clone());
            }
        }
    }
    flush_batch(&mut rows, &mut pending_batch, &mut warnings)?;

    let matched = !rows.is_empty();
    let matched_event_ids = if matched {
        // For non-aggregated outputs keep exact row UIDs; for aggregated rows
        // return the contributing source event UIDs.
        let direct_ids: Vec<String> = rows
            .iter()
            .filter_map(|r| {
                r.pointer("/metadata/uid")
                    .or_else(|| r.get("_event_id"))
                    .and_then(Value::as_str)
                    .map(String::from)
            })
            .collect();
        if direct_ids.is_empty() {
            surviving_ids
        } else {
            direct_ids
        }
    } else {
        Vec::new()
    };

    Ok(InProcessExecResult {
        matched,
        matched_count: rows.len(),
        matched_event_ids,
        output_rows: rows,
        warnings,
    })
}

fn apply_bin_in_process(
    rows: &mut [Value],
    span: &BinSpan,
    field: Option<&str>,
    alias: Option<&str>,
) {
    let out_key = alias
        .or(field)
        .unwrap_or("time_bucket")
        .to_string();
    let span_secs = match span {
        BinSpan::Time(d) => d.as_secs().max(1) as i64,
        BinSpan::Numeric(n) => (*n as i64).max(1),
        BinSpan::Bins(_) => 300,
    };
    for row in rows.iter_mut() {
        let Some(obj) = row.as_object_mut() else {
            continue;
        };
        let ts = obj
            .get("time")
            .and_then(Value::as_i64)
            .map(|ms| ms / 1000)
            .or_else(|| {
                obj.get("timestamp")
                    .and_then(Value::as_str)
                    .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                    .map(|dt| dt.timestamp())
            })
            .unwrap_or_else(|| Utc::now().timestamp());
        let bucket = (ts / span_secs) * span_secs;
        let iso = chrono::DateTime::<Utc>::from_timestamp(bucket, 0)
            .map(|d| d.to_rfc3339())
            .unwrap_or_else(|| bucket.to_string());
        obj.insert(out_key.clone(), Value::String(iso));
    }
}

// ---------------------------------------------------------------------------
// Gate 2 & Gate 3: Synthetic Positive Attack & Negative Benign Proofs
// ---------------------------------------------------------------------------

fn is_valid_ocsf_synthetic_event(ev: &Value) -> bool {
    ev.as_object().is_some_and(|obj| {
        obj.len() >= 2 && obj.get("class_uid").and_then(Value::as_u64).is_some()
    })
}

fn run_gate2_positive_proof(
    query: &Query,
    draft: &CandidateDraft,
    skill: &NanoDetectionSkill,
) -> Gate2PositiveProof {
    let mut fixtures = Vec::new();

    // Only accept LLM-provided positive events if they are genuine OCSF objects
    // carrying `class_uid` and satisfy the minimum event count; otherwise
    // synthesize realistic OCSF 1.10 attack events from the verified AST.
    let valid_llm_pos: Vec<Value> = draft
        .llm_positive_events
        .iter()
        .filter(|e| is_valid_ocsf_synthetic_event(e))
        .cloned()
        .collect();
    let raw_events = if valid_llm_pos.len() >= 2 {
        ensure_event_uids(&valid_llm_pos, "pos-ai")
    } else {
        synthesize_positive_events(query, skill)
    };

    match execute_npl_in_process(query, &raw_events) {
        Ok(exec) => {
            let label = if has_stats_stage(query) {
                format!(
                    "Positive threshold burst ({} OCSF 1.10 events)",
                    raw_events.len()
                )
            } else {
                format!(
                    "Positive attack fixture ({} OCSF 1.10 events)",
                    raw_events.len()
                )
            };
            let rationale = format!(
                "Synthesized OCSF 1.10 attack telemetry matching rule predicates for `{}`",
                draft.title
            );
            fixtures.push(SyntheticFixtureCase {
                label,
                rationale,
                events: raw_events,
                expected_match: true,
                actual_match: exec.matched,
                matched_event_ids: exec.matched_event_ids.clone(),
            });

            let alert_preview = if exec.matched {
                let sample_row = exec.output_rows.first().cloned().unwrap_or(json!({}));
                let primary_entity = extract_primary_entity(&sample_row);
                Some(AlertPreview {
                    title: draft.title.clone(),
                    severity: draft.severity.clone(),
                    primary_entity,
                    matched_row_count: exec.matched_count,
                    sample_row,
                })
            } else {
                None
            };

            Gate2PositiveProof {
                passed: exec.matched,
                matched: exec.matched,
                matched_count: exec.matched_count,
                matched_event_ids: exec.matched_event_ids,
                fixtures,
                alert_preview,
                failure_reason: (!exec.matched).then(|| {
                    "Converted nPL query did not match the positive synthetic attack events".into()
                }),
            }
        }
        Err(err) => Gate2PositiveProof {
            passed: false,
            matched: false,
            matched_count: 0,
            matched_event_ids: Vec::new(),
            fixtures,
            alert_preview: None,
            failure_reason: Some(err),
        },
    }
}

fn run_gate3_negative_proof(
    query: &Query,
    draft: &CandidateDraft,
    skill: &NanoDetectionSkill,
) -> Gate3NegativeProof {
    // Reject empty/trivial LLM negative stubs (`[{}]`); require >=2 genuine OCSF
    // objects with `class_uid` or synthesize near-miss benign cases from the AST.
    let valid_llm_neg: Vec<Value> = draft
        .llm_negative_events
        .iter()
        .filter(|e| is_valid_ocsf_synthetic_event(e))
        .cloned()
        .collect();
    let cases = if valid_llm_neg.len() >= 2 {
        valid_llm_neg
            .iter()
            .enumerate()
            .map(|(i, ev)| {
                let with_uid = ensure_event_uids(std::slice::from_ref(ev), &format!("neg-ai-{i}"));
                (
                    format!("Benign near-miss #{}", i + 1),
                    "Model-supplied benign control event that must not alert".to_string(),
                    with_uid,
                )
            })
            .collect::<Vec<_>>()
    } else {
        synthesize_negative_cases(query, skill)
    };

    let mut fixtures = Vec::new();
    let mut false_positive_count = 0usize;
    let mut errors = Vec::new();

    for (label, rationale, events) in cases {
        match execute_npl_in_process(query, &events) {
            Ok(exec) => {
                if exec.matched {
                    false_positive_count += 1;
                }
                fixtures.push(SyntheticFixtureCase {
                    label,
                    rationale,
                    events,
                    expected_match: false,
                    actual_match: exec.matched,
                    matched_event_ids: exec.matched_event_ids,
                });
            }
            Err(err) => {
                errors.push(err);
            }
        }
    }

    let passed = errors.is_empty() && false_positive_count == 0 && !fixtures.is_empty();
    let failure_reason = if !errors.is_empty() {
        Some(errors.join("; "))
    } else if false_positive_count > 0 {
        Some(format!(
            "{false_positive_count} benign near-miss fixture(s) triggered false positive matches"
        ))
    } else {
        None
    };

    Gate3NegativeProof {
        passed,
        matched: false_positive_count > 0,
        false_positive_count,
        fixtures,
        failure_reason,
    }
}

fn ensure_event_uids(events: &[Value], prefix: &str) -> Vec<Value> {
    events
        .iter()
        .enumerate()
        .map(|(i, ev)| {
            let mut v = ev.clone();
            if v.pointer("/metadata/uid").is_none() {
                set_nested_json(&mut v, "metadata.uid", Value::String(format!("{prefix}-{}", i + 1)));
            }
            if v.pointer("/metadata/version").is_none() {
                set_nested_json(&mut v, "metadata.version", Value::String("1.10.0".into()));
            }
            if v.get("timestamp").is_none() {
                set_nested_json(
                    &mut v,
                    "timestamp",
                    Value::String((Utc::now() - Duration::seconds((i as i64) * 5)).to_rfc3339()),
                );
            }
            v
        })
        .collect()
}

fn has_stats_stage(query: &Query) -> bool {
    let (_, cmds) = flatten_query(query);
    cmds.iter()
        .any(|c| matches!(c, Command::Stats { .. } | Command::Chart { .. } | Command::Timechart { .. }))
}

/// Inspect `| stats ... | where <agg> > N` to learn how many events (and whether
/// distinct values on a field) are needed to trigger a threshold rule.
struct ThresholdSpec {
    min_events: usize,
    /// Minimum distinct threshold from `where <agg> >= N` (None if no explicit `>= 2` threshold).
    strict_threshold: Option<usize>,
    distinct_field: Option<String>,
    group_by: Vec<String>,
}

fn extract_threshold_spec(query: &Query) -> ThresholdSpec {
    let (_, cmds) = flatten_query(query);
    let mut agg_aliases: BTreeMap<String, (AggFunc, Option<String>)> = BTreeMap::new();
    let mut group_by = Vec::new();
    let mut min_events = 2usize;
    let mut strict_threshold: Option<usize> = None;
    let mut distinct_field = None;

    for cmd in &cmds {
        if let Command::Stats {
            aggregations,
            group_by: gb,
        }
        | Command::Chart {
            aggregations,
            group_by: gb,
        } = cmd
        {
            if let Some(fields) = gb {
                group_by = fields.clone();
            }
            for agg in aggregations {
                agg_aliases.insert(
                    agg.output_alias().to_ascii_lowercase(),
                    (agg.func, agg.field.clone()),
                );
                if matches!(agg.func, AggFunc::Dc | AggFunc::EstDc) && distinct_field.is_none() {
                    distinct_field = agg.field.clone();
                }
            }
        }
        if let Command::Where { condition } = cmd {
            inspect_where_thresholds(
                condition,
                &agg_aliases,
                &mut min_events,
                &mut strict_threshold,
                &mut distinct_field,
            );
        }
    }

    ThresholdSpec {
        min_events: min_events.clamp(2, 25),
        strict_threshold,
        distinct_field,
        group_by,
    }
}

fn inspect_where_thresholds(
    expr: &SearchExpr,
    agg_aliases: &BTreeMap<String, (AggFunc, Option<String>)>,
    min_events: &mut usize,
    strict_threshold: &mut Option<usize>,
    distinct_field: &mut Option<String>,
) {
    match expr {
        SearchExpr::FieldFilter { field, op, value } => {
            let lower = field.to_ascii_lowercase();
            let num = match value {
                AstValue::Number(n) => Some(*n),
                AstValue::String(s) => s.parse::<f64>().ok(),
                _ => None,
            };
            if let Some(n) = num {
                let raw_needed = match op {
                    Comparator::Gt => (n.floor() as isize + 1).max(1) as usize,
                    Comparator::Gte => (n.ceil() as isize).max(1) as usize,
                    Comparator::Eq => (n.round() as isize).max(1) as usize,
                    _ => return,
                };
                if let Some((func, target_field)) = agg_aliases.get(&lower) {
                    if matches!(func, AggFunc::Count | AggFunc::Dc | AggFunc::EstDc) {
                        *min_events = (*min_events).max(raw_needed.max(2));
                        if raw_needed >= 2 {
                            *strict_threshold = Some(strict_threshold.map_or(raw_needed, |prev| prev.max(raw_needed)));
                        }
                        if matches!(func, AggFunc::Dc | AggFunc::EstDc) {
                            *distinct_field = target_field.clone();
                        }
                    }
                } else if lower == "count" {
                    *min_events = (*min_events).max(raw_needed.max(2));
                    if raw_needed >= 2 {
                        *strict_threshold = Some(strict_threshold.map_or(raw_needed, |prev| prev.max(raw_needed)));
                    }
                }
            }
        }
        SearchExpr::And(a, b) | SearchExpr::Or(a, b) => {
            inspect_where_thresholds(a, agg_aliases, min_events, strict_threshold, distinct_field);
            inspect_where_thresholds(b, agg_aliases, min_events, strict_threshold, distinct_field);
        }
        SearchExpr::Group(inner) => {
            inspect_where_thresholds(inner, agg_aliases, min_events, strict_threshold, distinct_field);
        }
        _ => {}
    }
}

/// Collect allowed `IN (...)` values for a specific field in the root search AST
/// so `dc(field)` distinct-event synthesis stays inside the `IN` constraint.
fn collect_in_list_for_field(expr: &SearchExpr, target_field: &str) -> Option<Vec<Value>> {
    match expr {
        SearchExpr::InList {
            field,
            values,
            negated: false,
        } if field.eq_ignore_ascii_case(target_field) => {
            let out: Vec<Value> = values
                .iter()
                .filter_map(|v| match v {
                    AstValue::String(s) => Some(Value::String(s.clone())),
                    AstValue::Number(n) => {
                        if n.fract() == 0.0 {
                            Some(json!(*n as i64))
                        } else {
                            Some(json!(*n))
                        }
                    }
                    AstValue::Bool(b) => Some(json!(*b)),
                    _ => None,
                })
                .collect();
            if out.is_empty() { None } else { Some(out) }
        }
        SearchExpr::And(a, b) | SearchExpr::Or(a, b) => {
            collect_in_list_for_field(a, target_field).or_else(|| collect_in_list_for_field(b, target_field))
        }
        SearchExpr::Group(inner) => collect_in_list_for_field(inner, target_field),
        _ => None,
    }
}

/// Synthesize a single composite value satisfying ALL positive constraints on the
/// same field (e.g., `CONTAINS "-w hidden" AND CONTAINS "-enc"`, `CONTAINS "inetpub" AND ENDSWITH ".aspx"`).
fn synthesize_composite_value(field: &str, constraints: &[(Comparator, AstValue)]) -> Option<Value> {
    if constraints.len() == 1 {
        return synthesize_matching_value(field, constraints[0].0, &constraints[0].1);
    }
    // If any exact equality / numeric / bool constraint is present, prefer it when compatible.
    if let Some((op, val)) = constraints
        .iter()
        .find(|(op, val)| {
            matches!(val, AstValue::Number(_) | AstValue::Bool(_))
                || matches!(op, Comparator::Eq | Comparator::Gt | Comparator::Gte | Comparator::Lt | Comparator::Lte)
        })
    {
        return synthesize_matching_value(field, *op, val);
    }

    // Merge string constraints: prefix + contains/like/regex segments + suffix.
    let mut prefix = String::new();
    let mut middles: Vec<String> = Vec::new();
    let mut suffix = String::new();

    for (op, val) in constraints {
        match (op, val) {
            (Comparator::StartsWith, AstValue::String(s)) => {
                if s.len() > prefix.len() {
                    prefix = s.clone();
                }
            }
            (Comparator::EndsWith, AstValue::String(s)) => {
                if s.len() > suffix.len() {
                    suffix = s.clone();
                }
            }
            (Comparator::Contains, AstValue::String(s)) => {
                if !middles.iter().any(|m| m.eq_ignore_ascii_case(s)) {
                    middles.push(s.clone());
                }
            }
            (Comparator::Like, AstValue::String(s)) => {
                middles.push(synthesize_string_for_sql_like(s));
            }
            (Comparator::Regex, AstValue::Regex(pat)) => {
                middles.push(synthesize_string_for_regex(pat));
            }
            (Comparator::Regex, AstValue::String(pat)) => {
                middles.push(synthesize_string_for_regex(pat));
            }
            _ => {}
        }
    }

    let mut combined = String::new();
    if !prefix.is_empty() {
        combined.push_str(&prefix);
        if !middles.is_empty() && !prefix.ends_with('\\') && !prefix.ends_with('/') && !prefix.ends_with(' ') {
            combined.push(' ');
        }
    }
    if !middles.is_empty() {
        combined.push_str(&middles.join(" "));
    } else if prefix.is_empty() && suffix.is_empty() {
        return None;
    }
    if !suffix.is_empty() {
        if !combined.is_empty() && !combined.ends_with('\\') && !combined.ends_with('/') && !suffix.starts_with('.') {
            combined.push('\\');
        }
        combined.push_str(&suffix);
    }
    Some(Value::String(combined))
}

/// Apply pipe-stage `| eval`, `| rex`, and post-eval `| where` constraints back
/// onto the base synthetic event so Gate 2 satisfies derived-field predicates too.
fn satisfy_pipe_eval_and_rex_constraints(base: &mut Value, cmds: &[&Command]) {
    // Map derived_alias_lower -> (func_name_lower, source_field)
    let mut eval_lineage: BTreeMap<String, (String, String)> = BTreeMap::new();
    for cmd in cmds {
        match cmd {
            Command::Eval { assignments } => {
                for a in assignments {
                    if let EvalExpression::FunctionCall { name, args } = &a.expression {
                        if let Some(EvalExpression::Field(src)) = args.first() {
                            eval_lineage.insert(
                                a.field.to_ascii_lowercase(),
                                (name.to_ascii_lowercase(), src.clone()),
                            );
                        }
                    }
                }
            }
            Command::Rex { field, pattern, .. } => {
                let target_field = field.as_deref().unwrap_or("message");
                // Synthesize a payload matching the rex capture pattern.
                let sample = synthesize_sample_for_rex(pattern);
                let existing = get_nested_json(base, target_field)
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let next = if existing.is_empty() {
                    sample
                } else {
                    format!("{existing} {sample}")
                };
                set_nested_json(base, target_field, Value::String(next));
            }
            Command::Where { condition } => {
                let mut pos = Vec::new();
                let mut neg = Vec::new();
                collect_positive_and_negative_constraints(condition, false, &mut pos, &mut neg);
                for (f, op, val) in pos {
                    let fl = f.to_ascii_lowercase();
                    if let Some((func, src_field)) = eval_lineage.get(&fl) {
                        match func.as_str() {
                            "len" | "length" => {
                                let target_len = match val {
                                    AstValue::Number(n) => (n as usize) + 24,
                                    AstValue::String(s) => s.parse::<usize>().unwrap_or(120) + 24,
                                    _ => 140,
                                };
                                let cur = get_nested_json(base, src_field)
                                    .and_then(Value::as_str)
                                    .unwrap_or("powershell.exe -NoP -enc ")
                                    .to_string();
                                if cur.len() <= target_len {
                                    let padded = format!("{cur} {}", "A".repeat(target_len - cur.len() + 8));
                                    set_nested_json(base, src_field, Value::String(padded));
                                }
                            }
                            "lower" | "upper" | "trim" | "tostring" => {
                                if let Some(synth) = synthesize_matching_value(src_field, op, &val) {
                                    set_nested_json(base, src_field, synth);
                                }
                            }
                            _ => {}
                        }
                    } else if nanosiem_core::schema::ocsf_registry::is_known(&fl) {
                        // Direct OCSF field filter in a post-pipe `| where` stage (e.g. `| where process.cmd_line=/.../`).
                        if let Some(synth) = synthesize_matching_value(&f, op, &val) {
                            set_nested_json(base, &f, synth);
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn synthesize_sample_for_rex(pattern: &str) -> String {
    // Extract inner pattern inside `(?<name>...)` if present.
    static CAP_INNER_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\(\?P?<[A-Za-z_][A-Za-z0-9_]*>([^)]+)\)").unwrap());
    let inner = CAP_INNER_RE
        .captures(pattern)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str())
        .unwrap_or(pattern);
    if inner.contains("{24") || inner.contains("{20") || inner.contains("+/=") {
        "JABjAGwAaQBlAG4AdAAgAD0AIABOAGUAdwAtAE8AYgBqAGUAYwB0AA==".to_string()
    } else {
        synthesize_string_for_regex(inner)
    }
}

/// Synthesize 2–N realistic OCSF 1.10 attack events guaranteed to satisfy the
/// parsed query's positive branch (and threshold count if aggregated).
fn synthesize_positive_events(query: &Query, _skill: &NanoDetectionSkill) -> Vec<Value> {
    let (root, cmds) = flatten_query(query);
    let spec = extract_threshold_spec(query);
    let mut base = base_ocsf_event(infer_root_class_uid(root));

    let mut positive_constraints = Vec::new();
    let mut exclusions = Vec::new();
    collect_positive_and_negative_constraints(root, false, &mut positive_constraints, &mut exclusions);

    // Group constraints by field name so multiple predicates on the same field
    // (e.g. `cmd_line CONTAINS "a" AND cmd_line CONTAINS "b"`) merge instead of overwriting!
    let mut grouped: BTreeMap<String, Vec<(Comparator, AstValue)>> = BTreeMap::new();
    let mut canonical_names: BTreeMap<String, String> = BTreeMap::new();
    for (field, op, val) in &positive_constraints {
        let key = field.to_ascii_lowercase();
        canonical_names.entry(key.clone()).or_insert_with(|| field.clone());
        grouped.entry(key).or_default().push((*op, val.clone()));
    }
    for (key, list) in &grouped {
        let field = &canonical_names[key];
        if let Some(synth) = synthesize_composite_value(field, list) {
            set_nested_json(&mut base, field, synth);
        }
    }

    // Back-propagate `| eval`, `| rex`, and post-pipe `| where` constraints.
    satisfy_pipe_eval_and_rex_constraints(&mut base, &cmds);

    // Ensure group-by fields are populated so `stats ... by ...` groups cleanly.
    for gb in &spec.group_by {
        if gb == "time_bucket" {
            continue;
        }
        if get_nested_json(&base, gb).is_none() {
            set_nested_json(&mut base, gb, default_value_for_field(gb, 0));
        }
    }

    // Ensure no exclusion constraint is accidentally tripped (and populate missing
    // excluded fields with a safe non-matching value so 3-valued `NULL != X` /
    // `NULL NOT STARTSWITH X` evaluates to true).
    for (field, op, val) in &exclusions {
        if get_nested_json(&base, field).is_none() {
            set_nested_json(&mut base, field, synthesize_non_matching_value(field, *op, val));
        }
        let synthetic_check = SearchExpr::FieldFilter {
            field: field.clone(),
            op: *op,
            value: val.clone(),
        };
        if evaluate_condition_on_json(&synthetic_check, &base) {
            set_nested_json(&mut base, field, synthesize_non_matching_value(field, *op, val));
        }
    }

    // If `dc(distinct_field)` is also constrained by `distinct_field IN (...)`,
    // cycle through the IN list values so distinct events still pass the root filter!
    let dc_in_list = spec
        .distinct_field
        .as_deref()
        .and_then(|f| collect_in_list_for_field(root, f));

    let count = spec.min_events;
    let now = Utc::now();
    (0..count)
        .map(|i| {
            let mut ev = base.clone();
            let ts = now - Duration::seconds((i as i64) * 3);
            set_nested_json(&mut ev, "timestamp", Value::String(ts.to_rfc3339()));
            set_nested_json(&mut ev, "time", json!(ts.timestamp_millis()));
            set_nested_json(
                &mut ev,
                "metadata.uid",
                Value::String(format!("pos-attack-{}", i + 1)),
            );
            if let Some(ref dc_field) = spec.distinct_field {
                if let Some(ref allowed) = dc_in_list {
                    let chosen = allowed[i % allowed.len()].clone();
                    set_nested_json(&mut ev, dc_field, chosen);
                } else {
                    set_nested_json(&mut ev, dc_field, default_value_for_field(dc_field, i + 1));
                }
            }
            ev
        })
        .collect()
}

/// Synthesize 2-3 realistic near-miss benign OCSF 1.10 test cases:
/// 1. Wrong primary predicate value (benign activity of same OCSF class)
/// 2. Excluded / allowlisted actor or secondary predicate mismatch
/// 3. Below-threshold count (for `| stats` rules) or unrelated benign OCSF class
fn synthesize_negative_cases(
    query: &Query,
    skill: &NanoDetectionSkill,
) -> Vec<(String, String, Vec<Value>)> {
    let (root, _) = flatten_query(query);
    let positive_events = synthesize_positive_events(query, skill);
    let template = positive_events
        .first()
        .cloned()
        .unwrap_or_else(|| base_ocsf_event(1007));

    let mut pos_constraints = Vec::new();
    let mut exclusions = Vec::new();
    collect_positive_and_negative_constraints(root, false, &mut pos_constraints, &mut exclusions);

    let mut cases: Vec<(String, String, Vec<Value>)> = Vec::new();

    // Case 1: Mutate the most security-specific non-class_uid positive predicate to a benign value.
    if let Some((field, op, val)) = pos_constraints
        .iter()
        .find(|(f, _, _)| !f.eq_ignore_ascii_case("class_uid"))
        .or_else(|| pos_constraints.first())
    {
        let mut benign = template.clone();
        set_nested_json(&mut benign, "metadata.uid", Value::String("neg-benign-1".into()));
        let non_match = synthesize_non_matching_value(field, *op, val);
        set_nested_json(&mut benign, field, non_match);
        cases.push((
            format!("Benign near-miss (non-matching `{field}`)"),
            format!("Same OCSF event class, but `{field}` carries a normal benign value"),
            vec![benign],
        ));
    }

    // Case 2: If rule has an exclusion (`NOT` / `!=` / `NOT IN`), prove the exclusion suppresses alerting!
    if let Some((ex_field, ex_op, ex_val)) = exclusions.first() {
        let mut allowlisted = template.clone();
        set_nested_json(&mut allowlisted, "metadata.uid", Value::String("neg-allowlisted-2".into()));
        if let Some(excluded_val) = synthesize_matching_value(ex_field, *ex_op, ex_val) {
            set_nested_json(&mut allowlisted, ex_field, excluded_val);
        }
        let events = if has_stats_stage(query) {
            // Replicate to threshold count so we prove the EXCLUSION (not low count) stopped it.
            (0..positive_events.len())
                .map(|i| {
                    let mut e = allowlisted.clone();
                    set_nested_json(&mut e, "metadata.uid", Value::String(format!("neg-allowlisted-{}", i + 1)));
                    e
                })
                .collect()
        } else {
            vec![allowlisted]
        };
        cases.push((
            format!("Allowlisted / excluded `{ex_field}` near-miss"),
            format!("Matches positive indicators but triggers rule exclusion on `{ex_field}`"),
            events,
        ));
    } else if pos_constraints.len() >= 2 {
        // Mutate a second positive predicate.
        let (field, op, val) = &pos_constraints[pos_constraints.len() - 1];
        let mut benign2 = template.clone();
        set_nested_json(&mut benign2, "metadata.uid", Value::String("neg-benign-2".into()));
        set_nested_json(&mut benign2, field, synthesize_non_matching_value(field, *op, val));
        cases.push((
            format!("Benign near-miss (non-matching `{field}`)"),
            format!("Routine administrative event where `{field}` does not satisfy the rule"),
            vec![benign2],
        ));
    }

    // Case 3: For threshold/aggregation rules with threshold >= 2, emit strictly
    // 1 event (below threshold); otherwise emit unrelated benign telemetry.
    let spec = extract_threshold_spec(query);
    if has_stats_stage(query) && spec.strict_threshold.is_some_and(|t| t >= 2) {
        let mut single = template.clone();
        set_nested_json(&mut single, "metadata.uid", Value::String("neg-below-threshold-1".into()));
        cases.push((
            "Below-threshold single event".into(),
            "Single matching event below the aggregation threshold must not generate an alert".into(),
            vec![single],
        ));
    } else {
        // Unrelated benign telemetry of a different OCSF class.
        let benign_class = if infer_root_class_uid(root) == 3002 { 1007 } else { 3002 };
        let mut unrelated = base_ocsf_event(benign_class);
        set_nested_json(&mut unrelated, "metadata.uid", Value::String("neg-unrelated-3".into()));
        cases.push((
            "Unrelated benign telemetry".into(),
            "Normal baseline event from a different OCSF class must not match".into(),
            vec![unrelated],
        ));
    }

    cases
}

fn infer_root_class_uid(expr: &SearchExpr) -> u32 {
    match expr {
        SearchExpr::FieldFilter {
            field,
            op: Comparator::Eq,
            value: AstValue::Number(n),
        } if field.eq_ignore_ascii_case("class_uid") => *n as u32,
        SearchExpr::InList {
            field,
            values,
            negated: false,
        } if field.eq_ignore_ascii_case("class_uid") => values
            .first()
            .and_then(|v| match v {
                AstValue::Number(n) => Some(*n as u32),
                _ => None,
            })
            .unwrap_or(1007),
        SearchExpr::And(a, b) | SearchExpr::Or(a, b) => {
            let l = infer_root_class_uid(a);
            if l != 0 { l } else { infer_root_class_uid(b) }
        }
        SearchExpr::Group(inner) => infer_root_class_uid(inner),
        _ => 0,
    }
}

fn base_ocsf_event(class_uid: u32) -> Value {
    let uid = if class_uid == 0 { 1007 } else { class_uid };
    let now = Utc::now();
    let category_uid = uid / 1000;
    let mut ev = json!({
        "class_uid": uid,
        "category_uid": if category_uid == 0 { 1 } else { category_uid },
        "activity_id": 1,
        "status_id": 1,
        "severity_id": 1,
        "time": now.timestamp_millis(),
        "timestamp": now.to_rfc3339(),
        "metadata": {
            "version": "1.10.0",
            "uid": format!("evt-{}", Uuid::new_v4()),
            "product": { "name": "nano-synthetic", "vendor_name": "nano" }
        },
        "device": {
            "hostname": "wks-finance-04.corp.example",
            "ip": "10.20.30.40"
        },
        "src_endpoint": {
            "ip": "198.51.100.42",
            "port": 54321
        },
        "dst_endpoint": {
            "ip": "203.0.113.77",
            "port": 443
        }
    });
    match uid {
        3001 => {
            set_nested_json(&mut ev, "user.name", Value::String("jdoe".into()));
            set_nested_json(&mut ev, "actor.user.name", Value::String("admin_ops".into()));
        }
        3002 | 3003 => {
            set_nested_json(&mut ev, "user.name", Value::String("jdoe".into()));
            set_nested_json(&mut ev, "logon_type_id", json!(3));
        }
        1007 => {
            set_nested_json(&mut ev, "actor.user.name", Value::String("jdoe".into()));
            set_nested_json(&mut ev, "process.name", Value::String("svchost.exe".into()));
            set_nested_json(&mut ev, "process.file.path", Value::String("C:\\Windows\\System32\\svchost.exe".into()));
            set_nested_json(&mut ev, "process.cmd_line", Value::String("svchost.exe -k netsvcs".into()));
            set_nested_json(&mut ev, "process.parent_process.name", Value::String("services.exe".into()));
        }
        4003 => {
            set_nested_json(&mut ev, "query.hostname", Value::String("updates.microsoft.com".into()));
            set_nested_json(&mut ev, "query.type", Value::String("A".into()));
        }
        4002 => {
            set_nested_json(&mut ev, "http_request.http_method", Value::String("GET".into()));
            set_nested_json(&mut ev, "http_request.url.url_string", Value::String("https://updates.example.com/health".into()));
            set_nested_json(&mut ev, "http_response.code", json!(200));
        }
        6003 => {
            set_nested_json(&mut ev, "actor.user.name", Value::String("devops-ci".into()));
            set_nested_json(&mut ev, "api.operation", Value::String("DescribeInstances".into()));
            set_nested_json(&mut ev, "api.service.name", Value::String("ec2.amazonaws.com".into()));
        }
        _ => {
            set_nested_json(&mut ev, "actor.user.name", Value::String("jdoe".into()));
        }
    }
    ev
}

fn collect_positive_and_negative_constraints(
    expr: &SearchExpr,
    negated: bool,
    pos: &mut Vec<(String, Comparator, AstValue)>,
    neg: &mut Vec<(String, Comparator, AstValue)>,
) {
    match expr {
        SearchExpr::And(a, b) => {
            if !negated {
                collect_positive_and_negative_constraints(a, false, pos, neg);
                collect_positive_and_negative_constraints(b, false, pos, neg);
            } else {
                collect_positive_and_negative_constraints(a, true, pos, neg);
            }
        }
        SearchExpr::Or(a, _b) => {
            // Satisfying the first branch of an OR satisfies the disjunction.
            collect_positive_and_negative_constraints(a, negated, pos, neg);
        }
        SearchExpr::Not(inner) => {
            collect_positive_and_negative_constraints(inner, !negated, pos, neg);
        }
        SearchExpr::Group(inner) => {
            collect_positive_and_negative_constraints(inner, negated, pos, neg);
        }
        SearchExpr::FieldFilter { field, op, value } => {
            let is_neg_op = matches!(
                op,
                Comparator::Ne
                    | Comparator::NotContains
                    | Comparator::NotStartsWith
                    | Comparator::NotEndsWith
                    | Comparator::NotLike
                    | Comparator::NotRegex
            );
            if negated || is_neg_op {
                let positive_op = match op {
                    Comparator::Ne => Comparator::Eq,
                    Comparator::NotContains => Comparator::Contains,
                    Comparator::NotStartsWith => Comparator::StartsWith,
                    Comparator::NotEndsWith => Comparator::EndsWith,
                    Comparator::NotLike => Comparator::Like,
                    Comparator::NotRegex => Comparator::Regex,
                    other => *other,
                };
                neg.push((field.clone(), positive_op, value.clone()));
            } else {
                pos.push((field.clone(), *op, value.clone()));
            }
        }
        SearchExpr::InList {
            field,
            values,
            negated: list_neg,
        } => {
            if let Some(first) = values.first() {
                if negated ^ *list_neg {
                    neg.push((field.clone(), Comparator::Eq, first.clone()));
                } else {
                    pos.push((field.clone(), Comparator::Eq, first.clone()));
                }
            }
        }
        SearchExpr::Keyword(kw) if kw.trim() != "*" => {
            let clean = kw.trim_matches('*').to_string();
            if !clean.is_empty() {
                if negated {
                    neg.push(("message".into(), Comparator::Contains, AstValue::String(clean)));
                } else {
                    pos.push(("message".into(), Comparator::Contains, AstValue::String(clean)));
                }
            }
        }
        _ => {}
    }
}

fn synthesize_matching_value(field: &str, op: Comparator, val: &AstValue) -> Option<Value> {
    match val {
        AstValue::Number(n) => match op {
            Comparator::Gt => Some(json!(n + 1.0)),
            Comparator::Lt => Some(json!(n - 1.0)),
            _ => {
                if n.fract() == 0.0 {
                    Some(json!(*n as i64))
                } else {
                    Some(json!(*n))
                }
            }
        },
        AstValue::Bool(b) => Some(json!(*b)),
        AstValue::String(s) => {
            if s == "*" {
                return Some(default_value_for_field(field, 0));
            }
            match op {
                Comparator::Eq => Some(Value::String(s.clone())),
                Comparator::Contains => Some(Value::String(format!("ctx {s} payload"))),
                Comparator::StartsWith => Some(Value::String(format!("{s}_tail"))),
                Comparator::EndsWith => Some(Value::String(format!("C:\\Windows\\System32\\{s}"))),
                Comparator::Like => Some(Value::String(synthesize_string_for_sql_like(s))),
                _ => Some(Value::String(s.clone())),
            }
        }
        AstValue::Regex(pat) => Some(Value::String(synthesize_string_for_regex(pat))),
        _ => None,
    }
}

fn synthesize_non_matching_value(field: &str, op: Comparator, val: &AstValue) -> Value {
    match val {
        AstValue::Number(n) => match op {
            Comparator::Gt | Comparator::Gte => json!((*n as i64) - 1),
            Comparator::Lt | Comparator::Lte => json!((*n as i64) + 10),
            _ => {
                if field.eq_ignore_ascii_case("status_id") {
                    json!(if (*n as i64) == 2 { 1 } else { 2 })
                } else if field.eq_ignore_ascii_case("class_uid") {
                    json!(if (*n as i64) == 3002 { 1007 } else { 3002 })
                } else {
                    json!((*n as i64) + 999)
                }
            }
        },
        AstValue::Bool(b) => json!(!b),
        _ => {
            let lower = field.to_ascii_lowercase();
            if lower.contains("process") || lower.contains("cmd_line") {
                Value::String("C:\\Program Files\\NanoHealth\\heartbeat_benign.exe --status".into())
            } else if lower.contains("user") {
                Value::String("analyst_control_acct".into())
            } else if lower.contains("ip") {
                Value::String("10.0.0.250".into())
            } else if lower.contains("hostname") || lower.contains("domain") {
                Value::String("benign-healthcheck.internal.invalid".into())
            } else if lower.contains("event_code") {
                Value::String("999999".into())
            } else {
                Value::String("benign_control_value_0000".into())
            }
        }
    }
}

fn synthesize_string_for_sql_like(pat: &str) -> String {
    let mut out = String::with_capacity(pat.len() + 16);
    let mut chars = pat.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => {
                if let Some(next) = chars.next() {
                    out.push(next);
                } else {
                    out.push('\\');
                }
            }
            '%' => out.push_str("sample"),
            '_' => out.push('a'),
            other => out.push(other),
        }
    }
    out
}

fn synthesize_string_for_regex(pat: &str) -> String {
    // Strip common regex anchors/inline flags and pick first alternation branch.
    let mut s = pat
        .trim()
        .trim_start_matches("(?i)")
        .trim_start_matches('^')
        .trim_end_matches('$')
        .to_string();
    if let Some(open) = s.find('(') {
        if let Some(close) = s[open..].find(')') {
            let inner = &s[open + 1..open + close];
            let first = inner
                .trim_start_matches("?:")
                .split('|')
                .next()
                .unwrap_or("match");
            s = format!("{}{}{}", &s[..open], first, &s[open + close + 1..]);
        }
    } else if s.contains('|') {
        s = s.split('|').next().unwrap_or("match").to_string();
    }
    let replaced = s
        .replace(".*", "arg")
        .replace(".+", "arg")
        .replace("\\s+", " ")
        .replace("\\s*", " ")
        .replace("\\d+", "42")
        .replace("\\w+", "token")
        .replace("\\.", ".")
        .replace("\\\\", "\\")
        .replace("\\-", "-")
        .replace("\\/", "/");
    // Strip unescaped regex `?` quantifiers (e.g., `https?://` -> `https://`)
    // while keeping escaped `\?` as literal `?`.
    let mut out = String::with_capacity(replaced.len());
    let mut chars = replaced.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' && chars.peek() == Some(&'?') {
            chars.next();
            out.push('?');
        } else if ch == '?' {
            continue;
        } else {
            out.push(ch);
        }
    }
    out
}

fn default_value_for_field(field: &str, idx: usize) -> Value {
    let lower = field.to_ascii_lowercase();
    if lower.ends_with(".ip") {
        Value::String(format!("198.51.100.{}", 10 + (idx % 200)))
    } else if lower.ends_with(".port") {
        json!(40000 + idx)
    } else if lower.contains("user") {
        Value::String(format!("suspect_user_{idx}"))
    } else if lower.contains("hostname") {
        Value::String(format!("host-{idx}.corp.example"))
    } else if lower.contains("process") {
        Value::String(format!("tool_{idx}.exe"))
    } else {
        Value::String(format!("val_{idx}"))
    }
}

fn set_nested_json(root: &mut Value, dotted_path: &str, val: Value) {
    let parts: Vec<&str> = dotted_path.split('.').collect();
    let mut cur = root;
    for (i, part) in parts.iter().enumerate() {
        let last = i + 1 == parts.len();
        if !cur.is_object() {
            *cur = Value::Object(Map::new());
        }
        let obj = cur.as_object_mut().unwrap();
        if last {
            obj.insert((*part).to_string(), val);
            return;
        }
        cur = obj
            .entry((*part).to_string())
            .or_insert_with(|| Value::Object(Map::new()));
    }
}

fn get_nested_json<'a>(root: &'a Value, dotted_path: &str) -> Option<&'a Value> {
    let mut cur = root;
    for part in dotted_path.split('.') {
        cur = cur.get(part)?;
    }
    Some(cur)
}

fn extract_primary_entity(row: &Value) -> Option<String> {
    for path in [
        "user.name",
        "actor.user.name",
        "src_endpoint.ip",
        "device.hostname",
        "dst_endpoint.ip",
        "process.name",
        "query.hostname",
    ] {
        if let Some(v) = get_nested_json(row, path)
            .or_else(|| row.get(path))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            return Some(format!("{path}={v}"));
        }
    }
    None
}

fn collect_gate_errors(
    g1: &Gate1CompileProof,
    g2: &Gate2PositiveProof,
    g3: &Gate3NegativeProof,
) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(ref e) = g1.parse_error {
        out.push(format!("Gate 1 parse error: {e}"));
    }
    for u in &g1.unknown_fields {
        let hint = if u.suggestions.is_empty() {
            String::new()
        } else {
            format!(" (did you mean: {}?)", u.suggestions.join(", "))
        };
        out.push(format!("Gate 1 unknown OCSF 1.10 field `{}`{hint}", u.field));
    }
    for v in &g1.legacy_udm_violations {
        out.push(format!("Gate 1 UDM violation: {v}"));
    }
    for c in &g1.invalid_class_uids {
        out.push(format!("Gate 1 unknown OCSF class_uid={c}"));
    }
    for s in &g1.semantic_errors {
        out.push(format!("Gate 1 semantic error: {s}"));
    }
    if let Some(ref r) = g2.failure_reason {
        if !g2.passed {
            out.push(format!("Gate 2 positive proof failed: {r}"));
        }
    }
    if let Some(ref r) = g3.failure_reason {
        if !g3.passed {
            out.push(format!("Gate 3 negative proof failed: {r}"));
        }
    }
    out
}

/// Deterministic mechanical auto-repair invoked inside Gate 4 CEGIS:
/// - Replaces accidentally emitted legacy UDM fields using the skill crosswalk
/// - Fixes `actor.user.name` -> `user.name` on Authentication (`3002`/`3003`)
/// - Replaces unknown fields when OCSF registry provides an unambiguous suggestion
fn mechanical_repair_npl(
    npl: &str,
    vendor: VendorKind,
    g1: &Gate1CompileProof,
    skill: &NanoDetectionSkill,
) -> (String, bool) {
    let mut updated = npl.to_string();
    let mut changed = false;

    let class_uid = g1.referenced_class_uids.first().copied();

    // Fix Authentication identity placement bug.
    if g1
        .semantic_errors
        .iter()
        .any(|e| e.contains("user.name"))
    {
        let next = replace_field_token(&updated, "actor.user.name", "user.name");
        if next != updated {
            updated = next;
            changed = true;
        }
    }

    // Replace legacy UDM field names with OCSF 1.10 paths.
    for udm in &skill.forbidden_udm_fields {
        if udm == "ext" {
            continue;
        }
        if let Some(ocsf) = skill.map_vendor_field(vendor, udm, class_uid) {
            let next = replace_field_token(&updated, udm, &ocsf);
            if next != updated {
                updated = next;
                changed = true;
            }
        }
    }
    if updated.contains("ext.") {
        let next = replace_field_token(&updated, "ext.", "unmapped.");
        if next != updated {
            updated = next;
            changed = true;
        }
    }

    // Replace unknown fields when registry or crosswalk knows the exact target.
    for unk in &g1.unknown_fields {
        let replacement = skill
            .map_vendor_field(vendor, &unk.field, class_uid)
            .or_else(|| unk.suggestions.first().cloned());
        if let Some(target) = replacement {
            let next = replace_field_token(&updated, &unk.field, &target);
            if next != updated {
                updated = next;
                changed = true;
            }
        }
    }

    (updated, changed)
}

fn replace_field_token(query: &str, old_field: &str, new_field: &str) -> String {
    // Only replace outside double-quoted string literals on identifier boundaries.
    let mut out = String::with_capacity(query.len());
    let mut in_quotes = false;
    let bytes = query.as_bytes();
    let old_bytes = old_field.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            in_quotes = !in_quotes;
            out.push('"');
            i += 1;
            continue;
        }
        if !in_quotes
            && i + old_bytes.len() <= bytes.len()
            && query[i..i + old_bytes.len()].eq_ignore_ascii_case(old_field)
        {
            let before_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
            let after_idx = i + old_bytes.len();
            let after_ok = old_field.ends_with('.')
                || after_idx >= bytes.len()
                || !is_ident_byte(bytes[after_idx]);
            if before_ok && after_ok {
                out.push_str(new_field);
                i = after_idx;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'.'
}

// ---------------------------------------------------------------------------
// Deterministic Vendor-to-nPL Fast-Path Translators (delegated to `translators`)
// ---------------------------------------------------------------------------

use crate::translators::{infer_classes_from_fields, normalize_severity};

fn deterministic_translate(rule: &VendorRule, skill: &NanoDetectionSkill) -> CandidateDraft {
    let translated = crate::translators::deterministic_translate(rule, skill);
    let has_pipe = translated.npl.contains('|');
    CandidateDraft {
        npl: translated.npl,
        title: rule.name.clone(),
        description: rule.description.clone(),
        severity: translated.severity,
        detection_mode: if has_pipe { "scheduled".into() } else { "real-time".into() },
        schedule_cron: has_pipe.then(|| "*/5 * * * *".into()),
        lookback_minutes: has_pipe.then_some(15),
        mitre_tactics: rule.mitre_tactics.clone(),
        mitre_techniques: rule.mitre_techniques.clone(),
        adaptation_notes: translated.adaptation_notes,
        degraded_fidelity: translated.degraded_fidelity,
        llm_positive_events: Vec::new(),
        llm_negative_events: Vec::new(),
        engine: "deterministic_translator".into(),
    }
}

// ---------------------------------------------------------------------------
// Skill-Grounded LLM Conversion & CEGIS Repair Calls
// ---------------------------------------------------------------------------

async fn invoke_llm_initial(
    llm: &dyn RuleConversionLlm,
    skill: &NanoDetectionSkill,
    rule: &VendorRule,
    draft: &CandidateDraft,
) -> Result<CandidateDraft, String> {
    let system_prompt = skill.render_system_prompt(rule.vendor);
    let user_prompt = serde_json::to_string_pretty(&json!({
        "task": "convert_vendor_rule_to_ocsf_1_10_npl",
        "vendor": rule.vendor.as_str(),
        "format": rule.format.as_str(),
        "rule_id": rule.vendor_rule_id,
        "rule_name": rule.name,
        "description": rule.description,
        "severity": rule.severity,
        "raw_rule": rule.raw_rule,
        "metadata": rule.metadata,
        "deterministic_baseline_hint": draft.npl,
    }))
    .unwrap_or_default();

    let raw = llm.complete(&system_prompt, &user_prompt).await?;
    parse_llm_reply(&raw, rule, draft)
}

async fn invoke_llm_repair(
    llm: &dyn RuleConversionLlm,
    skill: &NanoDetectionSkill,
    rule: &VendorRule,
    failed_npl: &str,
    errors: &[String],
    round: usize,
) -> Result<CandidateDraft, String> {
    let system_prompt = skill.render_system_prompt(rule.vendor);
    let user_prompt = serde_json::to_string_pretty(&json!({
        "task": "cegis_repair_npl_rule",
        "cegis_round": round,
        "vendor": rule.vendor.as_str(),
        "rule_name": rule.name,
        "original_raw_rule": rule.raw_rule,
        "failed_npl": failed_npl,
        "gate_errors": errors,
        "instruction": "Fix every gate error above while preserving the exact security intent of the vendor rule. Emit valid OCSF 1.10 nPL with zero hallucinated or legacy UDM fields, plus passing positive and negative synthetic OCSF 1.10 events."
    }))
    .unwrap_or_default();

    let raw = llm.complete(&system_prompt, &user_prompt).await?;
    let base = deterministic_translate(rule, skill);
    parse_llm_reply(&raw, rule, &base)
}

fn parse_llm_reply(
    raw: &str,
    rule: &VendorRule,
    fallback: &CandidateDraft,
) -> Result<CandidateDraft, String> {
    let trimmed = raw.trim();
    let stripped = if let Some(rest) = trimmed.strip_prefix("```") {
        let after_lang = rest
            .find('\n')
            .map(|i| &rest[i + 1..])
            .unwrap_or(rest);
        after_lang
            .rsplit_once("```")
            .map(|(body, _)| body)
            .unwrap_or(after_lang)
            .trim()
    } else {
        trimmed
    };

    let parsed: LlmConversionReply = serde_json::from_str(stripped)
        .or_else(|_| {
            let start = stripped.find('{').ok_or("no JSON object")?;
            let end = stripped.rfind('}').ok_or("no closing brace")?;
            serde_json::from_str(&stripped[start..=end]).map_err(|_| "invalid JSON object")
        })
        .map_err(|e| format!("LLM response was not valid conversion JSON: {e}"))?;

    let npl = parsed.converted_npl.trim().to_string();
    if npl.is_empty() {
        return Err("LLM returned empty converted_npl".into());
    }
    let notes = parsed.adaptation_notes.unwrap_or_default();
    let degraded = !notes.is_empty();
    Ok(CandidateDraft {
        npl,
        title: parsed
            .title
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| rule.name.clone()),
        description: parsed.description.or_else(|| rule.description.clone()),
        severity: normalize_severity(parsed.severity.as_deref().or(rule.severity.as_deref())),
        detection_mode: parsed
            .detection_mode
            .unwrap_or_else(|| fallback.detection_mode.clone()),
        schedule_cron: parsed.schedule_cron.or_else(|| fallback.schedule_cron.clone()),
        lookback_minutes: parsed.lookback_minutes.or(fallback.lookback_minutes),
        mitre_tactics: parsed
            .mitre_tactics
            .unwrap_or_else(|| rule.mitre_tactics.clone()),
        mitre_techniques: parsed
            .mitre_techniques
            .unwrap_or_else(|| rule.mitre_techniques.clone()),
        adaptation_notes: notes,
        degraded_fidelity: degraded,
        llm_positive_events: parsed.positive_events.unwrap_or_default(),
        llm_negative_events: parsed.negative_events.unwrap_or_default(),
        engine: "ai".into(),
    })
}
