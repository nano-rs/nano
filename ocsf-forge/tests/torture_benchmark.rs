// SPDX-License-Identifier: AGPL-3.0-or-later

//! Reproducible 40-Feed `ocsf-forge` Torture Benchmark Suite (NAN-6053).
//!
//! Covers 5 hostile enterprise telemetry categories:
//! - Cat 1: Ugly Syslog & Network Appliances (9 feeds)
//! - Cat 2: Nasty XML (6 feeds)
//! - Cat 3: Deeply Nested & Polymorphic Enterprise JSON (13 feeds)
//! - Cat 4: Web, Cloud Flow, Proxy & Tabular Text (6 feeds)
//! - Cat 5: Hostile, Dirty, High-Cardinality & Drift-Repair Torture (6 feeds)
//!
//! Modes:
//! - Offline deterministic baseline (default):
//!   `FORGE_BENCH_WRITE_RESULTS=1 cargo test --offline -p ocsf-forge --test torture_benchmark -- --nocapture`
//! - Live provider/model-agnostic LLM benchmark (`#[ignore]`):
//!   `FORGE_BENCH_LIVE=1 FORGE_BENCH_PROVIDER=openai FORGE_BENCH_MODEL=<model> ... cargo test --offline -p ocsf-forge --test torture_benchmark -- --ignored live_llm_torture_benchmark --nocapture`

use anyhow::{anyhow, bail, Result};
use ocsf_forge::backend::{
    AnthropicBackend, DeterministicBackend, EscalatingBackend, GeminiBackend, OpenAiCompatBackend,
    SynthesizerBackend,
};
use ocsf_forge::cegis::{ForgeConfig, ForgeEngine};
use ocsf_forge::types::{DetectedFormat, EnvelopeKind};
use ocsf_forge::verifier::{compile_vrl_safe, execute_vrl_on_sample};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::Semaphore;

const BENCH_EXEC_ITERS: usize = 5;
const DEFAULT_LIVE_MAX_ROUNDS: usize = 4;
const DEFAULT_LIVE_TIMEOUT_SECS: u64 = 120;

/// Honest deterministic regression floors calibrated to the real observed 40-feed baseline.
/// Never skip or soften failing feeds; every real failure is recorded transparently in
/// `benchmarks/results/deterministic_scorecard.json` and analyzed in `benchmarks/FINDINGS.md`.
///
/// Baseline observed on `ocsf-forge` OCSF 1.10.0:
/// - Gate 1 (safe VRL 0.38 compile): 40/40 (100.0%)
/// - Raw 5-Gate verifier passes:     12/40 (30.0%) — includes 4 `class_uid=0` vacuum passes
/// - True non-Base-Event 5-Gate:      8/40 (20.0%)
const DETERMINISTIC_MIN_GATE1_VRL_PASS: usize = 40;
const DETERMINISTIC_MIN_TRUE_NON_BASE_PASS: usize = 8;

// Round 3 #5 (R2 B1) CI floors, measured on the committed corpus with the gates of this round:
// a parser that passes all gates but misses the feed's ground truth (exact expected classes and
// required fields) is a wrong parser under a green badge. Held-out: forged on 2/3 of a feed's
// samples, graded on the other 1/3. Before this round: 24 wrong-but-green on all 120 (now 16),
// 39 held-out wrong-but-green (now 30); correct parsers unchanged at 91. Lower the ceilings and
// raise the floors as the gates improve; never the other way without a reviewed reason.
// Wave 6B (Round 3 a6): raw-evidence gates (IP value with no IP mapped, invented HTTP method,
// identity share, change classes) took all 120 from 16 wrong-but-green to 8, held-out
// wrong-but-green 30 -> 24, correct parsers still 91, held-out exact still 75. The 8 left: 3
// feeds missing a whole class, 5 where the samples do not show the expected class or field.
const CORE40_MAX_GATE_PASS_WRONG: usize = 4;
const CORE40_MIN_HOLDOUT_EXACT_PASS: usize = 33;
const ALL120_MAX_GATE_PASS_WRONG: usize = 8;
const ALL120_MIN_HOLDOUT_EXACT_PASS: usize = 75;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct HoldoutCard {
    train_samples: usize,
    test_samples: usize,
    /// The parser forged from the training samples passed every gate.
    gates_pass: bool,
    /// Every non-Base class seen on the held-out samples is an expected class.
    classes_ok: bool,
    required_fields_missed: Vec<String>,
    /// `gates_pass && classes_ok && required_fields_missed.is_empty()`.
    exact_pass: bool,
}

/// Forge on the first 2/3 of the samples, grade the parser on the rest against the feed's
/// ground truth. `None` for feeds with fewer than 4 samples.
async fn run_holdout(engine: &ForgeEngine, feed: &CorpusFeed) -> Option<HoldoutCard> {
    let n = feed.samples.len();
    if n < 4 {
        return None;
    }
    let train_n = (n * 2).div_ceil(3).min(n - 1);
    let (train, test) = feed.samples.split_at(train_n);
    let art = engine.forge(&train.to_vec(), None).await.ok();
    let gates_pass = art.as_ref().is_some_and(|a| a.verification.passed);
    let mut outputs = Vec::new();
    if let Some(compiled) = art.as_ref().and_then(|a| compile_vrl_safe(&a.parser_vrl).ok()) {
        for raw in test {
            if let Ok(v) = execute_vrl_on_sample(&compiled.program, raw) {
                outputs.push(v);
            }
        }
    }
    let expected: BTreeSet<u32> = feed.expected_class_uids.iter().copied().collect();
    let seen: BTreeSet<u32> = outputs
        .iter()
        .filter_map(|v| v.get("class_uid").and_then(Value::as_u64))
        .map(|u| u as u32)
        .filter(|&u| u != 0)
        .collect();
    let classes_ok = !seen.is_empty() && seen.is_subset(&expected);
    let (_, missed, _) = evaluate_required_fields(&outputs, &feed.required_ocsf_fields);
    let exact_pass = gates_pass && classes_ok && missed.is_empty();
    Some(HoldoutCard {
        train_samples: train.len(),
        test_samples: test.len(),
        gates_pass,
        classes_ok,
        required_fields_missed: missed,
        exact_pass,
    })
}


#[derive(Debug, Clone, Deserialize)]
struct CorpusFeed {
    id: String,
    category: String,
    vendor: String,
    description: String,
    expected_format: String,
    expected_class_uids: Vec<u32>,
    required_ocsf_fields: Vec<String>,
    samples: Vec<String>,
    #[serde(default)]
    drift_v2_samples: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FeedScorecard {
    id: String,
    category: String,
    vendor: String,
    sample_count: usize,
    expected_format: String,
    format_detected: String,
    format_match: bool,
    envelope_detected: String,
    discriminator_path: Option<Vec<String>>,
    sub_cluster_count: usize,
    expected_class_uids: Vec<u32>,
    actual_class_uids: Vec<u32>,
    class_match: bool,
    class_overlap: bool,
    class_recall_pct: f64,
    /// Gate 1: VRL 0.38 compile under safe function allowlist (`VerificationReport::gate1_compile_ok`).
    gate1_vrl: bool,
    /// Gate 2 (Benchmark view): OCSF 1.10.0 schema contract validation (`VerificationReport::gate3_contract_ok`).
    gate2_schema: bool,
    /// Gate 3 (Benchmark view): Adversarial SIEM semantic linter SEM001..SEM006 (`VerificationReport::gate4_linter_ok`).
    gate3_semantic: bool,
    /// Gate 4 (Benchmark view): Holdout runtime + garbage Base Event fallback + stratified golden assertions (`VerificationReport::gate2_runtime_ok` + golden replay).
    gate4_golden: bool,
    /// Gate 5: Weighted entity coverage >= 55% & unmapped ratio <= 90% (`VerificationReport::gate5_coverage_ok`).
    gate5_coverage: bool,
    all_5_gates_pass: bool,
    samples_parsed_ok: usize,
    garbage_routed_to_base: bool,
    weighted_coverage_pct: f64,
    unmapped_ratio_pct: f64,
    required_fields_hit_pct: f64,
    required_fields_hit: Vec<String>,
    required_fields_missed: Vec<String>,
    rounds_used: usize,
    #[serde(default)]
    shards_synthesized: usize,
    #[serde(default)]
    distinct_ocsf_paths_mapped: usize,
    #[serde(default)]
    input_tokens: u64,
    #[serde(default)]
    output_tokens: u64,
    #[serde(default)]
    cache_read_tokens: u64,
    #[serde(default)]
    cache_creation_tokens: u64,
    #[serde(default)]
    llm_calls: u64,
    synth_compile_ms: f64,
    vrl_compile_us: u64,
    exec_us_per_event: f64,
    failure_codes: Vec<String>,
    notes: String,
    /// Round 3 #5: ground truth on samples the forge never saw (see [`run_holdout`]).
    #[serde(default)]
    holdout: Option<HoldoutCard>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CategorySummary {
    total_feeds: usize,
    all_5_gates_passed: usize,
    pass_rate_pct: f64,
    format_matched: usize,
    class_matched: usize,
    class_overlap: usize,
    avg_weighted_coverage_pct: f64,
    avg_required_fields_hit_pct: f64,
    avg_synth_compile_ms: f64,
    avg_exec_us_per_event: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DriftRepairScorecard {
    feed_id: String,
    v1_sample_count: usize,
    v2_sample_count: usize,
    v1_all_5_gates_pass: bool,
    v1_weighted_coverage_pct: f64,
    v2_all_5_gates_pass: bool,
    v2_weighted_coverage_pct: f64,
    v2_required_fields_hit_pct: f64,
    golden_total: usize,
    golden_passed: usize,
    v1_field_retention_pct: f64,
    retention_gate_passed: bool,
    dropped_v1_fields: Vec<String>,
    promotion_allowed: bool,
    regression_errors: Vec<String>,
    v2_failure_codes: Vec<String>,
    repair_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BenchmarkScorecard {
    mode: String,
    backend: String,
    model: Option<String>,
    ocsf_version: String,
    filter: Option<String>,
    total_feeds: usize,
    all_5_gates_passed_count: usize,
    all_5_gates_pass_rate_pct: f64,
    /// Feeds passing all 5 gates while emitting at least one non-zero OCSF `class_uid`.
    true_non_base_5_gate_passed_count: usize,
    true_non_base_5_gate_pass_rate_pct: f64,
    /// Feeds passing all 5 gates ONLY with `actual_class_uids == [0]` (Gate 5 vacuum pass).
    vacuum_base_event_pass_count: usize,
    /// Feeds passing all 5 gates AND hitting 100% of `expected_class_uids`.
    exact_pass_and_class_match_count: usize,
    gate1_vrl_pass_count: usize,
    gate2_schema_pass_count: usize,
    gate3_semantic_pass_count: usize,
    gate4_golden_pass_count: usize,
    gate5_coverage_pass_count: usize,
    format_match_count: usize,
    class_match_count: usize,
    class_overlap_count: usize,
    avg_weighted_coverage_pct: f64,
    avg_required_fields_hit_pct: f64,
    avg_synth_compile_ms: f64,
    p95_synth_compile_ms: f64,
    avg_exec_us_per_event: f64,
    #[serde(default)]
    total_input_tokens: u64,
    #[serde(default)]
    total_output_tokens: u64,
    #[serde(default)]
    total_cache_read_tokens: u64,
    #[serde(default)]
    total_cache_creation_tokens: u64,
    #[serde(default)]
    total_llm_calls: u64,
    #[serde(default)]
    avg_distinct_ocsf_paths_mapped: f64,
    /// Feeds passing all gates that miss the ground truth (wrong class or required field).
    #[serde(default)]
    gate_pass_wrong_count: usize,
    #[serde(default)]
    holdout_evaluated_count: usize,
    /// Held-out: gates pass on the training samples AND the unseen samples meet ground truth.
    #[serde(default)]
    holdout_exact_pass_count: usize,
    /// Held-out: gates pass on the training samples but the unseen samples miss ground truth.
    #[serde(default)]
    holdout_gate_pass_wrong_count: usize,
    by_category: BTreeMap<String, CategorySummary>,
    feeds: Vec<FeedScorecard>,
    drift_repair: Option<DriftRepairScorecard>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BenchSuite {
    Core40,
    All,
    Enterprise,
    Complete,
}

fn benchmarks_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("benchmarks")
}

fn enterprise_corpus_dir() -> PathBuf {
    benchmarks_dir().join("enterprise_corpus")
}

fn resolve_corpus_dir_from_lookup<F>(lookup: F) -> (PathBuf, bool)
where
    F: Fn(&str) -> Option<String>,
{
    match lookup("FORGE_BENCH_CORPUS_DIR")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        Some(custom) => (PathBuf::from(custom), true),
        None => (benchmarks_dir().join("corpus"), false),
    }
}

fn resolve_bench_suite_from_lookup<F>(is_custom_dir: bool, lookup: F) -> Result<BenchSuite>
where
    F: Fn(&str) -> Option<String>,
{
    let raw = lookup("FORGE_BENCH_SUITE")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    match raw.as_deref() {
        None => Ok(if is_custom_dir {
            BenchSuite::All
        } else {
            BenchSuite::Core40
        }),
        Some("core40" | "core" | "40") => Ok(BenchSuite::Core40),
        Some("all" | "full" | "expanded") => Ok(BenchSuite::All),
        Some("enterprise" | "hardware" | "waves") => Ok(BenchSuite::Enterprise),
        Some("complete" | "everything") => Ok(BenchSuite::Complete),
        Some(other) => bail!(
            "unsupported FORGE_BENCH_SUITE '{other}'; expected 'core40', 'all', 'enterprise', or 'complete'"
        ),
    }
}

fn feed_sort_key(path: &Path) -> (usize, String) {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_string();
    let num = path
        .file_stem()
        .and_then(|s| s.to_str())
        .and_then(|stem| stem.split_once('_'))
        .and_then(|(prefix, _)| prefix.parse::<usize>().ok())
        .unwrap_or(usize::MAX);
    (num, name)
}

fn is_core40_filename(path: &Path) -> bool {
    let (num, _) = feed_sort_key(path);
    (1..=40).contains(&num)
}

fn results_dir() -> PathBuf {
    benchmarks_dir().join("results")
}

fn load_corpus_feeds_from(
    dir: &Path,
    suite: BenchSuite,
    filter_expr: Option<&str>,
) -> Result<Vec<CorpusFeed>> {
    let dirs_to_scan: Vec<PathBuf> = match suite {
        BenchSuite::Enterprise => vec![enterprise_corpus_dir()],
        BenchSuite::Complete => vec![dir.to_path_buf(), enterprise_corpus_dir()],
        BenchSuite::Core40 | BenchSuite::All => vec![dir.to_path_buf()],
    };
    let mut paths: Vec<PathBuf> = Vec::new();
    for scan_dir in &dirs_to_scan {
        let mut dir_paths: Vec<PathBuf> = fs::read_dir(scan_dir)
            .map_err(|e| anyhow!("failed to read corpus dir {}: {e}", scan_dir.display()))?
            .filter_map(|entry| entry.ok().map(|e| e.path()))
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
            .filter(|p| match suite {
                BenchSuite::Core40 => is_core40_filename(p),
                BenchSuite::All | BenchSuite::Enterprise | BenchSuite::Complete => true,
            })
            .collect();
        dir_paths.sort_by_key(|p| feed_sort_key(p));
        paths.extend(dir_paths);
    }

    let regex_filter = match filter_expr.map(str::trim).filter(|s| !s.is_empty()) {
        Some(expr) => Some(Regex::new(expr)?),
        None => None,
    };

    let mut feeds = Vec::with_capacity(paths.len());
    for path in paths {
        let raw = fs::read_to_string(&path)?;
        let feed: CorpusFeed = serde_json::from_str(&raw)
            .map_err(|e| anyhow!("invalid corpus JSON {}: {e}", path.display()))?;
        if let Some(re) = &regex_filter {
            if !re.is_match(&feed.id) && !re.is_match(&feed.category) {
                continue;
            }
        }
        feeds.push(feed);
    }
    Ok(feeds)
}

fn format_label(fmt: &DetectedFormat) -> &'static str {
    match fmt {
        DetectedFormat::Json => "json",
        DetectedFormat::NativeOcsf => "native_ocsf",
        DetectedFormat::Xml => "xml",
        DetectedFormat::ApacheCombined => "apache_combined",
        DetectedFormat::ApacheCommon => "apache_common",
        DetectedFormat::ApacheError => "apache_error",
        DetectedFormat::NginxCombined => "nginx_combined",
        DetectedFormat::Syslog => "syslog",
        DetectedFormat::Cef => "cef",
        DetectedFormat::Leef => "leef",
        DetectedFormat::KeyValue => "key_value",
        DetectedFormat::SectionKv => "section_kv",
        DetectedFormat::JsonOrKv => "json_or_kv",
        DetectedFormat::Csv { .. } => "csv",
        DetectedFormat::UnstructuredText => "unstructured_text",
    }
}

fn envelope_label(env: EnvelopeKind) -> &'static str {
    match env {
        EnvelopeKind::None => "none",
        EnvelopeKind::AwsEventBridge => "aws_event_bridge",
        EnvelopeKind::AzureEventHub => "azure_event_hub",
        EnvelopeKind::SplunkHec => "splunk_hec",
        EnvelopeKind::SyslogPrefix => "syslog_prefix",
        EnvelopeKind::SingleMessageJson => "single_message_json",
    }
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn lookup_dot_path<'a>(val: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = val;
    for seg in path.split('.') {
        match cur {
            Value::Object(map) => {
                cur = map.get(seg)?;
            }
            Value::Array(items) => {
                // Support checking first matching object element for array-of-objects OCSF fields.
                let found = items.iter().find_map(|item| item.get(seg));
                cur = found?;
            }
            _ => return None,
        }
    }
    Some(cur)
}

fn value_is_meaningfully_populated(path: &str, val: &Value) -> bool {
    match val {
        Value::Null => false,
        Value::String(s) => {
            let t = s.trim();
            !t.is_empty() && t != "-" && !t.eq_ignore_ascii_case("unknown")
        }
        Value::Number(n) => {
            if path == "time" {
                n.as_i64().is_some_and(|v| v > 0) || n.as_u64().is_some_and(|v| v > 0)
            } else if path == "status_id" || path == "severity_id" {
                n.as_i64().is_some_and(|v| v > 0) || n.as_u64().is_some_and(|v| v > 0)
            } else {
                true
            }
        }
        Value::Bool(_) => true,
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
    }
}

fn evaluate_required_fields(outputs: &[Value], required: &[String]) -> (Vec<String>, Vec<String>, f64) {
    if required.is_empty() {
        return (Vec::new(), Vec::new(), 100.0);
    }
    let non_base: Vec<&Value> = outputs
        .iter()
        .filter(|v| v.get("class_uid").and_then(Value::as_u64) != Some(0))
        .collect();
    let probe_set: Vec<&Value> = if non_base.is_empty() {
        outputs.iter().collect()
    } else {
        non_base
    };

    let mut hit = Vec::new();
    let mut missed = Vec::new();
    for field in required {
        let populated = probe_set.iter().any(|ev| {
            lookup_dot_path(ev, field).is_some_and(|v| value_is_meaningfully_populated(field, v))
        });
        if populated {
            hit.push(field.clone());
        } else {
            missed.push(field.clone());
        }
    }
    let pct = round1((hit.len() as f64 / required.len() as f64) * 100.0);
    (hit, missed, pct)
}

async fn run_single_feed(
    engine: &ForgeEngine,
    feed: &CorpusFeed,
) -> (FeedScorecard, Option<ocsf_forge::ForgeArtifact>) {
    let started = Instant::now();
    let forge_res = engine.forge(&feed.samples, None).await;
    let synth_compile_ms = round2(started.elapsed().as_secs_f64() * 1000.0);

    let artifact = match forge_res {
        Ok(art) => art,
        Err(err) => {
            let card = FeedScorecard {
                id: feed.id.clone(),
                category: feed.category.clone(),
                vendor: feed.vendor.clone(),
                sample_count: feed.samples.len(),
                expected_format: feed.expected_format.clone(),
                format_detected: "error".to_string(),
                format_match: false,
                envelope_detected: "none".to_string(),
                discriminator_path: None,
                sub_cluster_count: 0,
                expected_class_uids: feed.expected_class_uids.clone(),
                actual_class_uids: Vec::new(),
                class_match: false,
                class_overlap: false,
                class_recall_pct: 0.0,
                gate1_vrl: false,
                gate2_schema: false,
                gate3_semantic: false,
                gate4_golden: false,
                gate5_coverage: false,
                all_5_gates_pass: false,
                samples_parsed_ok: 0,
                garbage_routed_to_base: false,
                weighted_coverage_pct: 0.0,
                unmapped_ratio_pct: 100.0,
                required_fields_hit_pct: 0.0,
                required_fields_hit: Vec::new(),
                required_fields_missed: feed.required_ocsf_fields.clone(),
                rounds_used: 0,
                shards_synthesized: 0,
                distinct_ocsf_paths_mapped: 0,
                input_tokens: 0,
                output_tokens: 0,
                cache_read_tokens: 0,
                cache_creation_tokens: 0,
                llm_calls: 0,
                synth_compile_ms,
                vrl_compile_us: 0,
                exec_us_per_event: 0.0,
                failure_codes: vec!["FORGE_ERROR".to_string()],
                notes: truncate_note(&err.to_string(), 180),
                holdout: None,
            };
            return (card, None);
        }
    };

    let v = &artifact.verification;
    let format_detected = format_label(&artifact.profile.format).to_string();
    let format_match = format_detected == feed.expected_format;

    let actual_class_uids: Vec<u32> = v.class_uid_distribution.keys().copied().collect();
    let actual_set: BTreeSet<u32> = actual_class_uids.iter().copied().collect();
    let expected_hits = feed
        .expected_class_uids
        .iter()
        .filter(|uid| actual_set.contains(uid))
        .count();
    let class_recall_pct = if feed.expected_class_uids.is_empty() {
        100.0
    } else {
        round1((expected_hits as f64 / feed.expected_class_uids.len() as f64) * 100.0)
    };
    let class_match = !feed.expected_class_uids.is_empty()
        && expected_hits == feed.expected_class_uids.len();
    let class_overlap = expected_hits > 0;

    // Compile VRL independently to measure per-event runtime latency, verify stratified
    // golden samples, and evaluate required OCSF fields on every sample.
    let mut outputs: Vec<Value> = Vec::with_capacity(feed.samples.len());
    let mut exec_us_per_event = 0.0;
    let mut golden_replay_ok = true;

    if let Ok(compiled) = compile_vrl_safe(&artifact.parser_vrl) {
        let mut first_pass_outputs = Vec::with_capacity(feed.samples.len());
        let exec_start = Instant::now();
        for iter in 0..BENCH_EXEC_ITERS {
            for sample in &feed.samples {
                if let Ok(val) = execute_vrl_on_sample(&compiled.program, sample) {
                    if iter == 0 {
                        first_pass_outputs.push(val);
                    }
                }
            }
        }
        let total_events = (BENCH_EXEC_ITERS * feed.samples.len()).max(1);
        exec_us_per_event = round2(exec_start.elapsed().as_micros() as f64 / total_events as f64);
        outputs = first_pass_outputs;

        for g in &artifact.ir.golden_samples {
            match execute_vrl_on_sample(&compiled.program, &g.raw) {
                Ok(out) => {
                    let uid = out.get("class_uid").and_then(Value::as_u64);
                    if uid != Some(u64::from(g.expect_class_uid)) {
                        golden_replay_ok = false;
                    }
                }
                Err(_) => {
                    golden_replay_ok = false;
                }
            }
        }
    } else {
        golden_replay_ok = false;
    }

    let (required_fields_hit, required_fields_missed, required_fields_hit_pct) =
        evaluate_required_fields(&outputs, &feed.required_ocsf_fields);

    let gate1_vrl = v.gate1_compile_ok;
    let gate2_schema = v.gate3_contract_ok;
    let gate3_semantic = v.gate4_linter_ok;
    let gate4_golden = v.gate2_runtime_ok && golden_replay_ok;
    let gate5_coverage = v.gate5_coverage_ok;
    let all_5_gates_pass = v.passed && gate4_golden;

    let mut failure_codes_set: BTreeSet<String> = v
        .errors
        .iter()
        .map(|d| format!("{}:{}", d.code, d.attribute_path))
        .collect();
    if !golden_replay_ok {
        failure_codes_set.insert("GOLDEN_REPLAY_MISMATCH:$golden".to_string());
    }
    let failure_codes: Vec<String> = failure_codes_set.into_iter().collect();

    let notes = if all_5_gates_pass && class_match {
        "OK".to_string()
    } else if all_5_gates_pass && !class_match {
        format!(
            "5-gates passed but class mismatch: expected {:?}, got {:?}",
            feed.expected_class_uids, actual_class_uids
        )
    } else if let Some(first_err) = v.errors.first() {
        truncate_note(
            &format!("[{}:{}] {}", first_err.code, first_err.attribute_path, first_err.message),
            180,
        )
    } else {
        "failed verification".to_string()
    };

    let is_base_only = actual_class_uids == [0];
    let card = FeedScorecard {
        id: feed.id.clone(),
        category: feed.category.clone(),
        vendor: feed.vendor.clone(),
        sample_count: feed.samples.len(),
        expected_format: feed.expected_format.clone(),
        format_detected,
        format_match,
        envelope_detected: envelope_label(artifact.profile.envelope).to_string(),
        discriminator_path: artifact.profile.discriminator_path.clone(),
        sub_cluster_count: artifact.profile.sub_clusters.len(),
        expected_class_uids: feed.expected_class_uids.clone(),
        actual_class_uids,
        class_match,
        class_overlap,
        class_recall_pct,
        gate1_vrl,
        gate2_schema,
        gate3_semantic,
        gate4_golden,
        gate5_coverage,
        all_5_gates_pass,
        samples_parsed_ok: v.samples_parsed_ok,
        garbage_routed_to_base: v.garbage_routed_to_base,
        weighted_coverage_pct: if is_base_only {
            0.0
        } else {
            round1(v.entity_coverage_score * 100.0)
        },
        unmapped_ratio_pct: round1(v.unmapped_ratio * 100.0),
        required_fields_hit_pct,
        required_fields_hit,
        required_fields_missed,
        rounds_used: artifact.rounds_used,
        shards_synthesized: artifact.shards_synthesized,
        distinct_ocsf_paths_mapped: artifact.distinct_ocsf_paths_mapped,
        input_tokens: artifact.token_usage.input_tokens,
        output_tokens: artifact.token_usage.output_tokens,
        cache_read_tokens: artifact.token_usage.cache_read_tokens,
        cache_creation_tokens: artifact.token_usage.cache_creation_tokens,
        llm_calls: artifact.token_usage.llm_calls,
        synth_compile_ms,
        vrl_compile_us: v.compile_us,
        exec_us_per_event,
        failure_codes,
        notes,
        holdout: None,
    };
    (card, Some(artifact))
}

async fn run_drift_repair(
    engine: &ForgeEngine,
    feed: &CorpusFeed,
    v1_artifact: &ocsf_forge::ForgeArtifact,
    drift_v2_samples: &[String],
) -> Result<DriftRepairScorecard> {
    let started = Instant::now();
    let repair = engine
        .repair_on_drift_with_prior_ir(
            &v1_artifact.parser_yaml,
            drift_v2_samples,
            Some(&v1_artifact.ir),
        )
        .await?;
    let repair_ms = round2(started.elapsed().as_secs_f64() * 1000.0);

    let mut v2_outputs = Vec::with_capacity(drift_v2_samples.len());
    if let Ok(compiled) = compile_vrl_safe(&repair.artifact.parser_vrl) {
        for raw in drift_v2_samples {
            if let Ok(val) = execute_vrl_on_sample(&compiled.program, raw) {
                v2_outputs.push(val);
            }
        }
    }
    let (_, _, v2_required_fields_hit_pct) =
        evaluate_required_fields(&v2_outputs, &feed.required_ocsf_fields);

    let v2_failure_codes: Vec<String> = repair
        .artifact
        .verification
        .errors
        .iter()
        .map(|d| format!("{}:{}", d.code, d.attribute_path))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    Ok(DriftRepairScorecard {
        feed_id: feed.id.clone(),
        v1_sample_count: feed.samples.len(),
        v2_sample_count: drift_v2_samples.len(),
        v1_all_5_gates_pass: v1_artifact.verification.passed,
        v1_weighted_coverage_pct: round1(v1_artifact.verification.entity_coverage_score * 100.0),
        v2_all_5_gates_pass: repair.artifact.verification.passed,
        v2_weighted_coverage_pct: round1(repair.artifact.verification.entity_coverage_score * 100.0),
        v2_required_fields_hit_pct,
        golden_total: repair.golden_total,
        golden_passed: repair.golden_passed,
        v1_field_retention_pct: round1(repair.v1_field_retention_ratio * 100.0),
        retention_gate_passed: repair.v1_field_retention_ratio >= 0.90 - 1e-9,
        dropped_v1_fields: repair.dropped_v1_fields,
        promotion_allowed: repair.promotion_allowed,
        regression_errors: repair.regression_errors,
        v2_failure_codes,
        repair_ms,
    })
}

async fn execute_benchmark(
    mode: &str,
    model_label: Option<String>,
    filter: Option<String>,
    engine: Arc<ForgeEngine>,
    feeds: &[CorpusFeed],
    concurrency: usize,
) -> BenchmarkScorecard {
    let workers = concurrency.max(1);
    let sem = Arc::new(Semaphore::new(workers));
    let total = feeds.len();
    let mut handles = Vec::with_capacity(total);

    for (idx, feed) in feeds.iter().cloned().enumerate() {
        let eng = Arc::clone(&engine);
        let permit_sem = Arc::clone(&sem);
        handles.push(tokio::spawn(async move {
            let _permit = permit_sem.acquire_owned().await.expect("semaphore open");
            eprintln!(
                "[{:02}/{:02}] running {} ({}, {} samples)...",
                idx + 1,
                total,
                feed.id,
                feed.category,
                feed.samples.len()
            );
            let (mut card, artifact_opt) = run_single_feed(&eng, &feed).await;
            card.holdout = run_holdout(&eng, &feed).await;
            eprintln!(
                "[{:02}/{:02}] finished {} -> all5={} fmt={} classes={:?} cov={:.1}% synth={:.1}ms",
                idx + 1,
                total,
                card.id,
                yn(card.all_5_gates_pass),
                card.format_detected,
                card.actual_class_uids,
                card.weighted_coverage_pct,
                card.synth_compile_ms,
            );
            let mut drift_opt = None;
            if let (Some(drift_samples), Some(v1_art)) =
                (feed.drift_v2_samples.as_deref(), artifact_opt.as_ref())
            {
                if !drift_samples.is_empty() {
                    drift_opt = Some(
                        match run_drift_repair(&eng, &feed, v1_art, drift_samples).await {
                            Ok(dr) => dr,
                            Err(err) => DriftRepairScorecard {
                                feed_id: feed.id.clone(),
                                v1_sample_count: feed.samples.len(),
                                v2_sample_count: drift_samples.len(),
                                v1_all_5_gates_pass: v1_art.verification.passed,
                                v1_weighted_coverage_pct: round1(
                                    v1_art.verification.entity_coverage_score * 100.0,
                                ),
                                v2_all_5_gates_pass: false,
                                v2_weighted_coverage_pct: 0.0,
                                v2_required_fields_hit_pct: 0.0,
                                golden_total: 0,
                                golden_passed: 0,
                                v1_field_retention_pct: 0.0,
                                retention_gate_passed: false,
                                dropped_v1_fields: Vec::new(),
                                promotion_allowed: false,
                                regression_errors: vec![format!("drift repair error: {err}")],
                                v2_failure_codes: vec!["DRIFT_REPAIR_ERROR".to_string()],
                                repair_ms: 0.0,
                            },
                        },
                    );
                }
            }
            (card, drift_opt)
        }));
    }

    let mut feed_cards = Vec::with_capacity(total);
    let mut drift_repair: Option<DriftRepairScorecard> = None;
    for handle in handles {
        let (card, maybe_drift) = handle.await.expect("benchmark feed task panicked");
        if maybe_drift.is_some() {
            drift_repair = maybe_drift;
        }
        feed_cards.push(card);
    }

    summarize_scorecard(
        mode,
        engine.backend_name(),
        model_label,
        engine.active_contract().version(),
        filter,
        feed_cards,
        drift_repair,
    )
}

fn summarize_scorecard(
    mode: &str,
    backend: &str,
    model: Option<String>,
    ocsf_version: &str,
    filter: Option<String>,
    feeds: Vec<FeedScorecard>,
    drift_repair: Option<DriftRepairScorecard>,
) -> BenchmarkScorecard {
    let total = feeds.len();
    let denom = total.max(1) as f64;

    let all_5_gates_passed_count = feeds.iter().filter(|f| f.all_5_gates_pass).count();
    let true_non_base_5_gate_passed_count = feeds
        .iter()
        .filter(|f| f.all_5_gates_pass && f.actual_class_uids.iter().any(|&uid| uid != 0))
        .count();
    let vacuum_base_event_pass_count =
        all_5_gates_passed_count.saturating_sub(true_non_base_5_gate_passed_count);
    let exact_pass_and_class_match_count = feeds
        .iter()
        .filter(|f| f.all_5_gates_pass && f.class_match)
        .count();
    let gate_pass_wrong_count = feeds
        .iter()
        .filter(|f| f.all_5_gates_pass && (!f.class_match || !f.required_fields_missed.is_empty()))
        .count();
    let holdouts: Vec<&HoldoutCard> = feeds.iter().filter_map(|f| f.holdout.as_ref()).collect();
    let holdout_evaluated_count = holdouts.len();
    let holdout_exact_pass_count = holdouts.iter().filter(|h| h.exact_pass).count();
    let holdout_gate_pass_wrong_count =
        holdouts.iter().filter(|h| h.gates_pass && !h.exact_pass).count();
    let gate1_vrl_pass_count = feeds.iter().filter(|f| f.gate1_vrl).count();
    let gate2_schema_pass_count = feeds.iter().filter(|f| f.gate2_schema).count();
    let gate3_semantic_pass_count = feeds.iter().filter(|f| f.gate3_semantic).count();
    let gate4_golden_pass_count = feeds.iter().filter(|f| f.gate4_golden).count();
    let gate5_coverage_pass_count = feeds.iter().filter(|f| f.gate5_coverage).count();
    let format_match_count = feeds.iter().filter(|f| f.format_match).count();
    let class_match_count = feeds.iter().filter(|f| f.class_match).count();
    let class_overlap_count = feeds.iter().filter(|f| f.class_overlap).count();

    let avg_weighted_coverage_pct =
        round1(feeds.iter().map(|f| f.weighted_coverage_pct).sum::<f64>() / denom);
    let avg_required_fields_hit_pct =
        round1(feeds.iter().map(|f| f.required_fields_hit_pct).sum::<f64>() / denom);
    let avg_synth_compile_ms =
        round2(feeds.iter().map(|f| f.synth_compile_ms).sum::<f64>() / denom);
    let avg_exec_us_per_event =
        round2(feeds.iter().map(|f| f.exec_us_per_event).sum::<f64>() / denom);

    let mut sorted_ms: Vec<f64> = feeds.iter().map(|f| f.synth_compile_ms).collect();
    sorted_ms.sort_by(|a, b| a.total_cmp(b));
    let p95_synth_compile_ms = if sorted_ms.is_empty() {
        0.0
    } else {
        let idx = (((sorted_ms.len() as f64) * 0.95).ceil() as usize)
            .saturating_sub(1)
            .min(sorted_ms.len() - 1);
        round2(sorted_ms[idx])
    };

    let mut grouped: BTreeMap<String, Vec<&FeedScorecard>> = BTreeMap::new();
    for card in &feeds {
        grouped.entry(card.category.clone()).or_default().push(card);
    }

    let mut by_category = BTreeMap::new();
    for (cat, items) in grouped {
        let n = items.len();
        let d = n.max(1) as f64;
        let passed = items.iter().filter(|f| f.all_5_gates_pass).count();
        by_category.insert(
            cat,
            CategorySummary {
                total_feeds: n,
                all_5_gates_passed: passed,
                pass_rate_pct: round1((passed as f64 / d) * 100.0),
                format_matched: items.iter().filter(|f| f.format_match).count(),
                class_matched: items.iter().filter(|f| f.class_match).count(),
                class_overlap: items.iter().filter(|f| f.class_overlap).count(),
                avg_weighted_coverage_pct: round1(
                    items.iter().map(|f| f.weighted_coverage_pct).sum::<f64>() / d,
                ),
                avg_required_fields_hit_pct: round1(
                    items.iter().map(|f| f.required_fields_hit_pct).sum::<f64>() / d,
                ),
                avg_synth_compile_ms: round2(
                    items.iter().map(|f| f.synth_compile_ms).sum::<f64>() / d,
                ),
                avg_exec_us_per_event: round2(
                    items.iter().map(|f| f.exec_us_per_event).sum::<f64>() / d,
                ),
            },
        );
    }

    let total_input_tokens: u64 = feeds.iter().map(|f| f.input_tokens).sum();
    let total_output_tokens: u64 = feeds.iter().map(|f| f.output_tokens).sum();
    let total_cache_read_tokens: u64 = feeds.iter().map(|f| f.cache_read_tokens).sum();
    let total_cache_creation_tokens: u64 = feeds.iter().map(|f| f.cache_creation_tokens).sum();
    let total_llm_calls: u64 = feeds.iter().map(|f| f.llm_calls).sum();
    let avg_distinct_ocsf_paths_mapped = round1(
        feeds
            .iter()
            .map(|f| f.distinct_ocsf_paths_mapped as f64)
            .sum::<f64>()
            / denom,
    );

    BenchmarkScorecard {
        mode: mode.to_string(),
        backend: backend.to_string(),
        model,
        ocsf_version: ocsf_version.to_string(),
        filter,
        total_feeds: total,
        all_5_gates_passed_count,
        all_5_gates_pass_rate_pct: round1((all_5_gates_passed_count as f64 / denom) * 100.0),
        true_non_base_5_gate_passed_count,
        true_non_base_5_gate_pass_rate_pct: round1(
            (true_non_base_5_gate_passed_count as f64 / denom) * 100.0,
        ),
        vacuum_base_event_pass_count,
        exact_pass_and_class_match_count,
        gate1_vrl_pass_count,
        gate2_schema_pass_count,
        gate3_semantic_pass_count,
        gate4_golden_pass_count,
        gate5_coverage_pass_count,
        format_match_count,
        class_match_count,
        class_overlap_count,
        avg_weighted_coverage_pct,
        avg_required_fields_hit_pct,
        avg_synth_compile_ms,
        p95_synth_compile_ms,
        avg_exec_us_per_event,
        total_input_tokens,
        total_output_tokens,
        total_cache_read_tokens,
        total_cache_creation_tokens,
        total_llm_calls,
        avg_distinct_ocsf_paths_mapped,
        gate_pass_wrong_count,
        holdout_evaluated_count,
        holdout_exact_pass_count,
        holdout_gate_pass_wrong_count,
        by_category,
        feeds,
        drift_repair,
    }
}

fn truncate_note(s: &str, max_chars: usize) -> String {
    let single_line: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if single_line.chars().count() <= max_chars {
        single_line
    } else {
        let prefix: String = single_line.chars().take(max_chars.saturating_sub(3)).collect();
        format!("{prefix}...")
    }
}

fn yn(b: bool) -> &'static str {
    if b {
        "PASS"
    } else {
        "FAIL"
    }
}

fn print_markdown_scorecard(sc: &BenchmarkScorecard) {
    println!(
        "\n## `ocsf-forge` Torture Benchmark Scorecard ({}, backend=`{}`, ocsf={})\n",
        sc.mode, sc.backend, sc.ocsf_version
    );
    if let Some(model) = &sc.model {
        println!("- **Model:** `{model}`");
    }
    println!(
        "- **All 5 Gates Passed (Raw Verifier):** {}/{} ({:.1}%) — **True Non-Base-Event Passes:** {}/{} ({:.1}%), **Base-Event Vacuum Passes (`class_uid=[0]`):** {}, **5-Gate + Exact Class Match:** {}/{}",
        sc.all_5_gates_passed_count,
        sc.total_feeds,
        sc.all_5_gates_pass_rate_pct,
        sc.true_non_base_5_gate_passed_count,
        sc.total_feeds,
        sc.true_non_base_5_gate_pass_rate_pct,
        sc.vacuum_base_event_pass_count,
        sc.exact_pass_and_class_match_count,
        sc.total_feeds,
    );
    println!(
        "- **Gate Breakdown:** G1_VRL={}/{} | G2_Schema={}/{} | G3_Semantic={}/{} | G4_Golden={}/{} | G5_Coverage={}/{}",
        sc.gate1_vrl_pass_count,
        sc.total_feeds,
        sc.gate2_schema_pass_count,
        sc.total_feeds,
        sc.gate3_semantic_pass_count,
        sc.total_feeds,
        sc.gate4_golden_pass_count,
        sc.total_feeds,
        sc.gate5_coverage_pass_count,
        sc.total_feeds,
    );
    println!(
        "- **Format Match:** {}/{} | **Exact Class Match:** {}/{} | **Class Overlap:** {}/{}",
        sc.format_match_count,
        sc.total_feeds,
        sc.class_match_count,
        sc.total_feeds,
        sc.class_overlap_count,
        sc.total_feeds,
    );
    println!(
        "- **Avg Coverage:** {:.1}% | **Avg Required Fields Hit:** {:.1}% | **Avg Distinct OCSF Paths:** {:.1} | **Avg Synth+Compile:** {:.2} ms (p95 {:.2} ms) | **Avg Exec:** {:.2} us/event",
        sc.avg_weighted_coverage_pct,
        sc.avg_required_fields_hit_pct,
        sc.avg_distinct_ocsf_paths_mapped,
        sc.avg_synth_compile_ms,
        sc.p95_synth_compile_ms,
        sc.avg_exec_us_per_event,
    );
    println!(
        "- **Token Usage:** input={} | output={} | cache_read={} | cache_create={} | llm_calls={}\n",
        sc.total_input_tokens,
        sc.total_output_tokens,
        sc.total_cache_read_tokens,
        sc.total_cache_creation_tokens,
        sc.total_llm_calls,
    );

    println!("### Per-Category Summary\n");
    println!("| Category | Feeds | 5-Gate Pass | Format Match | Exact Class | Avg Cov % | Req Fields % | Avg Synth ms | Avg Exec us/ev |");
    println!("|---|---:|---:|---:|---:|---:|---:|---:|---:|");
    for (cat, cs) in &sc.by_category {
        println!(
            "| `{}` | {} | {}/{} ({:.1}%) | {}/{} | {}/{} | {:.1}% | {:.1}% | {:.2} | {:.2} |",
            cat,
            cs.total_feeds,
            cs.all_5_gates_passed,
            cs.total_feeds,
            cs.pass_rate_pct,
            cs.format_matched,
            cs.total_feeds,
            cs.class_matched,
            cs.total_feeds,
            cs.avg_weighted_coverage_pct,
            cs.avg_required_fields_hit_pct,
            cs.avg_synth_compile_ms,
            cs.avg_exec_us_per_event,
        );
    }

    println!("\n### Per-Feed Results\n");
    println!("| # | Feed ID | Cat | Format (Det/Exp) | Classes (Act/Exp) | G1 | G2 | G3 | G4 | G5 | All5 | Cov% | Req% | Paths | InTok | OutTok | CacheRd | Calls | ms | us/ev | Failure Codes |");
    println!("|---:|---|---|---|---|---|---|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|");
    for (idx, f) in sc.feeds.iter().enumerate() {
        let codes = if f.failure_codes.is_empty() {
            "-".to_string()
        } else {
            f.failure_codes
                .iter()
                .take(3)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        };
        println!(
            "| {} | `{}` | `{}` | `{}`/`{}` | `{:?}`/`{:?}` | {} | {} | {} | {} | {} | **{}** | {:.1} | {:.1} | {} | {} | {} | {} | {} | {:.1} | {:.1} | {} |",
            idx + 1,
            f.id,
            f.category,
            f.format_detected,
            f.expected_format,
            f.actual_class_uids,
            f.expected_class_uids,
            yn(f.gate1_vrl),
            yn(f.gate2_schema),
            yn(f.gate3_semantic),
            yn(f.gate4_golden),
            yn(f.gate5_coverage),
            yn(f.all_5_gates_pass),
            f.weighted_coverage_pct,
            f.required_fields_hit_pct,
            f.distinct_ocsf_paths_mapped,
            f.input_tokens,
            f.output_tokens,
            f.cache_read_tokens,
            f.llm_calls,
            f.synth_compile_ms,
            f.exec_us_per_event,
            codes,
        );
    }

    if let Some(dr) = &sc.drift_repair {
        println!("\n### Feed #40 Drift-Repair Benchmark (`{}`)\n", dr.feed_id);
        println!(
            "- **v1 Baseline:** 5-Gates={} | Coverage={:.1}%",
            yn(dr.v1_all_5_gates_pass),
            dr.v1_weighted_coverage_pct
        );
        println!(
            "- **v2 Repaired (`repair_on_drift_with_prior_ir`):** 5-Gates={} | Coverage={:.1}% | v2 Req Fields={:.1}% | Latency={:.2} ms",
            yn(dr.v2_all_5_gates_pass),
            dr.v2_weighted_coverage_pct,
            dr.v2_required_fields_hit_pct,
            dr.repair_ms
        );
        println!(
            "- **Golden Gate:** {}/{} passed | **v1 Field Retention (>=90%):** {:.1}% ({}) | **Promotion Allowed:** {}",
            dr.golden_passed,
            dr.golden_total,
            dr.v1_field_retention_pct,
            yn(dr.retention_gate_passed),
            yn(dr.promotion_allowed)
        );
        if !dr.dropped_v1_fields.is_empty() {
            println!("- **Dropped v1 Fields:** {:?}", dr.dropped_v1_fields);
        }
        if !dr.regression_errors.is_empty() {
            println!("- **Regression Errors:** {:?}", dr.regression_errors);
        }
    }
}

fn print_live_vs_deterministic_diff(live: &BenchmarkScorecard, det: &BenchmarkScorecard) {
    let det_by_id: BTreeMap<&str, &FeedScorecard> =
        det.feeds.iter().map(|f| (f.id.as_str(), f)).collect();
    let mut flipped_pass = Vec::new();
    let mut flipped_fail = Vec::new();

    for lf in &live.feeds {
        if let Some(df) = det_by_id.get(lf.id.as_str()) {
            if lf.all_5_gates_pass && !df.all_5_gates_pass {
                flipped_pass.push(lf.id.clone());
            } else if !lf.all_5_gates_pass && df.all_5_gates_pass {
                flipped_fail.push(lf.id.clone());
            }
        }
    }

    println!("\n### Live LLM vs Deterministic Baseline Comparison\n");
    println!("| Metric | Deterministic | Live (`{}`) | Delta |", live.model.as_deref().unwrap_or("unknown"));
    println!("|---|---:|---:|---:|");
    println!(
        "| All 5 Gates Pass Rate | {:.1}% | {:.1}% | {:+.1}% |",
        det.all_5_gates_pass_rate_pct,
        live.all_5_gates_pass_rate_pct,
        live.all_5_gates_pass_rate_pct - det.all_5_gates_pass_rate_pct
    );
    println!(
        "| Avg Weighted Coverage | {:.1}% | {:.1}% | {:+.1}% |",
        det.avg_weighted_coverage_pct,
        live.avg_weighted_coverage_pct,
        live.avg_weighted_coverage_pct - det.avg_weighted_coverage_pct
    );
    println!(
        "| Avg Required Fields Hit | {:.1}% | {:.1}% | {:+.1}% |",
        det.avg_required_fields_hit_pct,
        live.avg_required_fields_hit_pct,
        live.avg_required_fields_hit_pct - det.avg_required_fields_hit_pct
    );
    println!("- **Feeds Flipped FAIL -> PASS ({}):** {:?}", flipped_pass.len(), flipped_pass);
    println!("- **Feeds Flipped PASS -> FAIL ({}):** {:?}", flipped_fail.len(), flipped_fail);
}

fn sanitize_model_filename(model: &str) -> String {
    let mut sanitized: String = model
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    while sanitized.contains("..") {
        sanitized = sanitized.replace("..", "_");
    }
    let trimmed = sanitized.trim_matches(|c| c == '_' || c == '.');
    if trimmed.is_empty() {
        "custom_model".to_string()
    } else {
        trimmed.to_string()
    }
}

fn build_single_provider_backend<F>(
    provider: &str,
    model: &str,
    base_url: Option<String>,
    api_key: Option<String>,
    timeout_secs: u64,
    lookup: &F,
) -> Result<Arc<dyn SynthesizerBackend>>
where
    F: Fn(&str) -> Option<String>,
{
    let get = |k: &str| lookup(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    let norm_provider = provider.trim().to_ascii_lowercase();
    let model = model.trim();
    if model.is_empty() && norm_provider != "offline" && norm_provider != "deterministic" {
        bail!(
            "FORGE_BENCH_MODEL is required for live provider '{provider}' (zero hardcoded LLM names)"
        );
    }

    match norm_provider.as_str() {
        "offline" | "deterministic" => Ok(Arc::new(DeterministicBackend)),
        "openai" | "openai-compat" | "ollama" | "vllm" | "llamacpp" | "llama.cpp" | "local"
        | "melod" => {
            let resolved_url = match base_url.filter(|u| !u.trim().is_empty()) {
                Some(u) => u,
                None if norm_provider == "openai" || norm_provider == "openai-compat" => {
                    "https://api.openai.com/v1".to_string()
                }
                None => {
                    bail!(
                        "FORGE_BENCH_BASE_URL is required for provider '{provider}' (e.g. http://127.0.0.1:11434/v1)"
                    );
                }
            };
            let key = api_key
                .filter(|k| !k.trim().is_empty())
                .or_else(|| get("OPENAI_API_KEY"));
            if key.is_none() && resolved_url.starts_with("https://api.openai.com") {
                bail!("FORGE_BENCH_API_KEY or OPENAI_API_KEY is required for OpenAI cloud API");
            }
            Ok(Arc::new(OpenAiCompatBackend::new(
                resolved_url,
                key,
                model,
                timeout_secs,
            )))
        }
        "anthropic" | "claude" => {
            let key = api_key
                .filter(|k| !k.trim().is_empty())
                .or_else(|| get("ANTHROPIC_API_KEY"))
                .ok_or_else(|| {
                    anyhow!("FORGE_BENCH_API_KEY or ANTHROPIC_API_KEY is required for provider '{provider}'")
                })?;
            let resolved_url = base_url
                .filter(|u| !u.trim().is_empty())
                .unwrap_or_else(|| "https://api.anthropic.com".to_string());
            Ok(Arc::new(AnthropicBackend::new(
                resolved_url,
                key,
                model,
                timeout_secs,
            )))
        }
        "gemini" | "google" => {
            let key = api_key
                .filter(|k| !k.trim().is_empty())
                .or_else(|| get("GEMINI_API_KEY"))
                .ok_or_else(|| {
                    anyhow!("FORGE_BENCH_API_KEY or GEMINI_API_KEY is required for provider '{provider}'")
                })?;
            let resolved_url = base_url
                .filter(|u| !u.trim().is_empty())
                .unwrap_or_else(|| "https://generativelanguage.googleapis.com/v1beta".to_string());
            Ok(Arc::new(GeminiBackend::new(
                resolved_url,
                key,
                model,
                timeout_secs,
            )))
        }
        other => bail!(
            "unsupported FORGE_BENCH_PROVIDER '{other}'; expected one of: openai, openai-compat, ollama, vllm, local, melod, anthropic, gemini, escalating, offline"
        ),
    }
}

/// Construct a 100% provider/model-agnostic live synthesis backend purely from env vars.
fn build_live_backend_from_lookup<F>(lookup: F) -> Result<(Arc<dyn SynthesizerBackend>, String)>
where
    F: Fn(&str) -> Option<String>,
{
    let get = |k: &str| lookup(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    let provider = get("FORGE_BENCH_PROVIDER").ok_or_else(|| {
        anyhow!("FORGE_BENCH_PROVIDER is required for live benchmark (e.g. openai, ollama, anthropic, gemini, escalating)")
    })?;
    let timeout_secs = get("FORGE_BENCH_TIMEOUT_SECS")
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_LIVE_TIMEOUT_SECS);

    if provider.eq_ignore_ascii_case("escalating") {
        let primary_provider = get("FORGE_BENCH_PRIMARY_PROVIDER")
            .unwrap_or_else(|| "offline".to_string());
        let primary_model = get("FORGE_BENCH_PRIMARY_MODEL")
            .or_else(|| get("FORGE_BENCH_MODEL"))
            .unwrap_or_default();
        let primary = build_single_provider_backend(
            &primary_provider,
            &primary_model,
            get("FORGE_BENCH_PRIMARY_BASE_URL").or_else(|| get("FORGE_BENCH_BASE_URL")),
            get("FORGE_BENCH_PRIMARY_API_KEY").or_else(|| get("FORGE_BENCH_API_KEY")),
            timeout_secs,
            &lookup,
        )?;

        let fb_provider = get("FORGE_BENCH_FALLBACK_PROVIDER").ok_or_else(|| {
            anyhow!("FORGE_BENCH_FALLBACK_PROVIDER is required when FORGE_BENCH_PROVIDER=escalating")
        })?;
        let fb_model = get("FORGE_BENCH_FALLBACK_MODEL").ok_or_else(|| {
            anyhow!("FORGE_BENCH_FALLBACK_MODEL is required when FORGE_BENCH_PROVIDER=escalating")
        })?;
        let fallback = build_single_provider_backend(
            &fb_provider,
            &fb_model,
            get("FORGE_BENCH_FALLBACK_BASE_URL"),
            get("FORGE_BENCH_FALLBACK_API_KEY"),
            timeout_secs,
            &lookup,
        )?;
        let label = if primary_model.is_empty() {
            format!("{primary_provider}_to_{fb_model}")
        } else {
            format!("{primary_model}_to_{fb_model}")
        };
        return Ok((EscalatingBackend::new(primary, Some(fallback)).into_arc(), label));
    }

    let model = get("FORGE_BENCH_MODEL").ok_or_else(|| {
        anyhow!("FORGE_BENCH_MODEL is required for live benchmark (zero hardcoded LLM names)")
    })?;
    let primary = build_single_provider_backend(
        &provider,
        &model,
        get("FORGE_BENCH_BASE_URL"),
        get("FORGE_BENCH_API_KEY"),
        timeout_secs,
        &lookup,
    )?;

    // Optional automatic escalation when FORGE_BENCH_FALLBACK_PROVIDER + FORGE_BENCH_FALLBACK_MODEL are set.
    if let (Some(fb_provider), Some(fb_model)) = (
        get("FORGE_BENCH_FALLBACK_PROVIDER"),
        get("FORGE_BENCH_FALLBACK_MODEL"),
    ) {
        let fallback = build_single_provider_backend(
            &fb_provider,
            &fb_model,
            get("FORGE_BENCH_FALLBACK_BASE_URL"),
            get("FORGE_BENCH_FALLBACK_API_KEY"),
            timeout_secs,
            &lookup,
        )?;
        let label = format!("{model}_to_{fb_model}");
        return Ok((EscalatingBackend::new(primary, Some(fallback)).into_arc(), label));
    }

    Ok((primary, model))
}

#[test]
fn corpus_integrity_and_zero_pii_hygiene() {
    let (dir, is_custom_dir) = resolve_corpus_dir_from_lookup(|k| std::env::var(k).ok());
    let feeds = load_corpus_feeds_from(&dir, BenchSuite::All, None)
        .expect("corpus must load cleanly");
    if is_custom_dir {
        assert!(!feeds.is_empty(), "custom corpus dir {} is empty", dir.display());
    } else {
        assert!(
            feeds.len() >= 40,
            "expected at least 40 benchmark feeds, got {}",
            feeds.len()
        );
    }

    let min_samples = if is_custom_dir { 3 } else { 6 };
    let mut seen_ids = BTreeSet::new();
    let mut categories: BTreeMap<String, usize> = BTreeMap::new();
    let secret_regex = Regex::new(
        r"(AKIA[0-9A-Z]{16}|sk-[a-zA-Z0-9]{20,}|ghp_[a-zA-Z0-9]{20,}|AIza[0-9A-Za-z\-_]{35}|BEGIN (RSA|EC|OPENSSH) PRIVATE KEY)",
    )
    .expect("valid secret regex");

    let mut drift_feeds = 0usize;
    for feed in &feeds {
        assert!(
            seen_ids.insert(feed.id.clone()),
            "duplicate corpus feed id: {}",
            feed.id
        );
        assert!(!feed.vendor.trim().is_empty(), "{}: empty vendor", feed.id);
        assert!(
            !feed.description.trim().is_empty(),
            "{}: empty description",
            feed.id
        );
        assert!(
            !feed.expected_class_uids.is_empty(),
            "{}: empty expected_class_uids",
            feed.id
        );
        assert!(
            !feed.required_ocsf_fields.is_empty(),
            "{}: empty required_ocsf_fields",
            feed.id
        );
        assert!(
            feed.samples.len() >= min_samples,
            "{}: expected >= {} varied samples, got {}",
            feed.id,
            min_samples,
            feed.samples.len()
        );
        for s in &feed.samples {
            assert!(
                !secret_regex.is_match(s),
                "{}: sample triggered secret hygiene regex",
                feed.id
            );
        }
        if let Some(v2) = &feed.drift_v2_samples {
            assert!(
                v2.len() >= 6,
                "{}: drift_v2_samples must have >= 6 samples",
                feed.id
            );
            for s in v2 {
                assert!(
                    !secret_regex.is_match(s),
                    "{}: drift_v2_sample triggered secret hygiene regex",
                    feed.id
                );
            }
            drift_feeds += 1;
        }
        *categories.entry(feed.category.clone()).or_insert(0) += 1;
    }

    if !is_custom_dir {
        assert_eq!(
            categories.len(),
            5,
            "expected all 5 categories, got {:?}",
            categories
        );
        assert!(
            drift_feeds >= 1,
            "expected at least 1 paired drift_v2_samples benchmark feed"
        );
    }
}

#[test]
fn enterprise_corpus_integrity_and_zero_pii_hygiene() {
    let dir = enterprise_corpus_dir();
    let feeds = load_corpus_feeds_from(&dir, BenchSuite::Enterprise, None)
        .expect("enterprise corpus must load cleanly");
    assert!(
        feeds.len() >= 1190,
        "expected >= 1190 enterprise benchmark feeds, got {}",
        feeds.len()
    );
    let mut seen_ids = BTreeSet::new();
    let secret_regex = Regex::new(
        r"(AKIA[0-9A-Z]{16}|sk-[a-zA-Z0-9]{20,}|ghp_[a-zA-Z0-9]{20,}|AIza[0-9A-Za-z\-_]{35}|BEGIN (RSA|EC|OPENSSH) PRIVATE KEY)",
    )
    .expect("valid secret regex");
    for feed in &feeds {
        assert!(
            seen_ids.insert(feed.id.clone()),
            "duplicate enterprise corpus feed id: {}",
            feed.id
        );
        assert!(!feed.vendor.trim().is_empty(), "{}: empty vendor", feed.id);
        assert!(
            !feed.expected_class_uids.is_empty(),
            "{}: empty expected_class_uids",
            feed.id
        );
        assert!(
            feed.samples.len() >= 6,
            "{}: expected >= 6 varied samples, got {}",
            feed.id,
            feed.samples.len()
        );
        for s in &feed.samples {
            assert!(
                !secret_regex.is_match(s),
                "{}: enterprise sample triggered secret hygiene regex",
                feed.id
            );
        }
    }
}

#[test]
fn corpus_dir_and_suite_env_resolution() {
    let (default_dir, is_custom) = resolve_corpus_dir_from_lookup(|_| None);
    assert!(!is_custom);
    assert!(default_dir.ends_with("benchmarks/corpus"));
    assert_eq!(
        resolve_bench_suite_from_lookup(false, |_| None).expect("default suite"),
        BenchSuite::Core40
    );
    assert_eq!(
        resolve_bench_suite_from_lookup(false, |k| (k == "FORGE_BENCH_SUITE").then(|| "all".into()))
            .expect("explicit all suite"),
        BenchSuite::All
    );
    assert_eq!(
        resolve_bench_suite_from_lookup(false, |k| {
            (k == "FORGE_BENCH_SUITE").then(|| "enterprise".into())
        })
        .expect("explicit enterprise suite"),
        BenchSuite::Enterprise
    );
    assert_eq!(
        resolve_bench_suite_from_lookup(false, |k| {
            (k == "FORGE_BENCH_SUITE").then(|| "complete".into())
        })
        .expect("explicit complete suite"),
        BenchSuite::Complete
    );

    let (custom_dir, is_custom2) = resolve_corpus_dir_from_lookup(|k| {
        (k == "FORGE_BENCH_CORPUS_DIR").then(|| "/tmp/forge-full-corpus".into())
    });
    assert!(is_custom2);
    assert_eq!(custom_dir, PathBuf::from("/tmp/forge-full-corpus"));
    assert_eq!(
        resolve_bench_suite_from_lookup(true, |_| None).expect("custom dir defaults to all"),
        BenchSuite::All
    );
    assert!(
        resolve_bench_suite_from_lookup(false, |k| {
            (k == "FORGE_BENCH_SUITE").then(|| "bogus".into())
        })
        .is_err()
    );

    assert!(is_core40_filename(Path::new("01_syslog_rfc3164_sshd.json")));
    assert!(is_core40_filename(Path::new("40_vendor_drift_v1_to_v2_repair.json")));
    assert!(!is_core40_filename(Path::new("41_crowdsec_apache2_logs.json")));
    assert!(!is_core40_filename(Path::new("115_splunk_auditd.json")));
}

#[test]
fn live_backend_env_resolution_is_provider_and_model_agnostic() {
    // 1. Missing FORGE_BENCH_MODEL must fail fast (no silent hardcoded LLM name).
    let missing_model = build_live_backend_from_lookup(|k| match k {
        "FORGE_BENCH_PROVIDER" => Some("openai".to_string()),
        "FORGE_BENCH_BASE_URL" => Some("http://127.0.0.1:11434/v1".to_string()),
        _ => None,
    });
    assert!(missing_model.is_err(), "missing model must error");

    // 2. Local OpenAI-compatible (Ollama/vLLM) works without API key.
    let (local_b, local_m) = build_live_backend_from_lookup(|k| match k {
        "FORGE_BENCH_PROVIDER" => Some("openai".to_string()),
        "FORGE_BENCH_BASE_URL" => Some("http://127.0.0.1:11434/v1".to_string()),
        "FORGE_BENCH_MODEL" => Some("local-coder-test".to_string()),
        _ => None,
    })
    .expect("local OpenAI-compat config should resolve");
    assert_eq!(local_b.name(), "openai-compat");
    assert_eq!(local_m, "local-coder-test");

    // 3. Anthropic + Gemini + Escalating resolve cleanly from env vars.
    let (anth_b, _) = build_live_backend_from_lookup(|k| match k {
        "FORGE_BENCH_PROVIDER" => Some("anthropic".to_string()),
        "FORGE_BENCH_MODEL" => Some("custom-anthropic-model".to_string()),
        "FORGE_BENCH_API_KEY" => Some("test-key-synthetic".to_string()),
        _ => None,
    })
    .expect("anthropic config should resolve");
    assert_eq!(anth_b.name(), "anthropic");

    let (gem_b, _) = build_live_backend_from_lookup(|k| match k {
        "FORGE_BENCH_PROVIDER" => Some("gemini".to_string()),
        "FORGE_BENCH_MODEL" => Some("custom-gemini-model".to_string()),
        "FORGE_BENCH_API_KEY" => Some("test-key-synthetic".to_string()),
        _ => None,
    })
    .expect("gemini config should resolve");
    assert_eq!(gem_b.name(), "gemini");

    let (esc_b, esc_label) = build_live_backend_from_lookup(|k| match k {
        "FORGE_BENCH_PROVIDER" => Some("escalating".to_string()),
        "FORGE_BENCH_PRIMARY_PROVIDER" => Some("offline".to_string()),
        "FORGE_BENCH_FALLBACK_PROVIDER" => Some("openai".to_string()),
        "FORGE_BENCH_FALLBACK_BASE_URL" => Some("http://127.0.0.1:8000/v1".to_string()),
        "FORGE_BENCH_FALLBACK_MODEL" => Some("fallback-model-x".to_string()),
        _ => None,
    })
    .expect("escalating config should resolve");
    assert!(esc_b.escalation_pair().is_some());
    assert_eq!(esc_label, "offline_to_fallback-model-x");

    // 4. Model filename sanitizer blocks path traversal and separator characters.
    let safe = sanitize_model_filename("../../org/model:14b");
    assert!(!safe.contains(".."));
    assert!(!safe.contains('/'));
    assert!(!safe.contains(':'));
    assert_eq!(safe, "org_model_14b");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deterministic_40_feed_torture_benchmark() {
    let (corpus_path, is_custom_dir) = resolve_corpus_dir_from_lookup(|k| std::env::var(k).ok());
    let suite = resolve_bench_suite_from_lookup(is_custom_dir, |k| std::env::var(k).ok())
        .expect("invalid FORGE_BENCH_SUITE");
    let filter = std::env::var("FORGE_BENCH_FILTER")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let feeds = load_corpus_feeds_from(&corpus_path, suite, filter.as_deref())
        .expect("load torture benchmark corpus");
    assert!(!feeds.is_empty(), "benchmark filter matched zero feeds");
    let is_core40_default = suite == BenchSuite::Core40 && !is_custom_dir;
    if is_core40_default && filter.is_none() {
        assert_eq!(feeds.len(), 40, "core40 suite must contain 40 feeds");
    }

    let default_workers = std::thread::available_parallelism()
        .map(|n| n.get().clamp(1, 4))
        .unwrap_or(1);
    let concurrency = std::env::var("FORGE_BENCH_CONCURRENCY")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default_workers);

    let engine = Arc::new(ForgeEngine::offline(ForgeConfig::default()));
    let scorecard = execute_benchmark(
        "deterministic",
        None,
        filter.clone(),
        engine,
        &feeds,
        concurrency,
    )
    .await;

    print_markdown_scorecard(&scorecard);

    let write_results = std::env::var("FORGE_BENCH_WRITE_RESULTS")
        .ok()
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    if write_results && filter.is_none() {
        let out_dir = results_dir();
        fs::create_dir_all(&out_dir).expect("create benchmarks/results dir");
        let filename = if is_custom_dir {
            "deterministic_external_scorecard.json"
        } else if suite == BenchSuite::Enterprise {
            "deterministic_enterprise_scorecard.json"
        } else if suite == BenchSuite::Complete {
            "deterministic_complete_scorecard.json"
        } else if suite == BenchSuite::All {
            "deterministic_all_scorecard.json"
        } else {
            "deterministic_scorecard.json"
        };
        let out_path = out_dir.join(filename);
        let pretty = serde_json::to_string_pretty(&scorecard).expect("serialize scorecard");
        fs::write(&out_path, format!("{pretty}\n")).expect("write scorecard JSON");
        println!("\nWrote scorecard JSON: {}", out_path.display());
    }

    println!(
        "\nR3 forge ground truth: gate_pass_wrong={} holdout_evaluated={} holdout_exact_pass={} holdout_gate_pass_wrong={}",
        scorecard.gate_pass_wrong_count,
        scorecard.holdout_evaluated_count,
        scorecard.holdout_exact_pass_count,
        scorecard.holdout_gate_pass_wrong_count
    );
    // Round 3 #5 CI floors (R2 B1): wrong-but-green parsers and held-out ground truth.
    if filter.is_none() && !is_custom_dir {
        let floors = match suite {
            BenchSuite::Core40 => Some((CORE40_MAX_GATE_PASS_WRONG, CORE40_MIN_HOLDOUT_EXACT_PASS)),
            BenchSuite::All => Some((ALL120_MAX_GATE_PASS_WRONG, ALL120_MIN_HOLDOUT_EXACT_PASS)),
            _ => None,
        };
        if let Some((max_wrong, min_holdout)) = floors {
            assert!(
                scorecard.gate_pass_wrong_count <= max_wrong,
                "{} parsers pass every gate but miss ground truth (ceiling {max_wrong})",
                scorecard.gate_pass_wrong_count
            );
            assert!(
                scorecard.holdout_exact_pass_count >= min_holdout,
                "held-out exact ground-truth passes {} < floor {min_holdout}",
                scorecard.holdout_exact_pass_count
            );
        }
    }

    // Honest regression invariants (enforced on unfiltered core40 baseline run):
    if is_core40_default && filter.is_none() {
        assert_eq!(scorecard.total_feeds, 40);
        assert!(
            scorecard.drift_repair.is_some(),
            "feed #40 drift-repair benchmark must execute"
        );
        assert!(
            scorecard.gate1_vrl_pass_count >= DETERMINISTIC_MIN_GATE1_VRL_PASS,
            "deterministic VRL compile regression: {}/40 < floor {}",
            scorecard.gate1_vrl_pass_count,
            DETERMINISTIC_MIN_GATE1_VRL_PASS
        );
        assert!(
            scorecard.true_non_base_5_gate_passed_count >= DETERMINISTIC_MIN_TRUE_NON_BASE_PASS,
            "deterministic true non-Base-Event 5-Gate pass regression: {}/40 < floor {}",
            scorecard.true_non_base_5_gate_passed_count,
            DETERMINISTIC_MIN_TRUE_NON_BASE_PASS
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires FORGE_BENCH_LIVE=1"]
async fn live_llm_torture_benchmark() {
    let live_enabled = std::env::var("FORGE_BENCH_LIVE")
        .ok()
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    assert!(
        live_enabled,
        "set FORGE_BENCH_LIVE=1 along with FORGE_BENCH_PROVIDER and FORGE_BENCH_MODEL to run live LLM benchmark"
    );

    let (backend, model_label) = build_live_backend_from_lookup(|k| std::env::var(k).ok())
        .expect("invalid live benchmark backend configuration");

    let max_rounds = std::env::var("FORGE_BENCH_MAX_ROUNDS")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_LIVE_MAX_ROUNDS);
    let filter = std::env::var("FORGE_BENCH_FILTER")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let concurrency = std::env::var("FORGE_BENCH_CONCURRENCY")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(1);

    let (corpus_path, is_custom_dir) = resolve_corpus_dir_from_lookup(|k| std::env::var(k).ok());
    let suite = resolve_bench_suite_from_lookup(is_custom_dir, |k| std::env::var(k).ok())
        .expect("invalid FORGE_BENCH_SUITE");
    let feeds = load_corpus_feeds_from(&corpus_path, suite, filter.as_deref())
        .expect("load torture benchmark corpus");
    assert!(!feeds.is_empty(), "FORGE_BENCH_FILTER matched zero feeds");

    let config = ForgeConfig {
        max_rounds,
        ..ForgeConfig::default()
    };
    let engine = Arc::new(ForgeEngine::with_backend(config, backend));
    let scorecard = execute_benchmark(
        "live",
        Some(model_label.clone()),
        filter,
        engine,
        &feeds,
        concurrency,
    )
    .await;

    print_markdown_scorecard(&scorecard);

    let det_path = results_dir().join("deterministic_scorecard.json");
    if let Ok(det_raw) = fs::read_to_string(&det_path) {
        if let Ok(det_sc) = serde_json::from_str::<BenchmarkScorecard>(&det_raw) {
            print_live_vs_deterministic_diff(&scorecard, &det_sc);
        }
    }

    let out_dir = results_dir();
    fs::create_dir_all(&out_dir).expect("create benchmarks/results dir");
    let filename = format!("live_{}_scorecard.json", sanitize_model_filename(&model_label));
    let out_path = out_dir.join(filename);
    let pretty = serde_json::to_string_pretty(&scorecard).expect("serialize live scorecard");
    fs::write(&out_path, format!("{pretty}\n")).expect("write live scorecard JSON");
    println!("\nWrote live scorecard JSON: {}", out_path.display());
}
