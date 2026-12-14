// SPDX-License-Identifier: AGPL-3.0-or-later

//! Held-Out Blind Vendor Gauntlet — Offline Deterministic + Semantic Correctness Suite.
//!
//! Dynamically loads every fixture in `ocsf-forge/benchmarks/blind_gauntlet/*.json`,
//! runs full `ForgeEngine::offline` synthesis + VRL compilation + 5-Gate verification,
//! executes the compiled VRL against 100% of raw samples, and enforces semantic
//! correctness invariants that structural 5-Gate validation alone cannot catch:
//! - `expected_classes` (all required OCSF `class_uid`s present)
//! - `forbidden_values` (e.g. `cloud.provider != "GCP"|"Unknown"`, `api.operation != "user"`)
//! - `expected_activities` (exact CRUD/auth `activity_id` on matching raw events)
//! - `zero_warnings` (e.g. no `FAB-001` or `SEM004` regressions)
//! - `min_coverage_offline` (entity coverage floor)

use ocsf_forge::cegis::{ForgeConfig, ForgeEngine};
use ocsf_forge::verifier::{compile_vrl_safe, execute_vrl_on_sample};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

#[derive(Debug, Deserialize)]
struct ExpectedActivity {
    raw_contains: String,
    activity_id: u64,
}

#[derive(Debug, Deserialize)]
struct SemanticAssertions {
    #[serde(default)]
    expected_classes: Vec<u64>,
    #[serde(default)]
    forbidden_values: BTreeMap<String, Vec<Value>>,
    #[serde(default)]
    expected_activities: Vec<ExpectedActivity>,
    #[serde(default)]
    zero_warnings: Vec<String>,
    #[serde(default)]
    min_coverage_offline: Option<f64>,
}

#[derive(Debug, Deserialize)]
struct BlindFixture {
    id: String,
    source_hint: String,
    semantic_assertions: SemanticAssertions,
    samples: Vec<String>,
}

fn lookup_dotted<'a>(val: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = val;
    for seg in path.split('.') {
        cur = cur.get(seg)?;
    }
    Some(cur)
}

#[tokio::test]
async fn blind_gauntlet_offline_semantic_invariants() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("benchmarks")
        .join("blind_gauntlet");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", dir.display()))
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    files.sort();
    assert!(
        files.len() >= 20,
        "blind_gauntlet must contain at least 20 vendor fixtures (10 JSON + 10 non-JSON), found {}",
        files.len()
    );

    let engine = ForgeEngine::offline(ForgeConfig::default());
    let mut failures: Vec<String> = Vec::new();

    for path in &files {
        let text = std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let fixture: BlindFixture = serde_json::from_str(&text)
            .unwrap_or_else(|e| panic!("parse {}: {e}", path.display()));

        let artifact = match engine
            .forge(&fixture.samples, Some(&fixture.source_hint))
            .await
        {
            Ok(a) => a,
            Err(e) => {
                failures.push(format!("[{}] forge failed: {e}", fixture.id));
                continue;
            }
        };

        let rep = &artifact.verification;
        if !rep.passed {
            failures.push(format!(
                "[{}] 5-Gate FAIL: errors={:?}",
                fixture.id, rep.errors
            ));
            continue;
        }

        if let Some(min_cov) = fixture.semantic_assertions.min_coverage_offline {
            if rep.entity_coverage_score + 1e-6 < min_cov {
                failures.push(format!(
                    "[{}] coverage {:.1}% < min_coverage_offline {:.1}%",
                    fixture.id,
                    rep.entity_coverage_score * 100.0,
                    min_cov * 100.0
                ));
            }
        }

        for banned_warn in &fixture.semantic_assertions.zero_warnings {
            let matching: Vec<&str> = rep
                .warnings
                .iter()
                .filter(|w| w.code == *banned_warn)
                .map(|w| w.message.as_str())
                .collect();
            if !matching.is_empty() {
                failures.push(format!(
                    "[{}] forbidden warning {banned_warn}: {:?}",
                    fixture.id, matching
                ));
            }
        }

        let compiled = compile_vrl_safe(&artifact.parser_vrl)
            .unwrap_or_else(|e| panic!("[{}] VRL compile failed: {e}", fixture.id));

        let mut seen_classes: BTreeSet<u64> = BTreeSet::new();
        let mut parsed_pairs: Vec<(&str, Value)> = Vec::with_capacity(fixture.samples.len());
        for (idx, raw) in fixture.samples.iter().enumerate() {
            match execute_vrl_on_sample(&compiled.program, raw) {
                Ok(out) => {
                    if let Some(cuid) = out.get("class_uid").and_then(Value::as_u64) {
                        seen_classes.insert(cuid);
                    }
                    parsed_pairs.push((raw.as_str(), out));
                }
                Err(e) => {
                    failures.push(format!("[{}] sample[{idx}] runtime error: {e}", fixture.id));
                }
            }
        }

        for req_class in &fixture.semantic_assertions.expected_classes {
            if !seen_classes.contains(req_class) {
                failures.push(format!(
                    "[{}] missing expected class_uid={req_class}; observed classes={:?}",
                    fixture.id, seen_classes
                ));
            }
        }

        for (idx, (_raw, out)) in parsed_pairs.iter().enumerate() {
            for (dotted_path, banned_vals) in &fixture.semantic_assertions.forbidden_values {
                if let Some(actual) = lookup_dotted(out, dotted_path) {
                    if banned_vals.iter().any(|b| b == actual) {
                        failures.push(format!(
                            "[{}] sample[{idx}] forbidden value at `{dotted_path}` = {actual}",
                            fixture.id
                        ));
                    }
                }
            }
        }

        for exp in &fixture.semantic_assertions.expected_activities {
            let mut matched_any = false;
            for (idx, (raw, out)) in parsed_pairs.iter().enumerate() {
                if raw.contains(&exp.raw_contains) {
                    matched_any = true;
                    let actual_act = out.get("activity_id").and_then(Value::as_u64);
                    if actual_act != Some(exp.activity_id) {
                        failures.push(format!(
                            "[{}] sample[{idx}] matching {:?} expected activity_id={}, got {:?} (class_uid={:?}, api.operation={:?})",
                            fixture.id,
                            exp.raw_contains,
                            exp.activity_id,
                            actual_act,
                            out.get("class_uid"),
                            lookup_dotted(out, "api.operation"),
                        ));
                    }
                }
            }
            if !matched_any {
                failures.push(format!(
                    "[{}] expected_activities selector {:?} matched 0 raw samples",
                    fixture.id, exp.raw_contains
                ));
            }
        }

        eprintln!(
            "BLIND_OFFLINE PASS/CHECK | {:<24} | cov={:5.1}% | unmap={:5.1}% | classes={:?} | warnings={}",
            fixture.id,
            rep.entity_coverage_score * 100.0,
            rep.unmapped_ratio * 100.0,
            seen_classes,
            rep.warnings.len(),
        );
    }

    assert!(
        failures.is_empty(),
        "Blind gauntlet offline failures ({}):\n{}",
        failures.len(),
        failures.join("\n")
    );
}
