// SPDX-License-Identifier: AGPL-3.0-or-later

//! 160-Rule Realistic Multi-Vendor SIEM Migration Stress-Test Gauntlet.
//!
//! Runs 160 authentic vendor rules (40 Splunk/ES, 40 Elastic KQL/Lucene/EQL/
//! Threshold/ES|QL/NewTerms, 20 Sentinel KQL, 20 Chronicle YARA-L 2.0,
//! 10 Wazuh XML, 10 QRadar AQL, 7 Datadog, 6 Sumo Logic CSE, 7 Sigma YAML)
//! end-to-end through:
//!   - Real converter + Gate 1 (`nanosiem_core::query::parse_query` + OCSF 1.10.0 oracle)
//!   - Gate 2 (engine synthetic positive + independent ground-truth attack events)
//!   - Gate 3 (engine synthetic negative + independent near-miss benign events, 0 FP)

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::Value;

use nano_migrate::proof_engine::{convert_and_prove_rule, execute_npl_in_process};
use nano_migrate::{ConversionClassification, RuleFormat, VendorKind, VendorRule};
use nanosiem_core::query::{parse_query, strip_comments};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NegativeBenchCase {
    label: String,
    events: Vec<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BenchmarkFixture {
    id: String,
    vendor: VendorKind,
    format: RuleFormat,
    #[allow(dead_code)]
    category: String,
    name: String,
    description: String,
    severity: String,
    raw_rule: String,
    #[serde(default)]
    metadata: Value,
    expected_class_uid: u32,
    #[serde(default)]
    expected_mode: Option<String>,
    #[serde(default)]
    mitre_techniques: Vec<String>,
    positive_events: Vec<Value>,
    negative_cases: Vec<NegativeBenchCase>,
}

#[derive(Default)]
struct VendorScore {
    total: usize,
    gate1_valid: usize,
    class_uid_match: usize,
    gate2_pass: usize,
    gate3_pass: usize,
    false_positives: usize,
    all_three_pass: usize,
    verified_exact: usize,
    adapted_with_notes: usize,
    needs_review: usize,
}

fn load_corpus_160() -> Vec<BenchmarkFixture> {
    let slices = [
        include_str!("../benchmarks/corpus/splunk_40.json"),
        include_str!("../benchmarks/corpus/elastic_40.json"),
        include_str!("../benchmarks/corpus/sentinel_20.json"),
        include_str!("../benchmarks/corpus/chronicle_20.json"),
        include_str!("../benchmarks/corpus/multivendor_40.json"),
    ];
    let mut all = Vec::with_capacity(160);
    for raw in slices {
        let mut batch: Vec<BenchmarkFixture> =
            serde_json::from_str(raw).expect("valid benchmark JSON corpus");
        all.append(&mut batch);
    }
    all
}

#[tokio::test]
async fn benchmark_160_vendor_rule_gauntlet() {
    let corpus = load_corpus_160();
    assert_eq!(corpus.len(), 160, "gauntlet must contain exactly 160 vendor rules");

    let mut per_vendor: BTreeMap<&'static str, VendorScore> = BTreeMap::new();
    let mut failures: Vec<String> = Vec::new();

    for fx in &corpus {
        let vendor_rule = VendorRule {
            vendor: fx.vendor,
            vendor_rule_id: fx.id.clone(),
            name: fx.name.clone(),
            description: Some(fx.description.clone()),
            severity: Some(fx.severity.clone()),
            enabled: true,
            format: fx.format,
            raw_rule: fx.raw_rule.clone(),
            mitre_tactics: Vec::new(),
            mitre_techniques: fx.mitre_techniques.clone(),
            tags: Vec::new(),
            metadata: fx.metadata.clone(),
        };

        let outcome = convert_and_prove_rule(&vendor_rule, None).await;
        let pb = &outcome.proof_bundle;
        let g1 = &pb.gate1_compile;
        let g2 = &pb.gate2_positive;
        let g3 = &pb.gate3_negative;

        let sc = per_vendor.entry(fx.vendor.as_str()).or_default();
        sc.total += 1;

        match outcome.classification {
            ConversionClassification::VerifiedExact => sc.verified_exact += 1,
            ConversionClassification::AdaptedWithNotes => sc.adapted_with_notes += 1,
            ConversionClassification::NeedsReview | ConversionClassification::Pending => {
                sc.needs_review += 1
            }
        }

        let mut rule_errs: Vec<String> = Vec::new();

        // Gate 1: valid nPL parse + valid OCSF 1.10 paths + non-degenerate predicates
        let g1_ok = g1.passed && g1.parse_ok && g1.referenced_fields.len() >= 2;
        if g1_ok {
            sc.gate1_valid += 1;
        } else {
            rule_errs.push(format!(
                "G1 fail: parse_err={:?} unk={:?} udm={:?} sem={:?} fields={:?}",
                g1.parse_error,
                g1.unknown_fields.iter().map(|u| &u.field).collect::<Vec<_>>(),
                g1.legacy_udm_violations,
                g1.semantic_errors,
                g1.referenced_fields
            ));
        }

        let class_ok = g1.referenced_class_uids.contains(&fx.expected_class_uid);
        if class_ok {
            sc.class_uid_match += 1;
        } else {
            rule_errs.push(format!(
                "Class mismatch: expected {}, got {:?}",
                fx.expected_class_uid, g1.referenced_class_uids
            ));
        }

        if let Some(ref exp_mode) = fx.expected_mode {
            if &outcome.detection_mode != exp_mode {
                rule_errs.push(format!(
                    "Mode mismatch: expected {exp_mode}, got {}",
                    outcome.detection_mode
                ));
            }
        }

        // Gate 2 + Gate 3: BOTH engine synthetic proof AND independent ground-truth execution
        let mut g2_ok = g2.passed && g2.matched;
        let mut g3_ok = g3.passed && g3.false_positive_count == 0;
        let mut fp_here = g3.false_positive_count;

        if !g2_ok {
            rule_errs.push(format!("G2 engine fail: {:?}", g2.failure_reason));
        }
        if !g3_ok {
            rule_errs.push(format!(
                "G3 engine fail: fp={} reason={:?}",
                g3.false_positive_count, g3.failure_reason
            ));
        }

        if g1.parse_ok {
            let parsed = parse_query(&strip_comments(&outcome.converted_npl))
                .expect("Gate 1 verified parse");

            // Independent ground-truth positive attack evaluation
            match execute_npl_in_process(&parsed, &fx.positive_events) {
                Ok(exec) => {
                    if !exec.matched {
                        g2_ok = false;
                        rule_errs.push("G2 ground-truth POSITIVE attack events did NOT match converted nPL".into());
                    }
                }
                Err(e) => {
                    g2_ok = false;
                    rule_errs.push(format!("G2 ground-truth exec error: {e}"));
                }
            }

            // Independent ground-truth near-miss benign evaluation (0 FP required)
            for neg in &fx.negative_cases {
                match execute_npl_in_process(&parsed, &neg.events) {
                    Ok(exec) => {
                        if exec.matched {
                            g3_ok = false;
                            fp_here += 1;
                            rule_errs.push(format!(
                                "G3 ground-truth FALSE POSITIVE on benign case `{}`",
                                neg.label
                            ));
                        }
                    }
                    Err(e) => {
                        g3_ok = false;
                        rule_errs.push(format!("G3 ground-truth exec error on `{}`: {e}", neg.label));
                    }
                }
            }
        } else {
            g2_ok = false;
            g3_ok = false;
        }

        if g2_ok {
            sc.gate2_pass += 1;
        }
        if g3_ok {
            sc.gate3_pass += 1;
        }
        sc.false_positives += fp_here;

        if g1_ok && class_ok && g2_ok && g3_ok && rule_errs.is_empty() {
            sc.all_three_pass += 1;
        } else {
            failures.push(format!(
                "[{}] ({}) {}\n  RAW: {}\n  NPL: {}\n  ERR: {}",
                fx.id,
                fx.vendor.as_str(),
                fx.name,
                fx.raw_rule.replace('\n', " "),
                outcome.converted_npl,
                rule_errs.join(" | ")
            ));
        }
    }

    // Print comprehensive per-vendor quantitative scorecard
    println!("\n=========================================================================================================");
    println!("  nano-migrate 160-RULE MULTI-VENDOR STRESS-TEST GAUNTLET SCORECARD");
    println!("=========================================================================================================");
    println!(
        "{:<12} {:>5} {:>8} {:>7} {:>8} {:>8} {:>5} {:>10} {:>7} {:>7} {:>7}",
        "Vendor", "Total", "G1-Valid", "ClassOK", "G2-Fire", "G3-NoFP", "FP", "All-3-Pass", "Exact", "Adapt", "Review"
    );
    println!("---------------------------------------------------------------------------------------------------------");

    let mut tot = VendorScore::default();
    for (vendor, s) in &per_vendor {
        println!(
            "{:<12} {:>5} {:>8} {:>7} {:>8} {:>8} {:>5} {:>6}/{:<3} {:>7} {:>7} {:>7}",
            vendor,
            s.total,
            s.gate1_valid,
            s.class_uid_match,
            s.gate2_pass,
            s.gate3_pass,
            s.false_positives,
            s.all_three_pass,
            s.total,
            s.verified_exact,
            s.adapted_with_notes,
            s.needs_review
        );
        tot.total += s.total;
        tot.gate1_valid += s.gate1_valid;
        tot.class_uid_match += s.class_uid_match;
        tot.gate2_pass += s.gate2_pass;
        tot.gate3_pass += s.gate3_pass;
        tot.false_positives += s.false_positives;
        tot.all_three_pass += s.all_three_pass;
        tot.verified_exact += s.verified_exact;
        tot.adapted_with_notes += s.adapted_with_notes;
        tot.needs_review += s.needs_review;
    }
    println!("---------------------------------------------------------------------------------------------------------");
    println!(
        "{:<12} {:>5} {:>8} {:>7} {:>8} {:>8} {:>5} {:>6}/{:<3} {:>7} {:>7} {:>7}",
        "TOTAL",
        tot.total,
        tot.gate1_valid,
        tot.class_uid_match,
        tot.gate2_pass,
        tot.gate3_pass,
        tot.false_positives,
        tot.all_three_pass,
        tot.total,
        tot.verified_exact,
        tot.adapted_with_notes,
        tot.needs_review
    );
    println!("=========================================================================================================");

    if !failures.is_empty() {
        println!("\n--- DETAILED FAILURES ({}) ---", failures.len());
        for f in &failures {
            println!("{f}\n");
        }
    }

    // Strict acceptance bars:
    assert_eq!(tot.total, 160, "expected 160 total rules");
    assert_eq!(
        tot.gate1_valid, 160,
        "100% (160/160) of rules MUST produce syntactically valid nPL + valid OCSF 1.10 paths (got {}/160)",
        tot.gate1_valid
    );
    assert_eq!(
        tot.false_positives, 0,
        "ZERO false positives required across all 160 rules (got {})",
        tot.false_positives
    );
    assert!(
        tot.all_three_pass >= 152,
        "At least 95% (152/160) MUST pass all 3 gates with ground-truth proof (got {}/160)",
        tot.all_three_pass
    );
}
