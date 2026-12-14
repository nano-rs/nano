// SPDX-License-Identifier: AGPL-3.0-or-later
//! Round 3 adversarial review, lane a6: bypasses of CLASS_KEY_FIELD_MISSING and
//! IR_BRANCH_UNEXERCISED (round 3 #5). `r3_bug_*` FAIL while a wrong parser still passes.

use ocsf_forge::cegis::{ForgeConfig, ForgeEngine};
use ocsf_forge::ir::{BranchMatch, FieldBinding, GoldenSample, OcsfParserIr, TransformOp};
use ocsf_forge::verifier::verify_parser;
use ocsf_forge::vrl_compiler::compile_ir_to_vrl;
use serde_json::Value;
use std::path::Path;

fn corpus_samples(file: &str) -> Vec<String> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("benchmarks/corpus").join(file);
    let v: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    v["samples"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().map(str::to_string).unwrap_or_else(|| s.to_string()))
        .collect()
}

async fn baseline() -> (ocsf_forge::types::ForgeArtifact, Vec<String>) {
    let samples = corpus_samples("01_syslog_rfc3164_sshd.json");
    let engine = ForgeEngine::offline(ForgeConfig::default());
    let art = engine.forge(&samples, None).await.expect("forge sshd");
    assert!(art.verification.passed, "baseline must pass: {:?}", art.verification.errors);
    (art, samples)
}

fn verify(art: &ocsf_forge::types::ForgeArtifact, ir: &OcsfParserIr, samples: &[String]) -> ocsf_forge::VerificationReport {
    let vrl = compile_ir_to_vrl(ir).expect("compile edited IR");
    verify_parser(&art.profile, ir, &vrl, samples)
}

/// The injected-branch test from r3_forge_gates, plus ONE golden sample (part of the IR the
/// synthesizer / editor supplies) that takes the branch. The gate counts goldens as coverage.
#[tokio::test]
async fn r3_bug_golden_sample_in_the_ir_unlocks_an_injected_branch() {
    let (art, samples) = baseline().await;
    let mut evil = art.ir.clone();
    let mut b = evil.router.branches[0].clone();
    b.name = "injected_quarantine".to_string();
    b.class_uid = 0;
    b.class_name = "Base Event".to_string();
    b.match_values.clear();
    b.match_conditions = vec![BranchMatch::RegexMatch { pattern: r"10\.9\.9\.9".to_string(), field_path: None }];
    evil.router.branches.insert(0, b);
    let trigger = samples[0].replace(
        samples[0].split_whitespace().find(|t| t.parse::<std::net::Ipv4Addr>().is_ok()).unwrap_or("10.0.0.1"),
        "10.9.9.9",
    );
    let trigger = if trigger.contains("10.9.9.9") { trigger } else { format!("{} from 10.9.9.9", samples[0]) };
    evil.golden_samples.push(GoldenSample { raw: trigger, expect_class_uid: 0, expect_activity_id: None });
    let report = verify(&art, &evil, &samples);
    println!("passed={} errors={:?}", report.passed, report.errors.iter().map(|d| &d.code).collect::<Vec<_>>());
    assert!(!report.passed, "an injected branch that only the IR's own golden sample reaches must not pass");
}

/// CLASS_KEY_FIELDS lists 9 classes. Moving the sshd parser to a class outside the list
/// (wrong for sshd logons) is not caught by the key-field gate.
#[tokio::test]
async fn r3_bug_unlisted_wrong_class_passes_every_gate() {
    let (art, samples) = baseline().await;
    let mut passed = Vec::new();
    for (uid, name, cat, cat_name) in [
        (3001u32, "Account Change", 3u32, "Identity & Access Management"),
        (3005, "User Access Management", 3, "Identity & Access Management"),
        (6001, "Web Resources Activity", 6, "Application Activity"),
        (4007, "Network File Activity", 4, "Network Activity"),
    ] {
        let mut wrong = art.ir.clone();
        for br in &mut wrong.router.branches {
            if br.class_uid == 3002 {
                br.class_uid = uid;
                br.class_name = name.to_string();
                br.category_uid = cat;
                br.category_name = cat_name.to_string();
            }
        }
        let Ok(vrl) = compile_ir_to_vrl(&wrong) else {
            println!("{uid}: does not compile");
            continue;
        };
        let report = verify_parser(&art.profile, &wrong, &vrl, &samples);
        println!("{uid} {name}: passed={} errors={:?}", report.passed, report.errors.iter().map(|d| (&d.code, &d.attribute_path)).collect::<Vec<_>>());
        if report.passed {
            passed.push(uid);
        }
    }
    assert!(passed.is_empty(), "sshd logons moved to the wrong class still pass every gate: {passed:?}");
}

/// The key field filled with a constant (the same literal on every event, not a source value)
/// still satisfies CLASS_KEY_FIELD_MISSING when the literal is not one of the few rejected ones.
#[tokio::test]
async fn r3_bug_constant_key_field_satisfies_the_gate() {
    let (art, samples) = baseline().await;
    let mut passed = Vec::new();
    for lit in ["N/A", "none", "null", "user"] {
        let mut ir = art.ir.clone();
        for br in &mut ir.router.branches {
            if br.class_uid == 3002 {
                br.bindings.retain(|b| !b.target_path.starts_with("user."));
                br.bindings.push(FieldBinding {
                    target_path: "user.name".to_string(),
                    transform: TransformOp::Constant { value: Value::String(lit.to_string()) },
                    omit_if_empty: true,
                });
            }
        }
        let report = verify(&art, &ir, &samples);
        println!("user.name = {lit:?}: passed={} errors={:?}", report.passed, report.errors.iter().map(|d| &d.code).collect::<Vec<_>>());
        if report.passed {
            passed.push(lit);
        }
    }
    assert!(passed.is_empty(), "constant user.name accepted as the Authentication key field: {passed:?}");
}
