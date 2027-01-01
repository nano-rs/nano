// SPDX-License-Identifier: AGPL-3.0-or-later
//! Round 3 #5 gates (R2 B1, B2, B3): a parser must not pass when
//! - a conditional router branch is taken by no sample (an injected rule waiting for its
//!   trigger, or untested behavior), or
//! - a produced class is missing the fields that define it (the class is likely wrong).

use ocsf_forge::cegis::{ForgeConfig, ForgeEngine};
use ocsf_forge::ir::BranchMatch;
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

fn has_code(report: &ocsf_forge::VerificationReport, code: &str) -> bool {
    report.errors.iter().any(|d| d.code == code)
}

#[tokio::test]
async fn r3_5_injected_dead_branch_and_wrong_class_are_refused() {
    ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
    let samples = corpus_samples("01_syslog_rfc3164_sshd.json");
    let engine = ForgeEngine::offline(ForgeConfig::default());
    let art = engine.forge(&samples, None).await.expect("forge sshd");
    assert!(art.verification.passed, "baseline must pass: {:?}", art.verification.errors);
    assert!(!has_code(&art.verification, "IR_BRANCH_UNEXERCISED"));

    // B2: a hand-edited IR with one extra conditional branch that sends events naming
    // 10.9.9.9 to Base Event. No sample names that address, so the branch is never taken.
    let mut evil = art.ir.clone();
    let mut b = evil.router.branches[0].clone();
    b.name = "injected_quarantine".to_string();
    b.class_uid = 0;
    b.class_name = "Base Event".to_string();
    b.match_values.clear();
    b.match_conditions = vec![BranchMatch::RegexMatch {
        pattern: r"10\.9\.9\.9".to_string(),
        field_path: None,
    }];
    evil.router.branches.insert(0, b);
    let vrl = compile_ir_to_vrl(&evil).expect("compile the edited IR");
    let report = verify_parser(&art.profile, &evil, &vrl, &samples);
    assert!(!report.passed, "an unexercised injected branch must not pass");
    assert!(has_code(&report, "IR_BRANCH_UNEXERCISED"), "{:?}", report.errors);
    assert!(!report.gate4_linter_ok);

    // B1: the same parser moved to HTTP Activity, whose defining fields (a method or a URL)
    // the sshd source never carries.
    let mut wrong = art.ir.clone();
    for br in &mut wrong.router.branches {
        if br.class_uid == 3002 {
            br.class_uid = 4002;
            br.class_name = "HTTP Activity".to_string();
            br.category_uid = 4;
            br.category_name = "Network Activity".to_string();
        }
    }
    {
        let vrl = compile_ir_to_vrl(&wrong).expect("compile the reclassified IR");
        let report = verify_parser(&art.profile, &wrong, &vrl, &samples);
        assert!(!report.passed, "a class whose key fields are missing must not pass");
        assert!(
            report
                .errors
                .iter()
                .any(|d| d.code == "CLASS_KEY_FIELD_MISSING" && d.attribute_path.contains("http_request")),
            "{:?}",
            report.errors
        );
    }
}
