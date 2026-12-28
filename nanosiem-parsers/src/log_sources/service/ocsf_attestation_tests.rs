// SPDX-License-Identifier: AGPL-3.0-or-later

use super::*;

fn ran(output: serde_json::Value) -> ParserTestResult {
    ParserTestResult {
        input: "x".into(),
        success: true,
        output: Some(output),
        error: None,
        extracted_field_count: 0,
        schema_validation: None,
    }
}

#[test]
fn ocsf_validation_does_not_run_after_vrl_failure() {
    let failed = ParserTestResult {
        input: "x".into(),
        success: false,
        output: None,
        error: Some("abort".into()),
        extracted_field_count: 0,
        schema_validation: None,
    };
    let result = apply_ocsf_validation(failed);
    assert!(result.schema_validation.is_none());
    assert_eq!(result.error.as_deref(), Some("abort"));
}

#[test]
fn invalid_ocsf_output_fails_the_sample_with_structured_paths() {
    let result = apply_ocsf_validation(ran(serde_json::json!({"class_uid": 4002, "bogus": 1})));
    assert!(!result.success);
    let validation = result.schema_validation.expect("OCSF result");
    assert!(validation.errors.iter().any(|e| e.attribute_path == "bogus"));
    assert!(result.error.unwrap().starts_with("OCSF validation failed: "));
}

#[test]
fn valid_ocsf_output_passes_after_vrl_success() {
    let result = apply_ocsf_validation(ran(serde_json::json!({
        "activity_id": 3, "category_uid": 4, "class_uid": 4002, "type_uid": 400203,
        "severity_id": 1, "time": 1786406400000_i64,
        "metadata": {"product": {"name": "nano"}, "version": crate::parsers::ocsf_validation_version()},
        "http_request": {"http_method": "GET", "url": {"path": "/"}}
    })));
    assert!(result.success, "{:?}", result.error);
    assert!(result.schema_validation.unwrap().valid);
}

#[test]
fn sample_receipt_is_framed_and_order_sensitive() {
    let ab = ocsf_samples_sha256(&["a".into(), "b".into()]);
    assert_ne!(ab, ocsf_samples_sha256(&["b".into(), "a".into()]));
    assert_ne!(ab, ocsf_samples_sha256(&["ab".into()]));
    assert_eq!(ab.len(), 64);
}

#[test]
fn parser_receipt_changes_when_enabled_extension_changes() {
    let v = "1.9.0";
    let base = ocsf_parser_sha256(v, ". = {}", false, Some("ignored"));
    assert_eq!(base, ocsf_parser_sha256(v, ". = {}", false, Some("other")), "disabled extension is not part of the generation");
    let on = ocsf_parser_sha256(v, ". = {}", true, Some(".a = 1"));
    assert_ne!(base, on);
    assert_ne!(on, ocsf_parser_sha256(v, ". = {}", true, Some(".a = 2")));
    assert_ne!(base, ocsf_parser_sha256("2.0.0", ". = {}", false, None), "contract version is bound");
}

#[test]
fn sample_limits_are_enforced() {
    assert!(check_sample_limits(&vec!["x".to_string(); OCSF_MAX_SAMPLES]).is_ok());
    assert!(check_sample_limits(&vec!["x".to_string(); OCSF_MAX_SAMPLES + 1]).is_err());
    assert!(check_sample_limits(&["x".repeat(OCSF_MAX_SAMPLE_BYTES + 1)]).is_err());
}

#[test]
fn attestation_status_distinguishes_current_stale_and_none() {
    let at = chrono::Utc::now();
    assert_eq!(attestation_status(None, "1.9.0", "p").status, OcsfAttestationState::None);
    let receipt = |v: &str, p: &str| Some((v.to_string(), p.to_string(), 2, at));
    let current = attestation_status(receipt("1.9.0", "p"), "1.9.0", "p");
    assert_eq!(current.status, OcsfAttestationState::Current);
    assert_eq!(current.sample_count, Some(2));
    assert_eq!(attestation_status(receipt("1.9.0", "q"), "1.9.0", "p").status, OcsfAttestationState::Stale);
    assert_eq!(attestation_status(receipt("1.8.0", "p"), "1.9.0", "p").status, OcsfAttestationState::Stale);
}

/// The gate's two-batch run (one compile per stage) must produce what the
/// interactive per-sample chain does: extension over the parser's output,
/// with stage-indexed errors.
#[tokio::test]
async fn extension_runs_as_one_batch_over_parser_outputs() {
    let validator = crate::parsers::VrlValidator::new();
    let parser = r#"
if .message == "bad" { abort }
.a = 1
.parsed = string!(.message)
"#;
    let extension = r#"
if .parsed == "ext-bad" { .b = to_int!(.parsed) } else { .b = 2 }
"#;
    let samples = vec!["ok".to_string(), "ext-bad".to_string(), "ok2".to_string()];
    let results = run_ocsf_samples(&validator, parser, Some(extension), &samples)
        .await
        .expect("batch run");
    assert_eq!(results.len(), 3);
    for index in [0, 2] {
        let output = results[index].output.as_ref().expect("output");
        assert_eq!(output["a"], 1);
        assert_eq!(output["b"], 2, "extension ran on the parser's output");
        assert_eq!(output["parsed"], samples[index].as_str());
        // Not an OCSF event, so the contract check (not VRL) fails it.
        assert!(results[index].schema_validation.is_some());
    }
    assert!(!results[1].success);
    assert!(
        results[1].error.as_deref().unwrap_or("").starts_with("stage 1:"),
        "{:?}",
        results[1].error
    );

    let chained = run_ocsf_samples(&validator, parser, None, &samples).await.unwrap();
    assert!(chained[0].output.as_ref().unwrap().get("b").is_none());
}

/// NAN-5406: the publish/deploy gate compiles each stage ONCE for the whole
/// sample set, never once per sample: N samples cost one parser compile and
/// one extension compile.
#[tokio::test]
async fn the_gate_compiles_each_stage_once_whatever_the_sample_count() {
    use crate::parsers::test_sandbox::compile_counter;
    let validator = crate::parsers::VrlValidator::new();
    // Unique sources: the counter is keyed by program text and shared by
    // every test in this process.
    let parser = "# nan5406-parser-compile-once\n.parsed = string!(.message)";
    let extension = "# nan5406-extension-compile-once\n.ext = 1";
    let samples: Vec<String> = (0..25).map(|i| format!("sample {i}")).collect();
    let results = run_ocsf_samples(&validator, parser, Some(extension), &samples)
        .await
        .expect("gate run");
    assert_eq!(results.len(), samples.len());
    assert!(results.iter().all(|r| r.output.as_ref().is_some_and(|o| o["ext"] == 1)));
    assert_eq!(compile_counter::count(parser), 1, "one parser compile for {} samples", samples.len());
    assert_eq!(compile_counter::count(extension), 1, "one extension compile");

    let parser_only = "# nan5406-parser-only-compile-once\n.parsed = string!(.message)";
    run_ocsf_samples(&validator, parser_only, None, &samples).await.expect("gate run");
    assert_eq!(compile_counter::count(parser_only), 1);
}

/// NAN-5889 review (P1): a stored Nano Pipe plan is recognised by its marker
/// alone, valid or broken, so the pre-job check never compiles it and never
/// mistakes a broken plan for a parser missing its OCSF receipt.
#[test]
fn a_pipe_plan_is_recognised_without_compiling_it() {
    let header = crate::parsers::pipe::HEADER;
    assert!(is_stored_pipe_plan(&format!("{header}{{\"version\":2}}\nnot the body")));
    assert!(is_stored_pipe_plan(&format!("{header}not json at all")));
    assert!(!is_stored_pipe_plan(".parsed = true"));
    assert!(!is_stored_pipe_plan(&format!("# a comment\n{header}")));
}

/// Interactive batch VRL testing compiles each stage ONCE across all samples
/// and respects the optional `validate_ocsf` toggle.
#[tokio::test]
async fn interactive_batch_vrl_compiles_once_and_respects_validate_ocsf() {
    use crate::parsers::test_sandbox::compile_counter;
    let validator = crate::parsers::VrlValidator::new();
    let parser = "# interactive-batch-parser-compile-once\nif .message == \"boom\" { abort }\n.parsed = string!(.message)";
    let extension = "# interactive-batch-ext-compile-once\n.ext_tag = \"ok\"";
    let mut samples: Vec<String> = (0..9).map(|i| format!("evt-{i}")).collect();
    samples.push("boom".to_string());

    let no_ocsf = run_vrl_chain_batch(&validator, parser, Some(extension), &samples, false)
        .await
        .expect("interactive batch without OCSF validation");
    assert_eq!(no_ocsf.len(), 10);
    assert_eq!(compile_counter::count(parser), 1, "parser compiled once for 10 samples");
    assert_eq!(compile_counter::count(extension), 1, "extension compiled once for 9 passing samples");
    for (i, res) in no_ocsf.iter().enumerate().take(9) {
        assert!(res.success, "sample {i} should pass: {:?}", res.error);
        assert!(res.schema_validation.is_none(), "validate_ocsf=false skips OCSF schema check");
        let out = res.output.as_ref().expect("output");
        assert_eq!(out["parsed"], format!("evt-{i}"));
        assert_eq!(out["ext_tag"], "ok");
    }
    assert!(!no_ocsf[9].success);
    assert!(
        no_ocsf[9].error.as_deref().unwrap_or("").starts_with("stage 0:"),
        "expected stage 0 failure: {:?}",
        no_ocsf[9].error
    );

    let ocsf_parser = "# interactive-batch-ocsf-compile-once\n.parsed = string!(.message)";
    let with_ocsf = run_vrl_chain_batch(&validator, ocsf_parser, None, &samples[..3], true)
        .await
        .expect("interactive batch with OCSF validation");
    assert_eq!(compile_counter::count(ocsf_parser), 1);
    assert_eq!(with_ocsf.len(), 3);
    for res in &with_ocsf {
        assert!(!res.success, "non-OCSF object should fail OCSF contract check");
        assert!(res.schema_validation.is_some());
        assert!(res
            .error
            .as_deref()
            .unwrap_or("")
            .starts_with("OCSF validation failed:"));
    }
}

#[test]
fn missing_receipt_error_names_ocsf_sample_logs_field() {
    let first = missing_receipt_error_message(true);
    assert!(
        first.contains("ocsf_sample_logs"),
        "first-publish error must name ocsf_sample_logs: {first}"
    );
    assert!(first.contains("unattested first publish"), "{first}");

    let update = missing_receipt_error_message(false);
    assert!(
        update.contains("ocsf_sample_logs"),
        "change error must name ocsf_sample_logs: {update}"
    );
    assert!(!update.contains("unattested first publish"), "{update}");
}

fn log_source_fixture(parser_vrl: &str) -> LogSource {
    let now = chrono::Utc::now();
    LogSource {
        id: Uuid::now_v7(),
        name: "GCP Logging".into(),
        description: None,
        namespace: "default".into(),
        timezone: "UTC".into(),
        source_type: "gcp_logging".into(),
        dispatch_source_config_id: None,
        dispatch_source_config_type: None,
        parser_vrl: parser_vrl.into(),
        output_fields: None,
        extension_vrl: None,
        extension_enabled: false,
        category: None,
        vendor: None,
        product: None,
        icon: None,
        color: None,
        match_field: None,
        match_pattern: None,
        match_values: Some(vec!["gcp_logging".into()]),
        validated: true,
        validation_error: None,
        deployed: true,
        deployed_at: Some(now),
        first_deployed_at: Some(now),
        enabled: true,
        auto_heal_enabled: true,
        lifecycle_status: "active".into(),
        stale_alert_enabled: false,
        stale_threshold_minutes: 60,
        sampling_ratio: None,
        sampling_exclude_condition: None,
        kind: "log".into(),
        enrich_kind: None,
        enrich_source: None,
        target_table: None,
        normalize_vrl: None,
        source_parser_repository_id: None,
        source_parser_path: None,
        source_parser_linked: false,
        created_at: now,
        updated_at: now,
        pipeline_updated_at: Some(now),
    }
}

#[test]
fn forged_attestation_stamps_current_receipt_for_verified_log_source() {
    let ls = log_source_fixture(".class_uid = 6003");
    let samples = vec![
        r#"{"logName":"projects/p/logs/cloudaudit","severity":"INFO"}"#.to_string(),
        r#"{"logName":"projects/p/logs/syslog","severity":"WARNING"}"#.to_string(),
    ];

    let receipt = compute_forged_ocsf_attestation(&ls, &samples)
        .expect("verified log source with no active extension should receive receipt");
    assert_eq!(receipt.schema_version, crate::parsers::ocsf_validation_version());
    assert_eq!(receipt.parser_sha256, source_parser_sha256(&ls));
    assert_eq!(receipt.sample_sha256, ocsf_samples_sha256(&samples));
    assert_eq!(receipt.sample_count, 2);

    let status = attestation_status(
        Some((
            receipt.schema_version.to_string(),
            receipt.parser_sha256.clone(),
            receipt.sample_count,
            chrono::Utc::now(),
        )),
        crate::parsers::ocsf_validation_version(),
        &source_parser_sha256(&ls),
    );
    assert_eq!(status.status, OcsfAttestationState::Current);
    assert_eq!(status.sample_count, Some(2));
}

#[test]
fn forged_attestation_fails_closed_when_extension_is_active_or_source_ineligible() {
    let samples = vec![r#"{"msg":"ok"}"#.to_string()];

    // Active non-empty extension: Etch never executed extension_vrl, so NEVER stamp.
    let mut with_ext = log_source_fixture(".class_uid = 6003");
    with_ext.extension_enabled = true;
    with_ext.extension_vrl = Some(".custom = \"tag\"".into());
    assert!(
        compute_forged_ocsf_attestation(&with_ext, &samples).is_none(),
        "untested enabled extension_vrl must fail closed and skip receipt"
    );

    // Disabled extension or whitespace-only extension is inactive: still safe to stamp.
    let mut disabled_ext = log_source_fixture(".class_uid = 6003");
    disabled_ext.extension_enabled = false;
    disabled_ext.extension_vrl = Some(".custom = \"ignored\"".into());
    assert!(compute_forged_ocsf_attestation(&disabled_ext, &samples).is_some());

    let mut blank_ext = log_source_fixture(".class_uid = 6003");
    blank_ext.extension_enabled = true;
    blank_ext.extension_vrl = Some("   \n\t ".into());
    assert!(compute_forged_ocsf_attestation(&blank_ext, &samples).is_some());

    // Enrichment source and empty parser VRL fail closed.
    let mut enrich = log_source_fixture(".class_uid = 6003");
    enrich.kind = "enrichment".into();
    assert!(compute_forged_ocsf_attestation(&enrich, &samples).is_none());

    let empty_vrl = log_source_fixture("   ");
    assert!(compute_forged_ocsf_attestation(&empty_vrl, &samples).is_none());

    // Vector SECRET[ syntax is disallowed by vrl_safety -> fail closed on forged attestation too.
    let secret_vrl = log_source_fixture(r#".token = "SECRET[vault.api_key]""#);
    assert!(compute_forged_ocsf_attestation(&secret_vrl, &samples).is_none());

    // Empty / blank / oversized-only sample lists fail closed.
    let ls = log_source_fixture(".class_uid = 6003");
    assert!(compute_forged_ocsf_attestation(&ls, &[]).is_none());
    assert!(compute_forged_ocsf_attestation(&ls, &["   ".to_string()]).is_none());
    assert!(
        compute_forged_ocsf_attestation(&ls, &["x".repeat(OCSF_MAX_SAMPLE_BYTES + 1)]).is_none()
    );
}

#[test]
fn forged_attestation_cleanly_bounds_large_and_oversized_sample_batches() {
    let ls = log_source_fixture(".class_uid = 6003");

    // 200 valid samples -> capped cleanly to OCSF_MAX_SAMPLES (50).
    let many: Vec<String> = (0..200).map(|i| format!(r#"{{"seq":{i}}}"#)).collect();
    let bounded_many = bound_ocsf_samples_for_attestation(&many);
    assert_eq!(bounded_many.len(), OCSF_MAX_SAMPLES);
    assert!(check_sample_limits(&bounded_many).is_ok());
    let receipt = compute_forged_ocsf_attestation(&ls, &many).expect("receipt for 200 samples");
    assert_eq!(receipt.sample_count, OCSF_MAX_SAMPLES as i32);
    assert_eq!(receipt.sample_sha256, ocsf_samples_sha256(&bounded_many));

    // Mixed blank + oversized + valid samples: skips invalid entries, keeps valid ones.
    let mixed = vec![
        "   ".to_string(),
        "a".repeat(OCSF_MAX_SAMPLE_BYTES + 10),
        r#"{"ok":1}"#.to_string(),
        r#"{"ok":2}"#.to_string(),
    ];
    let bounded_mixed = bound_ocsf_samples_for_attestation(&mixed);
    assert_eq!(bounded_mixed.len(), 2);
    assert!(check_sample_limits(&bounded_mixed).is_ok());

    // Total payload byte cap (2 MiB): 20 samples of 200 KiB each (~4 MiB) caps cleanly at 10.
    let chunk = "b".repeat(200 * 1024);
    let heavy = vec![chunk; 20];
    let bounded_heavy = bound_ocsf_samples_for_attestation(&heavy);
    assert_eq!(bounded_heavy.len(), OCSF_MAX_TOTAL_SAMPLE_BYTES / (200 * 1024));
    assert!(check_sample_limits(&bounded_heavy).is_ok());
}
