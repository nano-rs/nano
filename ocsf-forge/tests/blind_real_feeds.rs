// SPDX-License-Identifier: AGPL-3.0-or-later

//! Blind Real-Feed Integration Test Suite & Multi-Round CEGIS / Drift Auto-Repair Proof Gate.
//! Owned by Worker 4 (`NAN-6006`).

use anyhow::Result;
use async_trait::async_trait;
use ocsf_forge::backend::{SynthesisRequest, SynthesizerBackend};
use ocsf_forge::cegis::{parse_parser_yaml, ForgeConfig, ForgeEngine};
use ocsf_forge::contract::OcsfContract;
use ocsf_forge::ir::{ActivityRule, BranchSpec, FramingSpec, OcsfParserIr, RouterSpec};
use ocsf_forge::types::{DetectedFormat, EnvelopeKind};
use ocsf_forge::verifier::{compile_vrl_safe, execute_vrl_on_sample, safe_vrl_functions};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const REAL_FEEDS_JSON: &str = include_str!("fixtures/real_feeds.json");

fn load_real_feeds() -> BTreeMap<String, Vec<String>> {
    serde_json::from_str(REAL_FEEDS_JSON).expect("tests/fixtures/real_feeds.json must be valid JSON")
}

/// Standalone mock compiler producing realistic OCSF 1.9.0 VRL 0.38 so multi-round CEGIS
/// and golden-sample drift auto-repair execute real VRL compilation + runtime + 5-Gate checks
/// both before and after integration merge.
fn standalone_mock_vrl_compiler(ir: &OcsfParserIr) -> Result<String> {
    if ir.parser_name == "round1_broken_compile" {
        return Ok(
            "x = get_env_var!(\"AWS_SECRET_ACCESS_KEY\")\n. = { \"class_uid\": 0, \"raw_data\": x }\n"
                .to_string(),
        );
    }
    if ir.parser_name == "round1_missing_garbage_fallback" {
        return Ok(
            "raw = string!(.message)\n. = { \"class_uid\": 4002, \"time\": 1732664142375, \"raw_data\": raw }\n"
                .to_string(),
        );
    }
    let class_uid = ir.router.branches.first().map(|b| b.class_uid).unwrap_or(0);
    let (class_name, category_uid, category_name) = match class_uid {
        4002 => ("HTTP Activity", 4, "Network Activity"),
        4001 => ("Network Activity", 4, "Network Activity"),
        _ => ("Base Event", 0, "Uncategorized"),
    };
    let type_uid = class_uid * 100 + 3;
    let ver = &ir.ocsf_version;
    Ok(format!(
        r#"
raw_log = string!(.message)
parsed, err = parse_json(raw_log)
if err != null || !is_object(parsed) {{
    . = {{
        "class_uid": 0,
        "class_name": "Base Event",
        "category_uid": 0,
        "category_name": "Uncategorized",
        "activity_id": 0,
        "activity_name": "Unknown",
        "type_uid": 0,
        "severity_id": 1,
        "severity": "Informational",
        "status_id": 0,
        "status": "Unknown",
        "time": 0,
        "raw_data": raw_log,
        "metadata": {{
            "version": "{ver}",
            "uid": uuid_v4(),
            "product": {{ "name": "Conduit", "vendor_name": "Conduit" }}
        }}
    }}
}} else {{
    p = object!(parsed)
    method = upcase(to_string(p.method) ?? "GET")
    act_id = 3
    act_name = "Get"
    if method == "POST" {{ act_id = 6; act_name = "Post" }}
    if method == "DELETE" {{ act_id = 2; act_name = "Delete" }}
    if method == "PUT" {{ act_id = 7; act_name = "Put" }}
    if method == "HEAD" {{ act_id = 4; act_name = "Head" }}
    t_ms = 1732664142375
    ts_str = to_string(p.timestamp) ?? ""
    ts, terr = parse_timestamp(ts_str, "%+")
    if terr == null {{
        t_ms = to_unix_timestamp(ts, unit: "milliseconds")
    }}
    code = to_int(p.status_code) ?? 200
    status_id = if code >= 200 && code < 400 {{ 1 }} else {{ 2 }}
    status_name = if status_id == 1 {{ "Success" }} else {{ "Failure" }}
    . = {{
        "class_uid": {class_uid},
        "class_name": "{class_name}",
        "category_uid": {category_uid},
        "category_name": "{category_name}",
        "activity_id": act_id,
        "activity_name": act_name,
        "type_uid": ({class_uid} * 100) + act_id,
        "severity_id": 1,
        "severity": "Informational",
        "status_id": status_id,
        "status": status_name,
        "time": t_ms,
        "raw_data": raw_log,
        "metadata": {{
            "version": "{ver}",
            "uid": uuid_v4(),
            "product": {{ "name": "Conduit", "vendor_name": "Conduit" }}
        }},
        "src_endpoint": {{
            "ip": to_string(p.client_ip) ?? "0.0.0.0"
        }},
        "dst_endpoint": {{
            "hostname": to_string(p.host) ?? "unknown.invalid"
        }},
        "http_request": {{
            "http_method": method,
            "url": {{
                "url_string": to_string(p.full_url) ?? "/",
                "hostname": to_string(p.host) ?? "unknown.invalid",
                "path": to_string(p.path) ?? "/"
            }}
        }},
        "http_response": {{
            "code": code
        }},
        "unmapped": p
    }}
    if is_string(p.upstream_addr) {{
        up_parts = split(string!(p.upstream_addr), ":")
        up_host = string(up_parts[0]) ?? ""
        if up_host != "" && (is_ipv4(up_host) || is_ipv6(up_host)) {{
            .dst_endpoint.ip = up_host
        }}
    }}
    if is_integer(p.port) {{
        .dst_endpoint.port = int!(p.port)
        .http_request.url.port = int!(p.port)
    }}
    if is_string(p.scheme) && string!(p.scheme) != "" {{
        .http_request.url.scheme = string!(p.scheme)
    }}
    if is_integer(p.request_bytes) || is_integer(p.response_bytes) {{
        t_obj = {{}}
        if is_integer(p.request_bytes) {{ t_obj.bytes_in = int!(p.request_bytes) }}
        if is_integer(p.response_bytes) {{ t_obj.bytes_out = int!(p.response_bytes) }}
        .traffic = t_obj
    }}
    if is_integer(p.duration_ms) {{
        .duration = int!(p.duration_ms)
    }}
    if {class_uid} == 4001 {{
        . = {{
            "class_uid": 4001,
            "class_name": "Network Activity",
            "category_uid": 4,
            "category_name": "Network Activity",
            "activity_id": 1,
            "activity_name": "Open",
            "type_uid": 400101,
            "severity_id": 1,
            "severity": "Informational",
            "status_id": status_id,
            "status": status_name,
            "time": t_ms,
            "raw_data": raw_log,
            "metadata": {{
                "version": "{ver}",
                "uid": uuid_v4(),
                "product": {{ "name": "Conduit", "vendor_name": "Conduit" }}
            }},
            "src_endpoint": {{ "ip": to_string(p.client_ip) ?? "0.0.0.0" }},
            "dst_endpoint": {{ "hostname": to_string(p.host) ?? "unknown.invalid" }},
            "unmapped": p
        }}
    }}
    _ignore = {type_uid}
}}
"#
    ))
}

fn build_mock_ir(name: &str, class_uid: u32) -> OcsfParserIr {
    OcsfParserIr {
        parser_name: name.to_string(),
        source_type: "conduit_proxy".to_string(),
        vendor_name: "Conduit".to_string(),
        product_name: "Conduit".to_string(),
        ocsf_version: "1.9.0".to_string(),
        framing: FramingSpec {
            envelope: EnvelopeKind::None,
            format: DetectedFormat::Json,
            regex_templates: Vec::new(),
        },
        router: RouterSpec {
            discriminator_path: None,
            discriminator_normalize: None,
            branches: vec![BranchSpec {
                name: "http".to_string(),
                match_values: Vec::new(),
                match_conditions: Vec::new(),
                class_uid,
                class_name: if class_uid == 4002 {
                    "HTTP Activity".to_string()
                } else {
                    "Network Activity".to_string()
                },
                category_uid: 4,
                category_name: "Network Activity".to_string(),
                activity: ActivityRule::Constant {
                    activity_id: 3,
                    activity_name: "Get".to_string(),
                },
                time: None,
                status: None,
                severity_source: None,
                bindings: Vec::new(),
                explicit_profiles: Vec::new(),
            }],
        },
        golden_samples: Vec::new(),
    }
}

struct MultiRoundMockBackend {
    rounds: AtomicUsize,
    diffs_seen: Mutex<Vec<String>>,
}

#[async_trait]
impl SynthesizerBackend for MultiRoundMockBackend {
    fn name(&self) -> &str {
        "multi-round-mock-llm"
    }

    async fn synthesize(&self, req: &SynthesisRequest<'_>) -> Result<OcsfParserIr> {
        let r = self.rounds.fetch_add(1, Ordering::SeqCst) + 1;
        self.diffs_seen
            .lock()
            .unwrap()
            .push(req.counterexample_diff.to_string());
        if r == 1 {
            Ok(build_mock_ir("round1_missing_garbage_fallback", 4002))
        } else {
            Ok(build_mock_ir("conduit_proxy_ocsf_repaired", 4002))
        }
    }
}

struct FixedClassBackend(u32);

#[async_trait]
impl SynthesizerBackend for FixedClassBackend {
    fn name(&self) -> &str {
        "fixed-class-mock-llm"
    }

    async fn synthesize(&self, _req: &SynthesisRequest<'_>) -> Result<OcsfParserIr> {
        Ok(build_mock_ir("conduit_proxy_v2", self.0))
    }
}

#[tokio::test]
async fn cegis_multi_round_repair_and_drift_regression_gate() {
    // The mock compiler stands in for the IR compiler; its output is not recognized as ours.
    ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
    let feeds = load_real_feeds();
    let conduit_samples = feeds
        .get("conduit_proxy")
        .expect("conduit_proxy fixture must exist");

    // Verify safe_vrl_functions blocks get_env_var even in integration tests.
    assert!(!safe_vrl_functions()
        .iter()
        .any(|f| f.identifier() == "get_env_var"));

    // 1. Multi-round CEGIS loop: Round 1 fails Gate 2 -> CounterexampleDiff -> Round 2 passes!
    let mock_backend = Arc::new(MultiRoundMockBackend {
        rounds: AtomicUsize::new(0),
        diffs_seen: Mutex::new(Vec::new()),
    });
    let engine = ForgeEngine::with_backend(
        ForgeConfig {
            max_rounds: 4,
            min_entity_coverage: 0.0,
            ..ForgeConfig::default()
        },
        mock_backend.clone(),
    )
    .with_compiler(standalone_mock_vrl_compiler);

    let artifact = engine
        .forge(conduit_samples, Some("conduit_proxy"))
        .await
        .expect("CEGIS loop should succeed in 2 rounds");

    assert_eq!(
        artifact.rounds_used, 2,
        "must converge on round 2; verification={:?}",
        artifact.verification
    );
    assert!(
        artifact.verification.passed,
        "round 2 artifact must pass all 5 gates; errors={:?}",
        artifact.verification.errors
    );
    assert!(artifact.verification.gate1_compile_ok);
    assert!(artifact.verification.gate2_runtime_ok);
    assert!(artifact.verification.garbage_routed_to_base);
    assert_eq!(artifact.verification.samples_parsed_ok, conduit_samples.len());
    assert_eq!(
        artifact.verification.class_uid_distribution.get(&4002),
        Some(&conduit_samples.len())
    );

    {
        let diffs = mock_backend.diffs_seen.lock().unwrap();
        assert_eq!(diffs.len(), 2);
        assert!(diffs[0].is_empty());
        assert!(diffs[1].contains("GARBAGE_NOT_ROUTED_TO_BASE"));
        assert!(diffs[1].len() <= 2_800, "counterexample_diff must stay < 800 tokens");
    }

    // 2. Golden-Sample Drift Auto-Repair (PASSING: 0 golden regressions -> promotion_allowed=true)
    let existing_yaml = format!(
        "name: conduit_proxy_ocsf\nocsf_version: \"1.9.0\"\nmatch_values:\n  - conduit_proxy\nparser_vrl: |\n  raw = string!(.message)\n  . = {{ \"class_uid\": 4002, \"raw_data\": raw }}\nsamples:\n  - raw: {}\n    expect:\n      class_uid: 4002\n  - raw: {}\n    expect:\n      class_uid: 4002\n",
        serde_json::to_string(&conduit_samples[0]).unwrap(),
        serde_json::to_string(&conduit_samples[3]).unwrap(),
    );
    let drifted_samples = vec![
        r#"{"action":"allow","client_ip":"10.9.8.7","full_url":"https://api.github.com/repos","host":"api.github.com","method":"POST","path":"/repos","status_code":201,"timestamp":"2026-11-27T01:00:00Z","tls_ja4":"t13d1516h2_abc123","geo_asn":"AS36459"}"#
            .to_string(),
    ];

    let ok_drift_engine = ForgeEngine::with_backend(
        ForgeConfig {
            max_rounds: 3,
            min_entity_coverage: 0.0,
            ..ForgeConfig::default()
        },
        Arc::new(FixedClassBackend(4002)),
    )
    .with_compiler(standalone_mock_vrl_compiler);

    let ok_repair = ok_drift_engine
        .repair_on_drift(&existing_yaml, &drifted_samples)
        .await
        .expect("drift repair should succeed");
    assert_eq!(ok_repair.golden_total, 2);
    assert_eq!(ok_repair.golden_passed, 2);
    assert!(
        ok_repair.promotion_allowed,
        "expected promotion_allowed=true, errors={:?} verification={:?}",
        ok_repair.regression_errors, ok_repair.artifact.verification.errors
    );
    assert!(ok_repair.regression_errors.is_empty());

    // 3. Golden-Sample Drift Auto-Repair (REGRESSION: v2 breaks historical class_uid -> BLOCKED!)
    let bad_drift_engine = ForgeEngine::with_backend(
        ForgeConfig {
            max_rounds: 3,
            min_entity_coverage: 0.0,
            ..ForgeConfig::default()
        },
        Arc::new(FixedClassBackend(4001)),
    )
    .with_compiler(standalone_mock_vrl_compiler);

    let bad_repair = bad_drift_engine
        .repair_on_drift(&existing_yaml, &drifted_samples)
        .await
        .expect("drift repair call returns structured regression block");
    assert_eq!(bad_repair.golden_total, 2);
    assert_eq!(bad_repair.golden_passed, 0);
    assert!(!bad_repair.promotion_allowed);
    assert_eq!(bad_repair.regression_errors.len(), 2);
    assert!(bad_repair.regression_errors[0].contains("expected class_uid=4002, got Some(4001)"));
}

#[tokio::test]
async fn blind_real_feeds_end_to_end() {
    let feeds = load_real_feeds();
    let engine = ForgeEngine::offline(ForgeConfig::default());
    let full_contract_active = OcsfContract::global().class_metadata(4002).is_some();

    let single_feed_expectations: &[(&str, u32)] = &[
        ("conduit_proxy", 4002),
        ("sysmon_eid1_proc_create", 1007),
        ("sysmon_eid3_network", 4001),
        ("sysmon_eid22_dns", 4003),
        ("windows_event_4624", 3002),
        ("apache_access", 4002),
        ("aws_cloudtrail", 6003),
    ];

    for (feed_name, expected_class_uid) in single_feed_expectations {
        let samples = feeds
            .get(*feed_name)
            .unwrap_or_else(|| panic!("missing fixture feed {feed_name}"));

        let artifact = engine
            .forge(samples, None)
            .await
            .unwrap_or_else(|e| panic!("ForgeEngine::offline failed on {feed_name}: {e}"));

        // Always-on invariants (pre-merge AND post-merge):
        assert!(
            artifact.verification.gate1_compile_ok,
            "{feed_name}: VRL must compile cleanly under safe_vrl_functions: {:?}",
            artifact.verification.errors
        );
        assert_eq!(artifact.verification.samples_tested, samples.len());
        let compiled = compile_vrl_safe(&artifact.parser_vrl)
            .unwrap_or_else(|e| panic!("{feed_name}: compiled VRL failed safe re-compile: {e}"));
        let first_out = execute_vrl_on_sample(&compiled, &samples[0])
            .unwrap_or_else(|e| panic!("{feed_name}: VRL runtime failed on sample[0]: {e}"));
        assert!(first_out.is_object(), "{feed_name}: output must be JSON object");

        let parsed_yaml = parse_parser_yaml(&artifact.parser_yaml)
            .unwrap_or_else(|e| panic!("{feed_name}: parser_yaml must parse back cleanly: {e}"));
        assert!(!parsed_yaml.parser_vrl.trim().is_empty());

        // Full strict blind proof gate (activates automatically once Workers 1/2/3 merge):
        if full_contract_active {
            assert!(
                artifact.verification.passed,
                "{feed_name}: 5-Gate verification FAILED: errors={:?}\ndiff:\n{}",
                artifact.verification.errors, artifact.verification.counterexample_diff
            );
            assert!(
                artifact.verification.garbage_routed_to_base,
                "{feed_name}: garbage line must route to Base Event"
            );
            assert_eq!(
                artifact.verification.samples_parsed_ok,
                samples.len(),
                "{feed_name}: 100% of samples must parse cleanly"
            );
            assert!(
                artifact.verification.entity_coverage_score >= 0.55,
                "{feed_name}: entity_coverage_score={:.2} < 0.55",
                artifact.verification.entity_coverage_score
            );
            assert!(
                artifact
                    .verification
                    .class_uid_distribution
                    .contains_key(expected_class_uid),
                "{feed_name}: expected class_uid={expected_class_uid} in distribution {:?}",
                artifact.verification.class_uid_distribution
            );
        }
    }

    // Multiplexed Sysmon stream combining EID 1 + EID 3 + EID 22 + mixed EID 5/10:
    let mut combined_sysmon = Vec::new();
    for key in [
        "sysmon_eid1_proc_create",
        "sysmon_eid3_network",
        "sysmon_eid22_dns",
        "sysmon_mixed",
    ] {
        combined_sysmon.extend(feeds.get(key).expect("sysmon fixture exists").iter().cloned());
    }
    let sysmon_artifact = engine
        .forge(&combined_sysmon, None)
        .await
        .expect("combined_sysmon forge should not fail");
    assert!(sysmon_artifact.verification.gate1_compile_ok);

    if full_contract_active {
        assert_eq!(
            sysmon_artifact.profile.discriminator_path,
            Some(vec!["event_id".to_string()]),
            "combined Sysmon must auto-discover event_id discriminator via MI"
        );
        assert!(
            sysmon_artifact.verification.passed,
            "combined Sysmon 5-Gate FAILED: {:?}\n{}",
            sysmon_artifact.verification.errors, sysmon_artifact.verification.counterexample_diff
        );
        for expected_uid in [1007u32, 4001u32, 4003u32] {
            assert!(
                sysmon_artifact
                    .verification
                    .class_uid_distribution
                    .contains_key(&expected_uid),
                "combined Sysmon missing expected class_uid={expected_uid} in {:?}",
                sysmon_artifact.verification.class_uid_distribution
            );
        }

        // End-to-end live drift auto-repair proof on conduit_proxy:
        let conduit_samples = feeds.get("conduit_proxy").unwrap();
        let v1 = engine.forge(conduit_samples, Some("conduit_proxy")).await.unwrap();
        assert!(v1.verification.passed);
        let drifted = vec![
            r#"{"action":"allow","client_ip":"10.1.9.99","full_url":"https://docs.rs/vrl/latest","host":"docs.rs","method":"GET","path":"/vrl/latest","port":443,"request_bytes":120,"response_bytes":8192,"scheme":"https","status_code":200,"timestamp":"2026-11-27T02:00:00.000Z","upstream_addr":"54.230.18.10:443","geo_asn":"AS16509"}"#
                .to_string(),
        ];
        let drift_res = engine
            .repair_on_drift(&v1.parser_yaml, &drifted)
            .await
            .expect("conduit_proxy drift repair should succeed");
        assert!(drift_res.golden_total >= 1);
        assert_eq!(drift_res.golden_passed, drift_res.golden_total);
        assert!(
            drift_res.promotion_allowed,
            "live drift repair failed: regressions={:?} errors={:?}",
            drift_res.regression_errors, drift_res.artifact.verification.errors
        );
    }
}

#[test]
fn cli_binary_profile_synth_and_validate_end_to_end() {
    use std::process::Command;

    let feeds = load_real_feeds();
    let conduit = feeds.get("conduit_proxy").unwrap();
    let tmp = tempfile::tempdir().expect("tempdir");

    let ndjson_path = tmp.path().join("conduit.ndjson");
    std::fs::write(&ndjson_path, conduit.join("\n")).unwrap();

    let bin = env!("CARGO_BIN_EXE_ocsf-forge");

    // 1. `ocsf-forge profile <INPUT> --json`
    let prof_out = Command::new(bin)
        .args(["profile", ndjson_path.to_str().unwrap(), "--json"])
        .output()
        .expect("run ocsf-forge profile");
    assert!(
        prof_out.status.success(),
        "profile failed: {}",
        String::from_utf8_lossy(&prof_out.stderr)
    );
    let prof_json: serde_json::Value = serde_json::from_slice(&prof_out.stdout).unwrap();
    assert_eq!(prof_json["total_samples"], conduit.len());

    // 2. `ocsf-forge synth <INPUT> -o parser.yaml --provider offline --json`
    let out_yaml = tmp.path().join("synth_out.yaml");
    let synth_out = Command::new(bin)
        .args([
            "synth",
            ndjson_path.to_str().unwrap(),
            "-o",
            out_yaml.to_str().unwrap(),
            "--source-type",
            "conduit_proxy",
            "--provider",
            "offline",
            "--max-rounds",
            "2",
            "--json",
        ])
        .output()
        .expect("run ocsf-forge synth");
    assert!(
        synth_out.status.success(),
        "synth failed: {}",
        String::from_utf8_lossy(&synth_out.stderr)
    );
    let synth_json: serde_json::Value = serde_json::from_slice(&synth_out.stdout).unwrap();
    assert_eq!(synth_json["verification"]["gate1_compile_ok"], true);
    assert!(out_yaml.exists());

    // 3. `ocsf-forge validate` succeeds on the real parser.yaml just synthesized by `ocsf-forge synth`!
    let val_ok = Command::new(bin)
        .args(["validate", out_yaml.to_str().unwrap(), "--json"])
        .output()
        .expect("run ocsf-forge validate (synthesized)");
    assert!(
        val_ok.status.success(),
        "validate (synthesized) failed: stdout={} stderr={}",
        String::from_utf8_lossy(&val_ok.stdout),
        String::from_utf8_lossy(&val_ok.stderr)
    );
    let val_json: serde_json::Value = serde_json::from_slice(&val_ok.stdout).unwrap();
    assert_eq!(val_json["passed"], true);
    assert!(val_json["golden_passed"].as_u64().unwrap_or(0) >= 1);
    assert_eq!(val_json["golden_passed"], val_json["golden_total"]);

    // 4. `ocsf-forge validate` rejects unsafe `get_env_var` at Gate 1 with non-zero exit
    let bad_yaml_doc = serde_json::json!({
        "name": "cli_malicious_ocsf",
        "ocsf_version": "1.9.0",
        "parser_vrl": "s = get_env_var!(\"SECRET\")\n. = { \"class_uid\": 0, \"raw_data\": s }\n",
        "samples": [{ "raw": conduit[0], "expect": { "class_uid": 0 } }]
    });
    let bad_yaml_path = tmp.path().join("bad.yaml");
    std::fs::write(&bad_yaml_path, serde_yaml::to_string(&bad_yaml_doc).unwrap()).unwrap();

    let val_bad = Command::new(bin)
        .args(["validate", bad_yaml_path.to_str().unwrap(), "--json"])
        .output()
        .expect("run ocsf-forge validate (malicious)");
    assert!(!val_bad.status.success(), "malicious VRL must fail validation");
    let bad_json: serde_json::Value = serde_json::from_slice(&val_bad.stdout).unwrap();
    assert_eq!(bad_json["passed"], false);
    assert_eq!(bad_json["verification"]["gate1_compile_ok"], false);
}

#[tokio::test]
async fn v2_unseen_six_real_vendor_feeds_pass_all_five_gates_offline() {
    let engine = ForgeEngine::offline(ForgeConfig::default());

    // 1. Fortinet FortiGate: bare `<189>` + split `date` + `time` (NO `eventtime`) + `reason="none"`
    let fortinet = vec![
        r#"<189>date=2024-10-30 time=09:54:00 devname="FGT60F-EDGE" devid="FGT60F0000001234" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=10.10.1.50 srcport=54321 srcintf="lan" dstip=198.51.100.42 dstport=443 dstintf="wan1" sessionid=998877 proto=6 action="accept" policyid=12 policyname="LAN-to-WAN" service="HTTPS" app="SSL" sentbyte=1420 rcvdbyte=8920 sentpkt=12 rcvdpkt=15 duration=30 reason="none" msg="Allowed outbound HTTPS""#.to_string(),
        r#"<189>date=2024-10-30 time=09:54:05 devname="FGT60F-EDGE" devid="FGT60F0000001234" logid="0000000013" type="traffic" subtype="forward" level="warning" vd="root" srcip=10.10.1.51 srcport=54322 srcintf="lan" dstip=203.0.113.99 dstport=22 dstintf="wan1" sessionid=998878 proto=6 action="deny" policyid=99 policyname="Block-SSH" service="SSH" app="SSH" sentbyte=64 rcvdbyte=0 sentpkt=1 rcvdpkt=0 duration=0 reason="none" msg="Blocked outbound SSH""#.to_string(),
        r#"<189>date=2024-10-30 time=09:54:12 devname="FGT60F-EDGE" devid="FGT60F0000001234" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=10.10.1.52 srcport=54323 srcintf="lan" dstip=1.1.1.1 dstport=53 dstintf="wan1" sessionid=998879 proto=17 action="accept" policyid=5 policyname="Allow-DNS" service="DNS" app="DNS" sentbyte=88 rcvdbyte=144 sentpkt=1 rcvdpkt=1 duration=1 reason="none" msg="Allowed DNS""#.to_string(),
    ];

    // 2. Suricata EVE JSON: multi-event (`dns`, `http`, `flow`, `alert`)
    let suricata = vec![
        r#"{"timestamp":"2024-10-30T10:00:01.123456+0000","flow_id":1001,"in_iface":"eth0","event_type":"dns","src_ip":"10.1.2.10","src_port":53111,"dest_ip":"10.1.0.2","dest_port":53,"proto":"UDP","dns":{"type":"answer","rrname":"api.example.com","rrtype":"A","rcode":"NOERROR","rdata":"93.184.216.34"}}"#.to_string(),
        r#"{"timestamp":"2024-10-30T10:00:02.123456+0000","flow_id":1002,"in_iface":"eth0","event_type":"http","src_ip":"10.1.2.11","src_port":54112,"dest_ip":"198.51.100.20","dest_port":80,"proto":"TCP","http":{"hostname":"cdn.example.com","url":"/assets/app.js","http_user_agent":"Mozilla/5.0","http_method":"GET","protocol":"HTTP/1.1","status":200,"length":4096}}"#.to_string(),
        r#"{"timestamp":"2024-10-30T10:00:03.123456+0000","flow_id":1003,"in_iface":"eth0","event_type":"http","src_ip":"10.1.2.12","src_port":54113,"dest_ip":"198.51.100.21","dest_port":443,"proto":"TCP","http":{"hostname":"api.example.com","url":"/v1/login","http_user_agent":"curl/8.5","http_method":"POST","protocol":"HTTP/1.1","status":401,"length":128}}"#.to_string(),
        r#"{"timestamp":"2024-10-30T10:00:04.123456+0000","flow_id":1004,"in_iface":"eth0","event_type":"flow","src_ip":"10.1.2.13","src_port":55114,"dest_ip":"203.0.113.50","dest_port":443,"proto":"TCP","app_proto":"tls","flow":{"pkts_toserver":10,"pkts_toclient":12,"bytes_toserver":1200,"bytes_toclient":8400}}"#.to_string(),
        r#"{"timestamp":"2024-10-30T10:00:05.123456+0000","flow_id":1005,"in_iface":"eth0","event_type":"alert","src_ip":"203.0.113.88","src_port":49152,"dest_ip":"10.1.2.20","dest_port":22,"proto":"TCP","alert":{"action":"allowed","signature_id":2001219,"signature":"ET SCAN Potential SSH Scan","category":"Attempted Information Leak","severity":2}}"#.to_string(),
    ];

    // 3. GitHub Audit Log: `action` discriminator (`user.login`, `repo.create`, `org.add_member`)
    let github_audit = vec![
        r#"{"@timestamp":1730282401000,"action":"user.login","actor":"alice","actor_ip":"198.51.100.10","org":"acme","user":"alice","country_code":"US"}"#.to_string(),
        r#"{"@timestamp":1730282402000,"action":"user.login","actor":"bob","actor_ip":"198.51.100.11","org":"acme","user":"bob","country_code":"US"}"#.to_string(),
        r#"{"@timestamp":1730282403000,"action":"repo.create","actor":"alice","actor_ip":"198.51.100.10","org":"acme","repo":"acme/payments","visibility":"private"}"#.to_string(),
        r#"{"@timestamp":1730282404000,"action":"org.add_member","actor":"alice","actor_ip":"198.51.100.10","org":"acme","repo":"acme/infra","user":"charlie"}"#.to_string(),
    ];

    // 4. Okta System Log: `eventType` vs `displayMessage`, `"version":"0"`, `target[0].displayName`
    let okta = vec![
        r#"{"uuid":"evt-1","published":"2024-10-30T10:10:00.123Z","version":"0","eventType":"user.authentication.sso","displayMessage":"User single sign on to app Salesforce Production Portal","severity":"INFO","outcome":{"result":"SUCCESS","reason":"Verified"},"actor":{"id":"00u1","alternateId":"alice@acme.com","displayName":"Alice Smith"},"client":{"ipAddress":"198.51.100.10","userAgent":{"rawUserAgent":"Mozilla/5.0"},"geographicalContext":{"city":"Boston"}},"target":[{"id":"0oa1","type":"AppInstance","displayName":"Salesforce"}]}"#.to_string(),
        r#"{"uuid":"evt-2","published":"2024-10-30T10:11:00.456Z","version":"0","eventType":"user.authentication.sso","displayMessage":"User single sign on to app Workday HR Management Console","severity":"WARN","outcome":{"result":"FAILURE","reason":"INVALID_CREDENTIALS"},"actor":{"id":"00u2","alternateId":"bob@acme.com","displayName":"Bob Jones"},"client":{"ipAddress":"198.51.100.11","userAgent":{"rawUserAgent":"Mozilla/5.0"},"geographicalContext":{"city":"Austin"}},"target":[{"id":"0oa2","type":"AppInstance","displayName":"Workday"}]}"#.to_string(),
        r#"{"uuid":"evt-3","published":"2024-10-30T10:12:00.789Z","version":"0","eventType":"system.api_token.create","displayMessage":"Create API token for automated CI deployment pipeline","severity":"INFO","outcome":{"result":"SUCCESS"},"actor":{"id":"00u3","alternateId":"admin@acme.com","displayName":"Admin User"},"client":{"ipAddress":"198.51.100.12","geographicalContext":{"city":"Seattle"}},"target":[{"id":"tok-1","type":"Token","displayName":"CI Token"}]}"#.to_string(),
        r#"{"uuid":"evt-4","published":"2024-10-30T10:13:00.999Z","version":"0","eventType":"system.api_token.create","displayMessage":"Create API token for security monitoring integration","severity":"INFO","outcome":{"result":"SUCCESS"},"actor":{"id":"00u4","alternateId":"sec@acme.com","displayName":"Sec Ops"},"client":{"ipAddress":"198.51.100.13","geographicalContext":{"city":"Denver"}},"target":[{"id":"tok-2","type":"Token","displayName":"SIEM Token"}]}"#.to_string(),
    ];

    // 5. CrowdStrike Falcon FDR: `event_simpleName`, `ProcessRollup2` + `SyntheticProcessRollup2` (EqualsAny!),
    //    `NetworkConnectIP4`, `DnsRequest`, fractional-second string `ContextTimeStamp`
    let crowdstrike = vec![
        r#"{"event_simpleName":"ProcessRollup2","ContextTimeStamp":"1730281800.456","ComputerName":"WIN-WKSTN-01","UserName":"alice","ImageFileName":"\\Device\\HarddiskVolume3\\Windows\\System32\\cmd.exe","CommandLine":"cmd.exe /c whoami","RawProcessId":"4120","ParentProcessId":"1800","ParentBaseFileName":"explorer.exe","SHA256HashData":"1cd644b750884906b707419c8f40598c04f1402e4e93cbf4a33f3254846dc870","aid":"a1b2c3","cid":"corp1"}"#.to_string(),
        r#"{"event_simpleName":"SyntheticProcessRollup2","ContextTimeStamp":"1730281801.789","ComputerName":"WIN-WKSTN-02","UserName":"bob","ImageFileName":"\\Device\\HarddiskVolume3\\Windows\\System32\\powershell.exe","CommandLine":"powershell.exe -NoP -Command Get-Date","RawProcessId":"5120","ParentProcessId":"1900","ParentBaseFileName":"cmd.exe","SHA256HashData":"bda9854320005138f08f8968d2c07fddbb3546e8622c9d349ac847b36cce9ab6","aid":"a1b2c4","cid":"corp1"}"#.to_string(),
        r#"{"event_simpleName":"NetworkConnectIP4","ContextTimeStamp":"1730281802.123","ComputerName":"WIN-WKSTN-01","LocalAddressIP4":"10.1.2.3","LocalPort":"51234","RemoteAddressIP4":"198.51.100.42","RemotePort":"443","Protocol":"6","aid":"a1b2c3","cid":"corp1"}"#.to_string(),
        r#"{"event_simpleName":"DnsRequest","ContextTimeStamp":"1730281803.250","ComputerName":"WIN-WKSTN-01","DomainName":"api.github.com","RequestType":"1","IP4Records":"140.82.121.6","aid":"a1b2c3","cid":"corp1"}"#.to_string(),
    ];

    // 6. Cisco ASA Syslog: `%ASA-6-113005` (3002), `%ASA-6-302013` (4001), `%ASA-4-106023` (4001)
    let cisco_asa = vec![
        "<166>Oct 30 09:54:00 fw-asa-01 %ASA-6-113005: AAA user authentication Rejected : reason = AAA failure : server = 10.0.0.10 : user = bob : user IP = 203.0.113.55".to_string(),
        "<166>Oct 30 09:54:01 fw-asa-01 %ASA-6-113004: AAA user authentication Successful : server = 10.0.0.10 : user = alice : user IP = 198.51.100.12".to_string(),
        "<166>Oct 30 09:54:02 fw-asa-01 %ASA-6-302013: Built outbound TCP connection 412345 for outside:198.51.100.10/443 (198.51.100.10/443) to inside:10.1.2.3/54321 (10.1.2.3/54321)".to_string(),
        "<164>Oct 30 09:54:03 fw-asa-01 %ASA-4-106023: Deny tcp src outside:203.0.113.99/55555 dst inside:10.1.2.3/22 by access-group \"outside_in\"".to_string(),
    ];

    let cases: &[(&str, &[String], &[u32])] = &[
        ("fortinet", &fortinet, &[4001]),
        ("suricata", &suricata, &[4003, 4002, 4001]),
        ("github_audit", &github_audit, &[3002, 6003]),
        ("okta", &okta, &[3002, 6003]),
        ("crowdstrike_falcon", &crowdstrike, &[1007, 4001, 4003]),
        ("cisco_asa", &cisco_asa, &[3002, 4001]),
    ];

    for (name, samples, expected_classes) in cases {
        let artifact = engine
            .forge(samples, None)
            .await
            .unwrap_or_else(|e| panic!("{name}: ForgeEngine::offline failed: {e}"));

        assert!(
            artifact.verification.passed,
            "{name}: 5-Gate verification FAILED!\nerrors={:?}\ndiff:\n{}\nvrl:\n{}",
            artifact.verification.errors,
            artifact.verification.counterexample_diff,
            artifact.parser_vrl
        );
        assert!(artifact.verification.gate1_compile_ok, "{name}: gate1");
        assert!(artifact.verification.gate2_runtime_ok, "{name}: gate2");
        assert!(artifact.verification.gate3_contract_ok, "{name}: gate3");
        assert!(artifact.verification.gate4_linter_ok, "{name}: gate4");
        assert!(artifact.verification.gate5_coverage_ok, "{name}: gate5");
        assert!(artifact.verification.garbage_routed_to_base, "{name}: garbage");
        assert_eq!(
            artifact.verification.samples_parsed_ok,
            samples.len(),
            "{name}: 100% samples must parse"
        );
        for expected_uid in *expected_classes {
            assert!(
                artifact
                    .verification
                    .class_uid_distribution
                    .contains_key(expected_uid),
                "{name}: expected class_uid={expected_uid} in distribution {:?}",
                artifact.verification.class_uid_distribution
            );
        }

        // Vendor-specific semantic checks on compiled VRL outputs:
        let compiled = compile_vrl_safe(&artifact.parser_vrl)
            .unwrap_or_else(|e| panic!("{name}: recompile failed: {e}"));
        let outputs: Vec<serde_json::Value> = samples
            .iter()
            .map(|s| execute_vrl_on_sample(&compiled, s).unwrap())
            .collect();

        match *name {
            "fortinet" => {
                assert_eq!(outputs[0]["class_uid"], 4001);
                assert_eq!(outputs[0]["time"], 1_730_282_040_000_i64);
                assert_eq!(outputs[0]["connection_info"]["protocol_name"], "tcp");
                assert_eq!(outputs[0]["firewall_rule"]["uid"], "12");
                assert_eq!(outputs[0]["traffic"]["bytes_in"], 8920);
                assert_eq!(outputs[0]["traffic"]["bytes_out"], 1420);
                assert_eq!(outputs[1]["status_id"], 2);
            }
            "suricata" => {
                assert_eq!(outputs[0]["class_uid"], 4003);
                assert_eq!(outputs[0]["answers"][0]["rdata"], "93.184.216.34");
                assert_eq!(outputs[1]["class_uid"], 4002);
                assert_eq!(outputs[1]["activity_id"], 3); // GET
                assert_eq!(outputs[2]["activity_id"], 6); // POST
                assert_eq!(outputs[3]["class_uid"], 4001);
            }
            "github_audit" => {
                assert_eq!(outputs[0]["class_uid"], 3002);
                assert!(outputs[0]["service"]["name"].is_string());
                assert_eq!(outputs[2]["class_uid"], 6003);
                assert_eq!(outputs[2]["resources"][0]["name"], "acme/payments");
            }
            "okta" => {
                assert_eq!(
                    artifact.profile.discriminator_path,
                    Some(vec!["eventType".to_string()])
                );
                assert_eq!(outputs[0]["class_uid"], 3002);
                assert_eq!(outputs[0]["metadata"]["version"], "1.10.0");
                assert!(outputs[0]["service"]["name"].is_string());
                assert_eq!(outputs[0]["user"]["name"], "alice@acme.com");
                assert_eq!(outputs[1]["status_id"], 2);
                assert_eq!(outputs[2]["class_uid"], 6003);
            }
            "crowdstrike_falcon" => {
                assert_eq!(
                    artifact.profile.discriminator_path,
                    Some(vec!["event_simpleName".to_string()])
                );
                assert!(
                    artifact.ir.router.branches.iter().any(|b| b
                        .match_conditions
                        .iter()
                        .any(|c| matches!(c, ocsf_forge::ir::BranchMatch::EqualsAny { .. }))),
                    "expected ProcessRollup2 + SyntheticProcessRollup2 merged via EqualsAny"
                );
                assert_eq!(outputs[0]["class_uid"], 1007);
                assert_eq!(outputs[0]["time"], 1_730_281_800_456_i64);
                assert_eq!(outputs[1]["class_uid"], 1007);
                assert_eq!(outputs[2]["class_uid"], 4001);
                assert_eq!(outputs[3]["class_uid"], 4003);
                assert_eq!(outputs[3]["answers"][0]["rdata"], "140.82.121.6");
            }
            "cisco_asa" => {
                assert!(
                    artifact.ir.router.branches.iter().any(|b| b
                        .match_conditions
                        .iter()
                        .any(|c| matches!(c, ocsf_forge::ir::BranchMatch::RegexMatch { .. }))),
                    "expected Cisco ASA RegexMatch routing"
                );
                assert_eq!(outputs[0]["class_uid"], 3002);
                assert_eq!(outputs[0]["user"]["name"], "bob");
                assert_eq!(outputs[0]["status_id"], 2);
                assert_eq!(outputs[1]["class_uid"], 3002);
                assert_eq!(outputs[1]["user"]["name"], "alice");
                assert_eq!(outputs[1]["status_id"], 1);
                assert_eq!(outputs[2]["class_uid"], 4001);
                assert_eq!(outputs[2]["dst_endpoint"]["ip"], "198.51.100.10");
                assert_eq!(outputs[2]["src_endpoint"]["ip"], "10.1.2.3");
                assert_eq!(outputs[3]["class_uid"], 4001);
                assert_eq!(outputs[3]["src_endpoint"]["ip"], "203.0.113.99");
                assert_eq!(outputs[3]["dst_endpoint"]["ip"], "10.1.2.3");
                assert_eq!(outputs[3]["status_id"], 2);
            }
            _ => unreachable!(),
        }
    }
}

#[tokio::test]
async fn w7_small_model_edge_cases_fortinet_optional_ui_and_verbose_okta_pass_5_gates() {
    let engine = ForgeEngine::offline(ForgeConfig::default());

    // (a) Mixed Fortinet FortiGate feed where optional per-subtype key `ui` only appears on
    //     system/admin login rows, never on forward traffic rows.
    let fortinet_mixed_ui = vec![
        r#"<189>date=2024-10-30 time=09:54:00 devname="FGT60F-EDGE" logid="0000000013" type="traffic" subtype="forward" level="notice" srcip=10.10.1.50 srcport=54321 dstip=198.51.100.42 dstport=443 proto=6 action="accept" policyid=12 service="HTTPS" sentbyte=1420 rcvdbyte=8920 reason="none" msg="Allowed outbound HTTPS""#.to_string(),
        r#"<189>date=2024-10-30 time=09:54:05 devname="FGT60F-EDGE" logid="0000000013" type="traffic" subtype="forward" level="warning" srcip=10.10.1.51 srcport=54322 dstip=203.0.113.99 dstport=22 proto=6 action="deny" policyid=99 service="SSH" sentbyte=64 rcvdbyte=0 reason="none" msg="Blocked outbound SSH""#.to_string(),
        r#"<189>date=2024-10-30 time=09:54:12 devname="FGT60F-EDGE" logid="0000000013" type="traffic" subtype="forward" level="notice" srcip=10.10.1.52 srcport=54323 dstip=1.1.1.1 dstport=53 proto=17 action="accept" policyid=5 service="DNS" sentbyte=88 rcvdbyte=144 reason="none" msg="Allowed DNS""#.to_string(),
        r#"<189>date=2024-10-30 time=09:55:00 devname="FGT60F-EDGE" logid="0100032001" type="event" subtype="system" level="information" user="admin" ui="GUI(10.10.0.5)" action="login" status="success" reason="none" msg="Administrator admin logged in successfully from https(10.10.0.5)""#.to_string(),
    ];
    let fgt_art = engine
        .forge(&fortinet_mixed_ui, Some("fortinet_fortigate"))
        .await
        .expect("fortinet mixed ui forge");
    assert!(
        fgt_art.verification.passed,
        "fortinet mixed with optional `ui` must pass all 5 gates: errors={:?}\ndiff:\n{}",
        fgt_art.verification.errors, fgt_art.verification.counterexample_diff
    );
    assert!(
        !fgt_art
            .verification
            .errors
            .iter()
            .any(|e| e.code == "SEM006_SILENT_NULL"),
        "optional per-subtype `ui` must never trigger SEM006_SILENT_NULL: {:?}",
        fgt_art.verification.errors
    );
    assert_eq!(fgt_art.ocsf_version, "1.10.0");

    // (b) Verbose real-world Okta System Log carrying debugContext, securityContext,
    //     request.ipChain, transaction, authenticationContext, and multi-element target[].
    let okta_verbose = vec![
        r#"{"uuid":"evt-1","published":"2024-10-30T10:10:00.123Z","version":"0","eventType":"user.authentication.sso","legacyEventType":"app.auth.sso","displayMessage":"User single sign on to app Salesforce","severity":"INFO","outcome":{"result":"SUCCESS","reason":"Verified"},"actor":{"id":"00u1","type":"User","alternateId":"alice@acme.com","displayName":"Alice Smith"},"client":{"id":"cli-1","ipAddress":"198.51.100.10","zone":"null","device":"Computer","userAgent":{"rawUserAgent":"Mozilla/5.0","os":"Mac OS X","browser":"CHROME"},"geographicalContext":{"city":"Boston","state":"MA","country":"United States","postalCode":"02101","geolocation":{"lat":42.36,"lon":-71.05}}},"target":[{"id":"0oa1","type":"AppInstance","alternateId":"Salesforce Prod","displayName":"Salesforce"},{"id":"00u9","type":"User","alternateId":"alice@acme.com","displayName":"Alice Smith"}],"securityContext":{"asNumber":7922,"asOrg":"comcast","isp":"comcast","domain":"comcast.net","isProxy":false},"authenticationContext":{"authenticationProvider":"OKTA_AUTHENTICATION_PROVIDER","credentialProvider":"OKTA_CREDENTIAL_PROVIDER","authenticationStep":0},"transaction":{"type":"WEB","id":"tx-1"},"debugContext":{"debugData":{"requestId":"req-1","requestUri":"/api/v1/authn","dtHash":"deadbeef","origin":"https://acme.okta.com"}},"request":{"ipChain":[{"ip":"198.51.100.10","version":"V4","geographicalContext":{"city":"Boston","country":"United States","postalCode":"02101"}}]}}"#.to_string(),
        r#"{"uuid":"evt-2","published":"2024-10-30T10:11:00.456Z","version":"0","eventType":"user.authentication.sso","legacyEventType":"app.auth.sso","displayMessage":"User single sign on to app Workday","severity":"WARN","outcome":{"result":"FAILURE","reason":"INVALID_CREDENTIALS"},"actor":{"id":"00u2","type":"User","alternateId":"bob@acme.com","displayName":"Bob Jones"},"client":{"id":"cli-2","ipAddress":"198.51.100.11","zone":"null","device":"Computer","userAgent":{"rawUserAgent":"Mozilla/5.0","os":"Windows","browser":"EDGE"},"geographicalContext":{"city":"Austin","state":"TX","country":"United States","postalCode":"78701","geolocation":{"lat":30.26,"lon":-97.74}}},"target":[{"id":"0oa2","type":"AppInstance","alternateId":"Workday HR","displayName":"Workday"}],"securityContext":{"asNumber":7018,"asOrg":"att","isp":"att","domain":"att.net","isProxy":false},"authenticationContext":{"authenticationProvider":"OKTA_AUTHENTICATION_PROVIDER","credentialProvider":"OKTA_CREDENTIAL_PROVIDER","authenticationStep":0},"transaction":{"type":"WEB","id":"tx-2"},"debugContext":{"debugData":{"requestId":"req-2","requestUri":"/api/v1/authn","dtHash":"cafebabe","origin":"https://acme.okta.com"}},"request":{"ipChain":[{"ip":"198.51.100.11","version":"V4","geographicalContext":{"city":"Austin","country":"United States","postalCode":"78701"}}]}}"#.to_string(),
        r#"{"uuid":"evt-3","published":"2024-10-30T10:12:00.789Z","version":"0","eventType":"system.api_token.create","legacyEventType":"api.token.create","displayMessage":"Create API token for CI pipeline","severity":"INFO","outcome":{"result":"SUCCESS","reason":"OK"},"actor":{"id":"00u3","type":"User","alternateId":"admin@acme.com","displayName":"Admin User"},"client":{"id":"cli-3","ipAddress":"198.51.100.12","zone":"null","device":"Computer","userAgent":{"rawUserAgent":"curl/8.5","os":"Linux","browser":"UNKNOWN"},"geographicalContext":{"city":"Seattle","state":"WA","country":"United States","postalCode":"98101","geolocation":{"lat":47.60,"lon":-122.33}}},"target":[{"id":"tok-1","type":"Token","alternateId":"ci-deploy-token","displayName":"CI Token"}],"securityContext":{"asNumber":16509,"asOrg":"amazon","isp":"amazon","domain":"amazonaws.com","isProxy":false},"authenticationContext":{"authenticationProvider":"OKTA_AUTHENTICATION_PROVIDER","credentialProvider":"OKTA_CREDENTIAL_PROVIDER","authenticationStep":0},"transaction":{"type":"WEB","id":"tx-3"},"debugContext":{"debugData":{"requestId":"req-3","requestUri":"/api/v1/tokens","dtHash":"11223344","origin":"https://acme.okta.com"}},"request":{"ipChain":[{"ip":"198.51.100.12","version":"V4","geographicalContext":{"city":"Seattle","country":"United States","postalCode":"98101"}}]}}"#.to_string(),
    ];
    let okta_art = engine
        .forge(&okta_verbose, Some("okta_system"))
        .await
        .expect("okta verbose forge");
    assert!(
        okta_art.verification.passed,
        "verbose Okta System Log must pass all 5 gates: score={:.3} errors={:?}\ndiff:\n{}",
        okta_art.verification.entity_coverage_score,
        okta_art.verification.errors,
        okta_art.verification.counterexample_diff
    );
    assert!(
        okta_art.verification.entity_coverage_score >= 0.55,
        "verbose Okta entity_coverage_score={:.3} < 0.55",
        okta_art.verification.entity_coverage_score
    );
    assert_eq!(okta_art.ocsf_version, "1.10.0");
}
