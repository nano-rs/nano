// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6206 Mandatory Heavy 1,000+ Variation Additive Evolution Stress Suite:
//! 1. CrowdStrike 10-branch Phase 1 (500 variations) -> Phase 2 mixed batch of 15 brand-new
//!    unseen `event_simpleName` types + 5 existing types with newly added vendor fields ->
//!    execute compiled v2 VRL across ALL 500 Phase-1 + 750 Phase-2 + 100 drifted-existing
//!    variations (1,350 total executions).
//! 2. Multi-project GCP Cloud Logging 2-branch Phase 1 (`nat_flows` + `stdout` on
//!    `projects/alpha/logs/...` — proving the `< 4` branch cliff is GONE) -> Phase 2 additive
//!    evolution with `cloudaudit.googleapis.com%2Factivity` + `compute.googleapis.com%2Ffirewall`
//!    from `projects/beta-unseen/logs/...` + newly added vendor field on `nat_flows` -> execute
//!    v2 VRL across 600 unseen-project variations covering all 4 log types.
//! 3. Single-branch v1 -> Multi-branch v2 upgrade (CloudTrail 1 `eventName` type -> add 5 more
//!    `eventName` types): 100% v1 goldens pass + all v2 event types parse cleanly.
//! 4. Adversarial Mock-LLM Branch-Drop Recovery Proof: mock `SynthesizerBackend` intentionally
//!    drops 50% of `prior_ir.router.branches` and adds 3 new branches; assert BOTH
//!    `forge_with_prior_ir` and `repair_on_drift_with_prior_ir` retain 100% of prior branches +
//!    3 new branches and pass 100% of `prior ∪ new` goldens.

use anyhow::Result;
use async_trait::async_trait;
use ocsf_forge::backend::{DeterministicBackend, SynthesisRequest, SynthesizerBackend};
use ocsf_forge::cegis::{ForgeConfig, ForgeEngine};
use ocsf_forge::contract::OcsfContract;
use ocsf_forge::ir::{DiscriminatorNormalize, OcsfParserIr};
use ocsf_forge::verifier::{
    compile_vrl_safe, execute_vrl_on_sample, has_truthy_parse_fallback,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

// =============================================================================
// Test 1: CrowdStrike 10-Branch Phase 1 -> Mixed 15 Unseen + 5 Drifted Existing
//         (1,350 real VRL executions!)
// =============================================================================

fn make_cs_phase1_event(type_idx: usize, var_idx: usize, with_v2_vendor_fields: bool) -> String {
    let sec = (type_idx * 7 + var_idx) % 60;
    let min = (type_idx * 3 + var_idx / 2) % 60;
    let hr = (type_idx + var_idx) % 24;
    let ts = format!("2026-12-26T{hr:02}:{min:02}:{sec:02}.123Z");
    let host = format!("wkstn-{:03}.corp.local", (type_idx * 13 + var_idx) % 200);
    let local_ip = format!("10.10.{}.{}", (type_idx % 200) + 1, (var_idx % 200) + 1);
    let remote_ip = format!("198.51.100.{}", ((type_idx * 5 + var_idx) % 200) + 1);
    let user = format!("analyst_{}", (type_idx + var_idx) % 50);

    let mut obj = match type_idx % 5 {
        // Process Activity (1007)
        0 => json!({
            "event_simpleName": format!("CsV1ProcType_{type_idx:02}"),
            "timestamp": ts,
            "ComputerName": host,
            "UserName": user,
            "ImageFileName": format!("/usr/bin/cs_tool_{type_idx:02}"),
            "CommandLine": format!("cs_tool_{type_idx:02} --exec --run {var_idx}"),
            "TargetProcessId": 1000 + type_idx * 100 + var_idx,
            "ParentBaseFileName": "systemd"
        }),
        // Network Activity (4001)
        1 => json!({
            "event_simpleName": format!("CsV1NetType_{type_idx:02}"),
            "timestamp": ts,
            "src_ip": local_ip,
            "src_port": 40000 + (var_idx % 20000),
            "dst_ip": remote_ip,
            "dst_port": 443,
            "protocol": "tcp",
            "action": "allow",
            "bytes_out": 512 + var_idx * 16
        }),
        // DNS Activity (4003)
        2 => json!({
            "event_simpleName": format!("CsV1DnsType_{type_idx:02}"),
            "timestamp": ts,
            "src_ip": local_ip,
            "dst_ip": "198.51.100.53",
            "qname": format!("svc-{type_idx:02}-{var_idx:03}.corp.example.net"),
            "qtype": "A",
            "rcode": "NOERROR",
            "protocol": "udp"
        }),
        // Authentication (3002)
        3 => json!({
            "event_simpleName": format!("CsV1AuthType_{type_idx:02}"),
            "timestamp": ts,
            "ComputerName": host,
            "src_ip": remote_ip,
            "user": user,
            "auth_protocol": "kerberos",
            "auth_result": if var_idx.is_multiple_of(5) { "failure" } else { "success" }
        }),
        // File System Activity (1001)
        _ => json!({
            "event_simpleName": format!("CsV1FileType_{type_idx:02}"),
            "timestamp": ts,
            "ComputerName": host,
            "actor_user": user,
            "file_path": format!("/var/lib/app/data_{type_idx:02}_{var_idx:03}.dat"),
            "file_name": format!("data_{type_idx:02}_{var_idx:03}.dat"),
            "file_action": "create"
        }),
    };

    if with_v2_vendor_fields {
        let map = obj.as_object_mut().expect("json object");
        match type_idx % 5 {
            0 => {
                // Newly added vendor field on Process Activity: parent_pid + process_uid
                map.insert("parent_pid".to_string(), json!(400 + var_idx));
                map.insert("sha256".to_string(), json!("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
            }
            1 => {
                // Newly added vendor field on Network Activity: bytes_in
                map.insert("bytes_in".to_string(), json!(2048 + var_idx * 32));
            }
            2 => {
                // Newly added vendor field on DNS Activity: dst_port
                map.insert("dst_port".to_string(), json!(53));
            }
            3 => {
                // Newly added vendor field on Authentication: dst_ip -> dst_endpoint.ip
                map.insert("dst_ip".to_string(), json!(format!("198.51.100.{}", (var_idx % 200) + 10)));
            }
            _ => {
                // Newly added vendor field on File System Activity: file_size
                map.insert("file_size".to_string(), json!(8192 + var_idx * 64));
            }
        }
    }

    obj.to_string()
}

fn make_cs_phase2_unseen_event(new_idx: usize, var_idx: usize) -> String {
    let sec = (new_idx * 11 + var_idx) % 60;
    let min = (new_idx * 5 + var_idx) % 60;
    let hr = (new_idx + var_idx) % 24;
    let ts = format!("2026-12-26T{hr:02}:{min:02}:{sec:02}.456Z");
    let host = format!("srv-{:03}.prod.local", (new_idx * 7 + var_idx) % 200);
    let local_ip = format!("10.30.{}.{}", (new_idx % 200) + 1, (var_idx % 200) + 1);
    let remote_ip = format!("203.0.113.{}", ((new_idx * 3 + var_idx) % 200) + 1);
    let user = format!("svc_acct_{}", (new_idx + var_idx) % 40);

    match new_idx % 5 {
        0 => json!({
            "event_simpleName": format!("CsV2NewProc_{new_idx:02}"),
            "timestamp": ts,
            "ComputerName": host,
            "UserName": user,
            "ImageFileName": format!("/opt/edr/agent_{new_idx:02}"),
            "CommandLine": format!("agent_{new_idx:02} --scan {var_idx}"),
            "TargetProcessId": 5000 + new_idx * 50 + var_idx,
            "ParentBaseFileName": "init"
        }),
        1 => json!({
            "event_simpleName": format!("CsV2NewNet_{new_idx:02}"),
            "timestamp": ts,
            "src_ip": local_ip,
            "src_port": 31000 + (var_idx % 20000),
            "dst_ip": remote_ip,
            "dst_port": 8443,
            "protocol": "tcp",
            "action": "allow",
            "bytes_in": 1024 + var_idx * 10,
            "bytes_out": 256 + var_idx * 8
        }),
        2 => json!({
            "event_simpleName": format!("CsV2NewDns_{new_idx:02}"),
            "timestamp": ts,
            "src_ip": local_ip,
            "dst_ip": "203.0.113.53",
            "qname": format!("edge-{new_idx:02}-{var_idx:03}.example.org"),
            "qtype": "AAAA",
            "rcode": "NOERROR",
            "protocol": "udp"
        }),
        3 => json!({
            "event_simpleName": format!("CsV2NewAuth_{new_idx:02}"),
            "timestamp": ts,
            "ComputerName": host,
            "src_ip": remote_ip,
            "user": user,
            "auth_protocol": "oidc",
            "auth_result": "success"
        }),
        _ => json!({
            "event_simpleName": format!("CsV2NewFile_{new_idx:02}"),
            "timestamp": ts,
            "ComputerName": host,
            "actor_user": user,
            "file_path": format!("/tmp/stage_{new_idx:02}_{var_idx:03}.bin"),
            "file_name": format!("stage_{new_idx:02}_{var_idx:03}.bin"),
            "file_size": 4096 + var_idx * 128,
            "file_action": "update"
        }),
    }
    .to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn crowdstrike_phase1_create_to_phase2_mixed_drift_1250_variations() {
    let t0 = Instant::now();
    let contract = OcsfContract::global();

    // Phase 1: Create a 10-branch `event_simpleName` CrowdStrike parser (3 seed samples each = 30).
    let mut phase1_train = Vec::new();
    for type_idx in 0..10usize {
        for v in 0..3usize {
            phase1_train.push(make_cs_phase1_event(type_idx, v, false));
        }
    }

    let engine = ForgeEngine::offline(ForgeConfig {
        shard_subcluster_threshold: 4,
        shard_batch_size: 4,
        shard_concurrency: 4,
        ..ForgeConfig::default()
    });
    let phase1 = engine
        .forge(&phase1_train, Some("crowdstrike_fdr"))
        .await
        .expect("Phase 1 CrowdStrike forge must succeed");
    assert!(
        phase1.verification.passed,
        "Phase 1 must pass all 5 gates: {:?}",
        phase1.verification.errors
    );
    assert_eq!(
        phase1.ir.router.discriminator_path,
        Some(vec!["event_simpleName".to_string()])
    );

    // Execute compiled Phase 1 VRL on 500 Phase-1 variations (50 × 10 types) and record baselines.
    let v1_compiled = compile_vrl_safe(&phase1.parser_vrl).expect("compile v1 VRL");
    let mut phase1_expected_classes: Vec<(String, u32)> = Vec::with_capacity(500);
    for type_idx in 0..10usize {
        for v in 10..60usize {
            let raw = make_cs_phase1_event(type_idx, v, false);
            let out = execute_vrl_on_sample(&v1_compiled.program, &raw)
                .unwrap_or_else(|e| panic!("v1 exec error type={type_idx} var={v}: {e}"));
            let uid = out["class_uid"].as_u64().unwrap_or(0) as u32;
            assert_ne!(uid, 0, "Phase 1 variation must map to non-Base OCSF class: {out}");
            phase1_expected_classes.push((raw, uid));
        }
    }
    assert_eq!(phase1_expected_classes.len(), 500);

    // Phase 2: Mixed batch of 15 brand-new unseen `event_simpleName` types + 5 existing types
    // carrying newly added vendor fields!
    let mut phase2_mixed = Vec::new();
    for new_idx in 0..15usize {
        for v in 0..2usize {
            phase2_mixed.push(make_cs_phase2_unseen_event(new_idx, v));
        }
    }
    for existing_idx in 0..5usize {
        for v in 100..103usize {
            phase2_mixed.push(make_cs_phase1_event(existing_idx, v, true));
        }
    }

    let repair = engine
        .repair_on_drift_with_prior_ir(&phase1.parser_yaml, &phase2_mixed, Some(&phase1.ir))
        .await
        .expect("Phase 2 mixed additive evolution must succeed");

    assert!(
        repair.promotion_allowed,
        "Phase 2 additive evolution must pass promotion gate; regressions={:?}, errors={:?}",
        repair.regression_errors, repair.artifact.verification.errors
    );
    assert_eq!(repair.golden_passed, repair.golden_total);
    assert!(repair.golden_total >= 10);
    assert!(
        (repair.v1_field_retention_ratio - 1.0).abs() < 1e-9,
        "v1 field retention must be 100%, got {}",
        repair.v1_field_retention_ratio
    );
    assert!(
        repair.branches_after > repair.branches_before,
        "v2 must add new branches (before={}, after={})",
        repair.branches_before,
        repair.branches_after
    );
    assert!(repair.branches_added >= 1);
    assert!(repair.fields_added > 0);

    let v2_compiled = compile_vrl_safe(&repair.artifact.parser_vrl).expect("compile v2 VRL");

    // 1. Replay ALL 500 Phase-1 variations on compiled v2 VRL -> 0 regressions!
    for (idx, (raw, expected_uid)) in phase1_expected_classes.iter().enumerate() {
        let out = execute_vrl_on_sample(&v2_compiled.program, raw)
            .unwrap_or_else(|e| panic!("v2 runtime error on Phase-1 variation {idx}: {e}"));
        let actual_uid = out["class_uid"].as_u64().unwrap_or(0) as u32;
        assert_eq!(
            actual_uid, *expected_uid,
            "Phase-1 variation {idx} regressed class_uid: expected {expected_uid}, got {actual_uid}: {out}"
        );
        assert!(
            out["time"].as_i64().unwrap_or(0) > 1_700_000_000_000,
            "Phase-1 variation {idx} emitted invalid time: {out}"
        );
        assert!(
            !has_truthy_parse_fallback(&out),
            "Phase-1 variation {idx} hit parse_fallback: {out}"
        );
        if let Some(um) = out.get("unmapped").and_then(Value::as_object) {
            assert!(
                !um.contains_key("unmapped"),
                "Phase-1 variation {idx} emitted nested unmapped.unmapped.*: {out}"
            );
        }
        let val = contract.validate_event(&out);
        assert!(
            val.valid && val.errors.is_empty(),
            "Phase-1 variation {idx} failed OCSF contract: {:?}",
            val.errors
        );
    }

    // 2. Execute 750 Phase-2 unseen variations (50 × 15 brand-new event types)!
    let mut phase2_classes: BTreeMap<u32, usize> = BTreeMap::new();
    for new_idx in 0..15usize {
        for v in 10..60usize {
            let raw = make_cs_phase2_unseen_event(new_idx, v);
            let out = execute_vrl_on_sample(&v2_compiled.program, &raw)
                .unwrap_or_else(|e| panic!("v2 runtime error on Phase-2 type={new_idx} var={v}: {e}"));
            let uid = out["class_uid"].as_u64().unwrap_or(0) as u32;
            assert_ne!(
                uid, 0,
                "Phase-2 unseen type {new_idx} var {v} fell back to class_uid=0: {out}"
            );
            assert!(
                out["time"].as_i64().unwrap_or(0) > 1_700_000_000_000,
                "Phase-2 variation emitted invalid time: {out}"
            );
            assert!(
                !has_truthy_parse_fallback(&out),
                "Phase-2 variation hit parse_fallback: {out}"
            );
            if let Some(um) = out.get("unmapped").and_then(Value::as_object) {
                assert!(
                    !um.contains_key("unmapped"),
                    "Phase-2 variation emitted nested unmapped.unmapped.*: {out}"
                );
            }
            let val = contract.validate_event(&out);
            assert!(
                val.valid && val.errors.is_empty(),
                "Phase-2 type={new_idx} var={v} failed OCSF contract: {:?}",
                val.errors
            );
            *phase2_classes.entry(uid).or_default() += 1;
        }
    }
    assert_eq!(phase2_classes.values().sum::<usize>(), 750);

    // 3. Execute 100 variations (20 × 5 existing types) with newly added Phase-2 vendor fields
    //    and verify the new vendor fields are mapped into real OCSF fields!
    let mut newly_mapped_checks = 0usize;
    for existing_idx in 0..5usize {
        for v in 200..220usize {
            let raw = make_cs_phase1_event(existing_idx, v, true);
            let out = execute_vrl_on_sample(&v2_compiled.program, &raw)
                .unwrap_or_else(|e| panic!("v2 runtime error on drifted existing {existing_idx}: {e}"));
            assert_ne!(out["class_uid"].as_u64().unwrap_or(0), 0);
            assert!(out["time"].as_i64().unwrap_or(0) > 1_700_000_000_000);
            assert!(!has_truthy_parse_fallback(&out));
            let val = contract.validate_event(&out);
            assert!(
                val.valid && val.errors.is_empty(),
                "drifted existing {existing_idx} failed OCSF contract: {:?}",
                val.errors
            );
            let mapped = match existing_idx {
                0 => out["process"]["parent_process"]["pid"].as_i64().is_some()
                    || out["process"]["file"]["hashes"].is_array(),
                1 => out["traffic"]["bytes_in"].as_i64() == Some((2048 + v * 32) as i64),
                2 => out["dst_endpoint"]["port"].as_i64() == Some(53),
                3 => out["dst_endpoint"]["ip"].as_str().is_some(),
                _ => out["file"]["size"].as_i64() == Some((8192 + v * 64) as i64),
            };
            if mapped {
                newly_mapped_checks += 1;
            }
        }
    }
    assert!(
        newly_mapped_checks >= 80,
        "newly added vendor fields on drifted existing branches must map to real OCSF slots (got {newly_mapped_checks}/100)"
    );

    eprintln!(
        "[NAN-6206] CrowdStrike additive evolution: 500 Phase-1 + 750 Phase-2 + 100 drifted-existing = 1,350 VRL executions passed in {:.2?}; branches {} -> {} (+{}), fields_added={}, phase2_classes={phase2_classes:?}",
        t0.elapsed(),
        repair.branches_before,
        repair.branches_after,
        repair.branches_added,
        repair.fields_added,
    );
}

// =============================================================================
// Test 2: Multi-Project GCP Cloud Logging 2-Branch Phase 1 -> 4-Branch Phase 2
//         (Proves `< 4` branch cliff is GONE + 600 unseen-project variations!)
// =============================================================================

fn make_gcp_nat(scope: &str, idx: usize, include_v2_bytes_in: bool) -> String {
    let sec = idx % 60;
    let min = (idx / 60) % 60;
    let hr = (idx / 3600) % 24;
    let mut payload = json!({
        "allocation_status": "OK",
        "connection": {
            "src_ip": format!("10.20.{}.{}", (idx / 200) % 200 + 1, (idx % 200) + 1),
            "src_port": 30000 + (idx % 20000),
            "dest_ip": format!("198.51.100.{}", (idx % 200) + 10),
            "dest_port": 443,
            "protocol": 6
        },
        "nat_ip": format!("203.0.113.{}", (idx % 200) + 1),
        "bytes_sent": 1024 + idx * 17
    });
    if include_v2_bytes_in {
        payload
            .as_object_mut()
            .unwrap()
            .insert("bytes_received".to_string(), json!(4096 + idx * 13));
    }
    json!({
        "insertId": format!("nat-{idx:06}"),
        "logName": format!("{scope}/logs/compute.googleapis.com%2Fnat_flows"),
        "timestamp": format!("2026-12-26T{hr:02}:{min:02}:{sec:02}.100Z"),
        "severity": "INFO",
        "resource": { "type": "nat_gateway", "labels": { "project_id": "alpha" } },
        "jsonPayload": payload
    })
    .to_string()
}

fn make_gcp_stdout_http(scope: &str, idx: usize) -> String {
    let sec = idx % 60;
    let min = (idx / 60) % 60;
    let hr = (idx / 3600) % 24;
    json!({
        "insertId": format!("out-{idx:06}"),
        "logName": format!("{scope}/logs/stdout"),
        "timestamp": format!("2026-12-26T{hr:02}:{min:02}:{sec:02}.150Z"),
        "severity": "INFO",
        "resource": { "type": "k8s_container", "labels": { "project_id": "alpha" } },
        "jsonPayload": {
            "client_ip": format!("10.60.{}.{}", (idx / 200) % 200 + 1, (idx % 200) + 1),
            "http_method": if idx.is_multiple_of(2) { "GET" } else { "POST" },
            "url": format!("https://api.corp.example/v1/items/{idx}"),
            "status_code": 200,
            "user_agent": "gke-ingress/1.28"
        }
    })
    .to_string()
}

fn make_gcp_audit(scope: &str, idx: usize) -> String {
    let sec = idx % 60;
    let min = (idx / 60) % 60;
    let hr = (idx / 3600) % 24;
    json!({
        "insertId": format!("aud-{idx:06}"),
        "logName": format!("{scope}/logs/cloudaudit.googleapis.com%2Factivity"),
        "timestamp": format!("2026-12-26T{hr:02}:{min:02}:{sec:02}.200Z"),
        "severity": "NOTICE",
        "resource": { "type": "gce_instance", "labels": { "project_id": "beta-unseen" } },
        "protoPayload": {
            "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
            "serviceName": "iam.googleapis.com",
            "methodName": "google.iam.admin.v1.SetIamPolicy",
            "resourceName": format!("projects/beta-unseen/serviceAccounts/sa-{idx}"),
            "authenticationInfo": {
                "principalEmail": format!("ops-{}@corp.example.com", idx % 20)
            },
            "requestMetadata": {
                "callerIp": format!("198.51.100.{}", (idx % 200) + 10),
                "callerSuppliedUserAgent": "google-cloud-sdk/498.0.0"
            },
            "status": { "code": 0, "message": "OK" }
        }
    })
    .to_string()
}

fn make_gcp_fw(scope: &str, idx: usize) -> String {
    let sec = idx % 60;
    let min = (idx / 60) % 60;
    let hr = (idx / 3600) % 24;
    let disp = if idx.is_multiple_of(3) {
        "DENIED"
    } else {
        "ALLOWED"
    };
    json!({
        "insertId": format!("fw-{idx:06}"),
        "logName": format!("{scope}/logs/compute.googleapis.com%2Ffirewall"),
        "timestamp": format!("2026-12-26T{hr:02}:{min:02}:{sec:02}.300Z"),
        "severity": "NOTICE",
        "resource": { "type": "gce_subnetwork", "labels": { "project_id": "beta-unseen" } },
        "jsonPayload": {
            "disposition": disp,
            "connection": {
                "src_ip": format!("192.0.2.{}", (idx % 200) + 1),
                "src_port": 51000 + (idx % 10000),
                "dest_ip": format!("10.40.{}.{}", (idx / 200) % 200 + 1, (idx % 200) + 1),
                "dest_port": 22,
                "protocol": 6
            },
            "rule_details": {
                "direction": "INGRESS",
                "action": disp,
                "reference": format!("network:prod/firewall:rule-{}", idx % 10)
            }
        }
    })
    .to_string()
}

#[tokio::test]
async fn gcp_cloud_logging_2_branch_to_4_branch_unseen_projects_600_variations() {
    let t0 = Instant::now();
    let contract = OcsfContract::global();

    // Phase 1: ONLY 2 branches (`nat_flows` + `stdout`) on `projects/alpha/logs/...`!
    // (Specifically tests that the old `branches.len() < 4` cliff is GONE!)
    let phase1_samples = vec![
        make_gcp_nat("projects/alpha", 1, false),
        make_gcp_nat("projects/alpha", 2, false),
        make_gcp_nat("projects/alpha", 3, false),
        make_gcp_stdout_http("projects/alpha", 4),
        make_gcp_stdout_http("projects/alpha", 5),
        make_gcp_stdout_http("projects/alpha", 6),
    ];

    let engine = ForgeEngine::offline(ForgeConfig::default());
    let phase1 = engine
        .forge(&phase1_samples, Some("gcp_cloud_logging"))
        .await
        .expect("Phase 1 2-branch GCP forge must succeed");
    assert!(
        phase1.verification.passed,
        "Phase 1 2-branch GCP must pass all 5 gates: {:?}",
        phase1.verification.errors
    );
    assert_eq!(
        phase1.ir.router.branches.len(),
        2,
        "Phase 1 must start with 2 branches (< 4 cliff!)"
    );
    assert_eq!(
        phase1.ir.router.discriminator_path,
        Some(vec!["logName".to_string()])
    );
    assert_eq!(
        phase1.ir.router.discriminator_normalize,
        Some(DiscriminatorNormalize::AfterDelimiter {
            delimiter: "/logs/".to_string(),
        })
    );

    // Phase 2: Add `cloudaudit.googleapis.com%2Factivity` + `compute.googleapis.com%2Ffirewall`
    // from `projects/beta-unseen/logs/...` PLUS a newly added vendor field (`bytes_received`) on
    // `nat_flows`!
    let phase2_drift = vec![
        make_gcp_audit("projects/beta-unseen", 10),
        make_gcp_audit("projects/beta-unseen", 11),
        make_gcp_fw("projects/beta-unseen", 12),
        make_gcp_fw("projects/beta-unseen", 13),
        make_gcp_nat("projects/beta-unseen", 14, true),
        make_gcp_nat("projects/beta-unseen", 15, true),
    ];

    let repair = engine
        .repair_on_drift_with_prior_ir(&phase1.parser_yaml, &phase2_drift, Some(&phase1.ir))
        .await
        .expect("Phase 2 GCP additive evolution must succeed");
    assert!(
        repair.promotion_allowed,
        "GCP additive evolution must pass promotion gate; regressions={:?}, errors={:?}",
        repair.regression_errors, repair.artifact.verification.errors
    );
    assert_eq!(repair.branches_before, 2);
    assert!(
        repair.branches_after >= 4,
        "expected >= 4 branches after adding audit+firewall, got {}",
        repair.branches_after
    );
    assert_eq!(
        repair.artifact.ir.router.discriminator_normalize,
        Some(DiscriminatorNormalize::AfterDelimiter {
            delimiter: "/logs/".to_string(),
        }),
        "v1 AfterDelimiter normalizer MUST be preserved"
    );
    assert!(
        !repair.artifact.parser_vrl.contains("projects/alpha")
            && !repair.artifact.parser_vrl.contains("projects/beta-unseen"),
        "v2 VRL must NOT bake literal GCP project IDs:\n{}",
        repair.artifact.parser_vrl
    );

    let v2_compiled = compile_vrl_safe(&repair.artifact.parser_vrl).expect("compile v2 GCP VRL");

    // Execute v2 VRL across 600 unseen-project variations (30 scopes × 20 events covering all 4 types)!
    let mut unseen_scopes = Vec::with_capacity(30);
    for i in 0..20 {
        unseen_scopes.push(format!("projects/unseen-customer-env-{i:03}"));
    }
    for i in 0..5 {
        unseen_scopes.push(format!("organizations/{}", 500_000_000_000u64 + i as u64));
    }
    for i in 0..5 {
        unseen_scopes.push(format!("folders/{}", 800_000_000_000u64 + i as u64));
    }

    let mut total = 0usize;
    let mut nat_bytes_in_mapped = 0usize;
    let mut class_counts: BTreeMap<u32, usize> = BTreeMap::new();
    for (s_idx, scope) in unseen_scopes.iter().enumerate() {
        for v in 0..20usize {
            let idx = s_idx * 20 + v;
            let raw = match v % 4 {
                0 => make_gcp_nat(scope, idx, true),
                1 => make_gcp_stdout_http(scope, idx),
                2 => make_gcp_audit(scope, idx),
                _ => make_gcp_fw(scope, idx),
            };
            let out = execute_vrl_on_sample(&v2_compiled.program, &raw)
                .unwrap_or_else(|e| panic!("GCP v2 error idx={idx}: {e}"));
            let uid = out["class_uid"].as_u64().unwrap_or(0) as u32;
            assert_ne!(uid, 0, "GCP v2 idx={idx} ({scope}) fell back to base: {out}");
            assert!(out["time"].as_i64().unwrap_or(0) > 1_700_000_000_000);
            assert!(!has_truthy_parse_fallback(&out));
            if let Some(um) = out.get("unmapped").and_then(Value::as_object) {
                assert!(!um.contains_key("unmapped"));
            }
            let val = contract.validate_event(&out);
            assert!(
                val.valid && val.errors.is_empty(),
                "GCP v2 idx={idx} failed OCSF contract: {:?}",
                val.errors
            );
            if v % 4 == 0 && out["traffic"]["bytes_in"].as_i64() == Some((4096 + idx * 13) as i64) {
                nat_bytes_in_mapped += 1;
            }
            *class_counts.entry(uid).or_default() += 1;
            total += 1;
        }
    }
    assert_eq!(total, 600);
    assert_eq!(
        nat_bytes_in_mapped, 150,
        "newly added bytes_received on nat_flows must map cleanly to traffic.bytes_in for all 150 variations"
    );
    assert!(
        class_counts.contains_key(&4001)
            && class_counts.contains_key(&4002)
            && class_counts.contains_key(&6003),
        "GCP v2 must cover 4001 + 4002 + 6003 across all 4 log types, got {class_counts:?}"
    );

    eprintln!(
        "[NAN-6206] GCP 2->4 branch additive evolution: 600 unseen-project variations passed in {:.2?}; class_counts={class_counts:?}",
        t0.elapsed()
    );
}

// =============================================================================
// Test 3: Single-Branch v1 -> Multi-Branch v2 Upgrade (CloudTrail 1 -> 6 types)
// =============================================================================

fn make_cloudtrail_event(event_name: &str, idx: usize) -> String {
    let sec = idx % 60;
    let min = (idx / 60) % 60;
    let hr = (idx / 3600) % 24;
    let ts = format!("2026-12-26T{hr:02}:{min:02}:{sec:02}Z");
    let src_ip = format!("198.51.100.{}", (idx % 200) + 1);
    let user = format!("aws_admin_{}", idx % 20);
    match event_name {
        "ConsoleLogin" => json!({
            "eventVersion": "1.09",
            "eventTime": ts,
            "eventSource": "signin.amazonaws.com",
            "eventName": "ConsoleLogin",
            "awsRegion": "us-east-1",
            "sourceIPAddress": src_ip,
            "userAgent": "Mozilla/5.0",
            "userIdentity": {
                "type": "IAMUser",
                "userName": user,
                "accountId": "111122223333"
            },
            "responseElements": { "ConsoleLogin": "Success" }
        }),
        _ => json!({
            "eventVersion": "1.09",
            "eventTime": ts,
            "eventSource": match event_name {
                "PutBucketPolicy" => "s3.amazonaws.com",
                "AuthorizeSecurityGroupIngress" | "RunInstances" => "ec2.amazonaws.com",
                "AssumeRole" => "sts.amazonaws.com",
                _ => "iam.amazonaws.com",
            },
            "eventName": event_name,
            "awsRegion": "us-east-1",
            "sourceIPAddress": src_ip,
            "userAgent": "aws-cli/2.17.0",
            "userIdentity": {
                "type": "IAMUser",
                "userName": user,
                "accountId": "111122223333"
            },
            "requestID": format!("req-{event_name}-{idx:04}"),
            "requestParameters": {
                "resourceName": format!("res-{idx:04}")
            }
        }),
    }
    .to_string()
}

#[tokio::test]
async fn cloudtrail_single_branch_v1_to_multi_branch_v2_upgrade() {
    let contract = OcsfContract::global();

    // Phase 1: Single-branch v1 CloudTrail parser (ONLY ConsoleLogin -> discriminator_path == None!)
    let v1_samples: Vec<String> = (0..4)
        .map(|i| make_cloudtrail_event("ConsoleLogin", i))
        .collect();
    let engine = ForgeEngine::offline(ForgeConfig::default());
    let v1 = engine
        .forge(&v1_samples, Some("aws_cloudtrail_custom"))
        .await
        .expect("v1 single-branch CloudTrail forge");
    assert!(
        v1.verification.passed,
        "v1 must pass 5 gates: {:?}",
        v1.verification.errors
    );
    assert!(
        v1.ir.router.discriminator_path.is_none(),
        "v1 single-event CloudTrail must start with discriminator_path = None"
    );
    assert_eq!(v1.ir.router.branches.len(), 1);
    let v1_class_uid = v1.ir.router.branches[0].class_uid;
    assert_ne!(v1_class_uid, 0);

    // Phase 2: Add 5 new `eventName` types!
    let new_event_names = [
        "CreateAccessKey",
        "AssumeRole",
        "PutBucketPolicy",
        "AuthorizeSecurityGroupIngress",
        "RunInstances",
    ];
    let mut phase2_samples = Vec::new();
    for (e_idx, ename) in new_event_names.iter().enumerate() {
        for v in 0..3usize {
            phase2_samples.push(make_cloudtrail_event(ename, e_idx * 10 + v));
        }
    }

    let repair = engine
        .repair_on_drift_with_prior_ir(&v1.parser_yaml, &phase2_samples, Some(&v1.ir))
        .await
        .expect("v1 -> v2 single-to-multi CloudTrail upgrade");
    assert!(
        repair.promotion_allowed,
        "v1 -> v2 upgrade must pass promotion gate; regressions={:?}, errors={:?}",
        repair.regression_errors, repair.artifact.verification.errors
    );
    assert_eq!(repair.golden_passed, repair.golden_total);
    assert!(repair.golden_total >= 1);

    let v2_compiled = compile_vrl_safe(&repair.artifact.parser_vrl).expect("compile v2 CloudTrail VRL");
    let all_names = [
        "ConsoleLogin",
        "CreateAccessKey",
        "AssumeRole",
        "PutBucketPolicy",
        "AuthorizeSecurityGroupIngress",
        "RunInstances",
    ];
    for ename in all_names {
        for v in 100..120usize {
            let raw = make_cloudtrail_event(ename, v);
            let out = execute_vrl_on_sample(&v2_compiled.program, &raw)
                .unwrap_or_else(|e| panic!("v2 error on {ename}/{v}: {e}"));
            let uid = out["class_uid"].as_u64().unwrap_or(0) as u32;
            assert_ne!(uid, 0, "{ename}/{v} fell back to base: {out}");
            if ename == "ConsoleLogin" {
                assert_eq!(
                    uid, v1_class_uid,
                    "v1 ConsoleLogin class_uid must be preserved after multi-branch upgrade"
                );
            }
            assert!(out["time"].as_i64().unwrap_or(0) > 1_700_000_000_000);
            assert!(!has_truthy_parse_fallback(&out));
            let val = contract.validate_event(&out);
            assert!(
                val.valid && val.errors.is_empty(),
                "{ename}/{v} failed OCSF contract: {:?}",
                val.errors
            );
        }
    }
}

// =============================================================================
// Test 4: Adversarial Mock-LLM 50% Branch-Drop Recovery Proof
// =============================================================================

struct AdversarialBranchDroppingLlm {
    calls: AtomicUsize,
}

#[async_trait]
impl SynthesizerBackend for AdversarialBranchDroppingLlm {
    fn name(&self) -> &str {
        "adversarial-branch-dropping-mock-llm"
    }

    async fn synthesize(&self, req: &SynthesisRequest<'_>) -> Result<OcsfParserIr> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        // Synthesize a valid IR over the request's profile, then INTENTIONALLY DROP 50% of
        // `req.prior_ir.router.branches` (simulating LLM omission / prompt truncation at
        // `backend.rs:1953-1961`) while preserving all newly synthesized `adv_v2_new_*` routes!
        let mut ir = DeterministicBackend.synthesize(req).await?;
        if let Some(pir) = req.prior_ir {
            let keep_prior_count = pir.router.branches.len() / 2;
            let dropped_prior_vals: BTreeSet<String> = pir
                .router
                .branches
                .iter()
                .skip(keep_prior_count)
                .flat_map(|b| b.match_values.iter().cloned())
                .collect();

            // Strip dropped prior match values (simulating LLM forgetting half of prior branches)
            // without deleting newly synthesized `adv_v2_new_*` values.
            for branch in &mut ir.router.branches {
                branch
                    .match_values
                    .retain(|v| !dropped_prior_vals.contains(v));
                for cond in &mut branch.match_conditions {
                    if let ocsf_forge::ir::BranchMatch::EqualsAny { values, .. } = cond {
                        values.retain(|v| !dropped_prior_vals.contains(v));
                    }
                }
                branch.match_conditions.retain(|c| match c {
                    ocsf_forge::ir::BranchMatch::Equals { value, .. } => {
                        !dropped_prior_vals.contains(value)
                    }
                    ocsf_forge::ir::BranchMatch::EqualsAny { values, .. } => !values.is_empty(),
                    _ => true,
                });
            }
            ir.router.branches.retain(|b| b.has_match_criteria());
            assert!(
                ir.router.branches.len() < pir.router.branches.len() + 3,
                "mock LLM must actually drop half of prior branches before returning"
            );
        }
        Ok(ir)
    }
}

fn make_adv_event(name: &str, kind: usize, idx: usize) -> String {
    let sec = idx % 60;
    let ts = format!("2026-12-26T14:00:{sec:02}Z");
    match kind % 8 {
        0 => json!({
            "timestamp": ts,
            "event_type": name,
            "src_ip": format!("10.90.0.{}", (idx % 200) + 1),
            "dst_ip": format!("198.51.100.{}", (idx % 200) + 1),
            "src_port": 41000 + idx,
            "dst_port": 443,
            "protocol": "tcp",
            "action": "allow",
            "bytes_out": 512 + idx
        }),
        1 => json!({
            "timestamp": ts,
            "event_type": name,
            "hostname": format!("node-{idx}"),
            "user": format!("alice_{idx}"),
            "src_ip": format!("10.90.1.{}", (idx % 200) + 1),
            "auth_protocol": "oidc",
            "auth_result": "success"
        }),
        2 => json!({
            "timestamp": ts,
            "event_type": name,
            "hostname": format!("wkstn-{idx}"),
            "user": format!("dev_{idx}"),
            "image": "/usr/bin/python3",
            "parent_image": "/bin/bash",
            "command_line": format!("python3 task_{idx}.py"),
            "pid": 2000 + idx
        }),
        3 => json!({
            "timestamp": ts,
            "event_type": name,
            "src_ip": format!("10.90.2.{}", (idx % 200) + 1),
            "qname": format!("host-{idx}.example.com"),
            "qtype": "A",
            "rcode": "NOERROR"
        }),
        4 => json!({
            "timestamp": ts,
            "event_type": name,
            "hostname": format!("file-srv-{idx}"),
            "actor_user": format!("bob_{idx}"),
            "file_path": format!("/etc/app/conf_{idx}.yaml"),
            "file_name": format!("conf_{idx}.yaml"),
            "file_size": 2048 + idx,
            "file_action": "update"
        }),
        5 => json!({
            "timestamp": ts,
            "event_type": name,
            "client_ip": format!("10.90.5.{}", (idx % 200) + 1),
            "http_method": "POST",
            "url": format!("https://gw.corp.example/api/v1/{idx}"),
            "status_code": 201,
            "user_agent": "curl/8.6"
        }),
        6 => json!({
            "timestamp": ts,
            "event_type": name,
            "src_ip": format!("10.90.6.{}", (idx % 200) + 1),
            "user": format!("api_svc_{idx}"),
            "api_operation": "CreateToken",
            "service_name": "iam-gateway",
            "request_id": format!("req-{idx:05}"),
            "status": "success"
        }),
        _ => json!({
            "timestamp": ts,
            "event_type": name,
            "src_ip": format!("10.90.7.{}", (idx % 200) + 1),
            "dst_ip": format!("203.0.113.{}", (idx % 200) + 1),
            "src_port": 52000 + idx,
            "dst_port": 22,
            "protocol": "tcp",
            "action": "deny",
            "bytes_in": 128 + idx,
            "rule_name": "block-ssh"
        }),
    }
    .to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adversarial_mock_llm_50pct_branch_drop_recovered_by_construction() {
    let contract = OcsfContract::global();

    // 1. Create verified 8-branch Phase-1 parser.
    let prior_types: Vec<String> = (0..8).map(|i| format!("adv_v1_evt_{i:02}")).collect();
    let mut v1_samples = Vec::new();
    for (i, et) in prior_types.iter().enumerate() {
        for v in 0..2usize {
            v1_samples.push(make_adv_event(et, i, v));
        }
    }
    let v1_engine = ForgeEngine::offline(ForgeConfig {
        shard_subcluster_threshold: 4,
        shard_batch_size: 4,
        ..ForgeConfig::default()
    });
    let v1 = v1_engine
        .forge(&v1_samples, Some("adv_edr"))
        .await
        .expect("v1 8-branch forge");
    assert!(v1.verification.passed, "v1 errors={:?}", v1.verification.errors);
    let v1_branch_count = v1.ir.router.branches.len();
    assert!(
        v1_branch_count >= 4,
        "v1 must have multiple explicit branches, got {v1_branch_count}"
    );

    let new_types = ["adv_v2_new_00", "adv_v2_new_01", "adv_v2_new_02"];
    let mut new_samples = Vec::new();
    for (i, et) in new_types.iter().enumerate() {
        for v in 0..2usize {
            new_samples.push(make_adv_event(et, i, 50 + v));
        }
    }

    // 2A. Direct `forge_with_prior_ir` against the adversarial mock LLM that drops 50% of prior
    //     branches: HARD post-synthesis invariant inside `run_cegis_rounds` MUST recover 100%!
    let mut combined = v1.ir.golden_samples.iter().map(|g| g.raw.clone()).collect::<Vec<_>>();
    combined.extend(new_samples.clone());
    let mock_a = Arc::new(AdversarialBranchDroppingLlm {
        calls: AtomicUsize::new(0),
    });
    let direct_engine = ForgeEngine::with_backend(
        ForgeConfig {
            max_rounds: 2,
            seed_with_offline: false,
            ..ForgeConfig::default()
        },
        Arc::clone(&mock_a) as Arc<dyn SynthesizerBackend>,
    );
    let direct_art = direct_engine
        .forge_with_prior_ir(&combined, Some("adv_edr"), Some(&v1.ir), &[])
        .await
        .expect("direct forge_with_prior_ir must recover dropped branches");
    assert!(
        mock_a.calls.load(Ordering::SeqCst) >= 1,
        "adversarial mock LLM must have been invoked"
    );
    assert!(
        direct_art.verification.passed,
        "hard post-synthesis additive merge must pass all 5 gates: {:?}",
        direct_art.verification.errors
    );
    assert!(
        direct_art.ir.router.branches.len() >= v1_branch_count,
        "merged IR must NEVER have fewer branches than prior_ir (before={v1_branch_count}, after={})",
        direct_art.ir.router.branches.len()
    );
    let direct_compiled = compile_vrl_safe(&direct_art.parser_vrl).expect("compile direct v2 VRL");
    for (i, et) in prior_types.iter().enumerate() {
        let out = execute_vrl_on_sample(&direct_compiled.program, &make_adv_event(et, i, 77))
            .expect("exec prior type on direct v2");
        assert_ne!(
            out["class_uid"].as_u64().unwrap_or(0),
            0,
            "dropped prior event type {et} MUST be recovered in direct forge_with_prior_ir: {out}"
        );
        assert!(contract.validate_event(&out).valid);
    }
    for (i, et) in new_types.iter().enumerate() {
        let out = execute_vrl_on_sample(&direct_compiled.program, &make_adv_event(et, i, 88))
            .expect("exec new type on direct v2");
        assert_ne!(
            out["class_uid"].as_u64().unwrap_or(0),
            0,
            "new event type {et} MUST be routed in direct forge_with_prior_ir: {out}"
        );
        assert!(contract.validate_event(&out).valid);
    }

    // 2B. Full `repair_on_drift_with_prior_ir` against the adversarial mock LLM!
    let mock_b = Arc::new(AdversarialBranchDroppingLlm {
        calls: AtomicUsize::new(0),
    });
    let repair_engine = ForgeEngine::with_backend(
        ForgeConfig {
            max_rounds: 2,
            seed_with_offline: false,
            ..ForgeConfig::default()
        },
        Arc::clone(&mock_b) as Arc<dyn SynthesizerBackend>,
    );
    let repair = repair_engine
        .repair_on_drift_with_prior_ir(&v1.parser_yaml, &new_samples, Some(&v1.ir))
        .await
        .expect("repair_on_drift_with_prior_ir with adversarial mock LLM");
    assert!(
        repair.promotion_allowed,
        "repair_on_drift_with_prior_ir must pass promotion gate; regressions={:?}, errors={:?}",
        repair.regression_errors, repair.artifact.verification.errors
    );
    assert_eq!(repair.golden_passed, repair.golden_total);
    assert!(repair.golden_total >= 8);
    assert!(
        repair.branches_after > repair.branches_before,
        "final IR must preserve all prior branches and add new branches (before={}, after={})",
        repair.branches_before,
        repair.branches_after
    );

    let repair_compiled = compile_vrl_safe(&repair.artifact.parser_vrl).expect("compile repair v2 VRL");
    for (i, et) in prior_types.iter().enumerate() {
        let out = execute_vrl_on_sample(&repair_compiled.program, &make_adv_event(et, i, 91))
            .expect("exec prior type on repair v2");
        assert_ne!(out["class_uid"].as_u64().unwrap_or(0), 0);
        assert!(!has_truthy_parse_fallback(&out));
        assert!(contract.validate_event(&out).valid);
    }
    for (i, et) in new_types.iter().enumerate() {
        let out = execute_vrl_on_sample(&repair_compiled.program, &make_adv_event(et, i, 92))
            .expect("exec new type on repair v2");
        assert_ne!(out["class_uid"].as_u64().unwrap_or(0), 0);
        assert!(!has_truthy_parse_fallback(&out));
        assert!(contract.validate_event(&out).valid);
    }
}
