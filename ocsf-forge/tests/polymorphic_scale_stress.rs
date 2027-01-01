// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6205 Mandatory 1,000+ Variation Stress Suite:
//! 1. 1,000+ Multi-Project GCP Cloud Logging variations (including >64-char project IDs,
//!    organizations/folders/billingAccounts scopes, zero literal project IDs in `_disc_routes`,
//!    and unseen logType fallback preserving real `_hoisted_time_ms` + `unmapped.parse_fallback = true`).
//! 2. 100-Branch CrowdStrike-style polymorphic scale (>1,200 total bindings across 6 OCSF classes)
//!    under lifted 512 KiB VRL / 2 MiB YAML / 256-golden caps + 1,200 event variations.
//! 3. 1,000+ AWS ARN, URL path, LastSegment, and `BranchMatch::EndsWith` Rust-vs-VRL parity
//!    variations across unseen accounts, regions, hosts, and query/fragment shapes.

use ocsf_forge::cegis::{parse_parser_yaml, ForgeConfig, ForgeEngine};
use ocsf_forge::contract::OcsfContract;
use ocsf_forge::ir::{
    ActivityRule, BranchMatch, BranchSpec, DiscriminatorNormalize, FieldBinding, FramingSpec,
    GoldenSample, OcsfParserIr, RouterSpec, StatusRule, TransformOp,
};
use ocsf_forge::profiler::detect_discriminator_normalizer;
use ocsf_forge::recipe_yaml::{ir_to_recipe_yaml, recipe_yaml_to_ir};
use ocsf_forge::types::{DetectedFormat, EnvelopeKind};
use ocsf_forge::verifier::{
    compile_vrl_safe, execute_vrl_on_sample, has_truthy_parse_fallback,
    is_intentional_base_event_output, verify_parser_with_contract, MAX_SAFE_VRL_SOURCE_BYTES,
};
use ocsf_forge::vrl_compiler::{
    compile_ir_to_vrl, compile_ir_to_vrl_with_branch_markers, compile_ir_to_vrl_with_metrics,
    embed_sanitized_golden_samples_in_yaml, recommended_embedded_golden_cap, render_parser_yaml,
    BRANCH_MARKER_KEY, MAX_EMBEDDED_GOLDEN_CAP, MAX_EMBEDDED_GOLDEN_TOTAL_BYTES,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

fn make_gcp_nat_flow(scope_prefix: &str, idx: usize) -> String {
    let sec = idx % 60;
    let min = (idx / 60) % 60;
    let hr = (idx / 3600) % 24;
    let src_oct3 = (idx / 250) % 250 + 1;
    let src_oct4 = idx % 250 + 1;
    let dst_oct4 = (idx * 7) % 240 + 10;
    json!({
        "insertId": format!("nat-{idx:06}"),
        "logName": format!("{scope_prefix}/logs/compute.googleapis.com%2Fnat_flows"),
        "receiveTimestamp": format!("2026-12-26T{hr:02}:{min:02}:{sec:02}.250Z"),
        "timestamp": format!("2026-12-26T{hr:02}:{min:02}:{sec:02}.100Z"),
        "severity": "INFO",
        "resource": {
            "type": "nat_gateway",
            "labels": {
                "project_id": format!("proj-{}", idx % 50),
                "region": "us-central1",
                "gateway_name": format!("nat-gw-{}", idx % 4)
            }
        },
        "jsonPayload": {
            "allocation_status": "OK",
            "connection": {
                "src_ip": format!("10.20.{src_oct3}.{src_oct4}"),
                "src_port": 30000 + (idx % 20000),
                "dest_ip": format!("198.51.100.{dst_oct4}"),
                "dest_port": 443,
                "protocol": 6
            },
            "nat_ip": format!("203.0.113.{}", (idx % 200) + 1),
            "nat_port": 40000 + (idx % 10000),
            "bytes_sent": 1024 + idx * 17,
            "packets_sent": 12 + (idx % 50)
        }
    })
    .to_string()
}

fn make_gcp_firewall(scope_prefix: &str, idx: usize) -> String {
    let sec = idx % 60;
    let min = (idx / 60) % 60;
    let hr = (idx / 3600) % 24;
    let disposition = if idx.is_multiple_of(3) {
        "DENIED"
    } else {
        "ALLOWED"
    };
    json!({
        "insertId": format!("fw-{idx:06}"),
        "logName": format!("{scope_prefix}/logs/compute.googleapis.com%2Ffirewall"),
        "timestamp": format!("2026-12-26T{hr:02}:{min:02}:{sec:02}.200Z"),
        "severity": "NOTICE",
        "resource": {
            "type": "gce_subnetwork",
            "labels": {
                "project_id": format!("proj-{}", idx % 50),
                "location": "us-east1-b"
            }
        },
        "jsonPayload": {
            "disposition": disposition,
            "connection": {
                "src_ip": format!("192.0.2.{}", (idx % 200) + 1),
                "src_port": 51000 + (idx % 10000),
                "dest_ip": format!("10.40.{}.{}", (idx / 200) % 200 + 1, (idx % 200) + 1),
                "dest_port": 22,
                "protocol": 6
            },
            "rule_details": {
                "direction": "INGRESS",
                "action": disposition,
                "priority": 1000,
                "reference": format!("network:prod/firewall:fw-rule-{}", idx % 20)
            },
            "instance": {
                "vm_name": format!("gke-node-{:03}", idx % 32),
                "zone": "us-east1-b"
            }
        }
    })
    .to_string()
}

fn make_gcp_audit_activity(scope_prefix: &str, idx: usize) -> String {
    let sec = idx % 60;
    let min = (idx / 60) % 60;
    let hr = (idx / 3600) % 24;
    let methods = [
        "google.iam.admin.v1.CreateServiceAccount",
        "google.iam.admin.v1.SetIamPolicy",
        "v1.compute.instances.insert",
        "storage.buckets.update",
    ];
    json!({
        "insertId": format!("aud-{idx:06}"),
        "logName": format!("{scope_prefix}/logs/cloudaudit.googleapis.com%2Factivity"),
        "timestamp": format!("2026-12-26T{hr:02}:{min:02}:{sec:02}.300Z"),
        "severity": "NOTICE",
        "resource": {
            "type": "gce_instance",
            "labels": {
                "project_id": format!("proj-{}", idx % 50)
            }
        },
        "protoPayload": {
            "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
            "serviceName": "iam.googleapis.com",
            "methodName": methods[idx % methods.len()],
            "resourceName": format!("projects/proj-{}/serviceAccounts/sa-{idx}", idx % 50),
            "authenticationInfo": {
                "principalEmail": format!("admin-{}@corp.example.com", idx % 25)
            },
            "requestMetadata": {
                "callerIp": format!("198.51.100.{}", (idx % 200) + 10),
                "callerSuppliedUserAgent": "google-cloud-sdk/498.0.0"
            },
            "status": {
                "code": 0,
                "message": "OK"
            }
        }
    })
    .to_string()
}

fn make_gcp_dns_query(scope_prefix: &str, idx: usize) -> String {
    let sec = idx % 60;
    let min = (idx / 60) % 60;
    let hr = (idx / 3600) % 24;
    let qtypes = ["A", "AAAA", "TXT", "MX"];
    json!({
        "insertId": format!("dns-{idx:06}"),
        "logName": format!("{scope_prefix}/logs/dns.googleapis.com%2Fdns_queries"),
        "timestamp": format!("2026-12-26T{hr:02}:{min:02}:{sec:02}.400Z"),
        "severity": "INFO",
        "resource": {
            "type": "dns_query",
            "labels": {
                "project_id": format!("proj-{}", idx % 50),
                "location": "us-central1"
            }
        },
        "jsonPayload": {
            "queryName": format!("svc-{}.internal.example.com.", idx % 100),
            "queryType": qtypes[idx % qtypes.len()],
            "responseCode": if idx.is_multiple_of(10) { "NXDOMAIN" } else { "NOERROR" },
            "protocol": "UDP",
            "sourceIP": format!("10.80.{}.{}", (idx / 200) % 200 + 1, (idx % 200) + 1),
            "vmInstanceName": format!("worker-{:03}", idx % 40)
        }
    })
    .to_string()
}

#[tokio::test]
async fn gcp_cloud_logging_1000_multi_project_variations_and_fallback_parity() {
    ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
    let t0 = Instant::now();
    let long_project = "projects/enterprise-prod-us-central1-analytics-platform-001";
    assert!(
        format!("{long_project}/logs/compute.googleapis.com%2Fnat_flows").len() > 64,
        "training seed must exercise >64-byte raw GCP logName"
    );

    let training_samples = vec![
        make_gcp_nat_flow("projects/nano-rs", 1),
        make_gcp_nat_flow(long_project, 2),
        make_gcp_nat_flow("projects/nano-rs", 3),
        make_gcp_firewall("projects/nano-rs", 4),
        make_gcp_firewall(long_project, 5),
        make_gcp_firewall("projects/nano-rs", 6),
        make_gcp_audit_activity("projects/nano-rs", 7),
        make_gcp_audit_activity(long_project, 8),
        make_gcp_audit_activity("projects/nano-rs", 9),
        make_gcp_dns_query("projects/nano-rs", 10),
        make_gcp_dns_query(long_project, 11),
        make_gcp_dns_query("projects/nano-rs", 12),
    ];

    let engine = ForgeEngine::offline(ForgeConfig::default());
    let artifact = engine
        .forge(&training_samples, Some("gcp_cloud_logging"))
        .await
        .expect("deterministic synthesis for multi-project GCP Cloud Logging must succeed");

    assert!(
        artifact.verification.passed,
        "GCP parser must pass all 5 gates: errors={:?}",
        artifact.verification.errors
    );
    assert_eq!(
        artifact.profile.discriminator_path,
        Some(vec!["logName".to_string()]),
        "profiler must discover `logName` even with >64-char project IDs"
    );
    assert_eq!(
        artifact.profile.discriminator_normalize,
        Some(DiscriminatorNormalize::AfterDelimiter {
            delimiter: "/logs/".to_string()
        })
    );
    assert_eq!(
        artifact.ir.router.discriminator_normalize,
        Some(DiscriminatorNormalize::AfterDelimiter {
            delimiter: "/logs/".to_string()
        })
    );

    // Zero literal project IDs baked into compiled VRL `_disc_routes`!
    assert!(
        !artifact.parser_vrl.contains("nano-rs"),
        "compiled VRL must not bake literal project ID `nano-rs`:\n{}",
        artifact.parser_vrl
    );
    assert!(
        !artifact
            .parser_vrl
            .contains("enterprise-prod-us-central1-analytics-platform-001"),
        "compiled VRL must not bake long literal project ID"
    );
    assert!(
        artifact.parser_vrl.contains("_disc_routes"),
        "multi-branch normalized router must preserve O(1) `_disc_routes` map dispatch"
    );

    // Recipe YAML round-trip preserves `discriminator_normalize` losslessly!
    let contract = OcsfContract::global();
    let recipe = ir_to_recipe_yaml(&artifact.ir).expect("ir_to_recipe_yaml");
    let rt_ir = recipe_yaml_to_ir(&recipe, contract).expect("recipe_yaml_to_ir");
    assert_eq!(
        rt_ir.router.discriminator_normalize,
        artifact.ir.router.discriminator_normalize
    );

    let compiled = compile_vrl_safe(&artifact.parser_vrl).expect("compile_vrl_safe");

    // Build 50 completely unseen GCP scopes across projects, organizations, folders, billingAccounts.
    let mut unseen_scopes: Vec<String> = Vec::with_capacity(50);
    for i in 0..35 {
        if i % 5 == 0 {
            unseen_scopes.push(format!(
                "projects/customer-eu-west1-security-datalake-environment-prod-{i:04}"
            ));
        } else {
            unseen_scopes.push(format!("projects/unseen-tenant-{i:02}"));
        }
    }
    for i in 0..5 {
        unseen_scopes.push(format!("organizations/{}", 100_000_000_001u64 + i as u64));
    }
    for i in 0..5 {
        unseen_scopes.push(format!("folders/{}", 200_000_000_001u64 + i as u64));
    }
    for i in 0..5 {
        unseen_scopes.push(format!("billingAccounts/01A2B3-C4D5E6-{i:06}"));
    }
    assert_eq!(unseen_scopes.len(), 50);

    // Execute 1,200 distinct variations (24 per scope across 50 unseen scopes, covering all 4 log types).
    let mut covered_count = 0usize;
    let mut class_counts: BTreeMap<u32, usize> = BTreeMap::new();
    for (s_idx, scope) in unseen_scopes.iter().enumerate() {
        for v in 0..24 {
            let idx = s_idx * 24 + v;
            let raw = match v % 4 {
                0 => make_gcp_nat_flow(scope, idx),
                1 => make_gcp_firewall(scope, idx),
                2 => make_gcp_audit_activity(scope, idx),
                _ => make_gcp_dns_query(scope, idx),
            };
            let out = execute_vrl_on_sample(&compiled, &raw)
                .unwrap_or_else(|e| panic!("VRL runtime error on variation {idx}: {e}"));
            let class_uid = out["class_uid"].as_u64().unwrap_or(0) as u32;
            assert_ne!(
                class_uid, 0,
                "covered GCP variation {idx} ({scope}) unexpectedly fell back to class_uid=0: {out}"
            );
            let time_ms = out["time"].as_i64().unwrap_or(0);
            assert!(
                time_ms > 1_700_000_000_000,
                "variation {idx} must emit valid positive epoch-ms time, got {time_ms}"
            );
            assert!(
                !has_truthy_parse_fallback(&out),
                "covered variation {idx} must NOT set unmapped.parse_fallback: {out}"
            );
            if let Some(um) = out.get("unmapped").and_then(Value::as_object) {
                assert!(
                    !um.contains_key("unmapped"),
                    "variation {idx} must NEVER emit nested unmapped.unmapped.*: {out}"
                );
            }
            let val = contract.validate_event(&out);
            assert!(
                val.valid && val.errors.is_empty(),
                "variation {idx} failed OCSF contract validation: {:?}",
                val.errors
            );
            *class_counts.entry(class_uid).or_default() += 1;
            covered_count += 1;
        }
    }
    assert_eq!(covered_count, 1_200);
    assert!(
        class_counts.contains_key(&4001) && class_counts.contains_key(&6003),
        "GCP variations must route across multiple OCSF classes (4001/6003/...), got {class_counts:?}"
    );

    // Execute 100 unseen GCP log types -> MUST preserve real `_hoisted_time_ms` AND stamp
    // `unmapped.parse_fallback == true`, AND `is_intentional_base_event_output` MUST return false!
    // Also test with an IR that declares an intentional Base Event branch to prove fallback marker
    // takes strict precedence even when `ir_has_intentional_base_branch(ir) == true`.
    let mut ir_with_base_branch = artifact.ir.clone();
    ir_with_base_branch.router.branches.push(BranchSpec {
        name: "intentional_base".to_string(),
        match_values: vec!["stdout".to_string()],
        match_conditions: Vec::new(),
        class_uid: 0,
        class_name: "Base Event".to_string(),
        category_uid: 0,
        category_name: "Uncategorized".to_string(),
        activity: ActivityRule::Constant {
            activity_id: 0,
            activity_name: "Unknown".to_string(),
        },
        time: None,
        status: None,
        severity_source: None,
        bindings: Vec::new(),
        explicit_profiles: Vec::new(),
    });

    for u in 0..100 {
        let raw = json!({
            "insertId": format!("unseen-{u:04}"),
            "logName": format!("projects/unseen-99/logs/unseen.googleapis.com%2Ffoo_{u:02}"),
            "timestamp": format!("2026-12-26T15:{:02}:{:02}.500Z", u / 60, u % 60),
            "severity": "INFO",
            "message": format!("novel service event {u}"),
            "jsonPayload": { "novel_metric": u }
        })
        .to_string();
        let out = execute_vrl_on_sample(&compiled, &raw)
            .unwrap_or_else(|e| panic!("VRL runtime error on unseen GCP log {u}: {e}"));
        assert_eq!(out["class_uid"].as_u64(), Some(0));
        let time_ms = out["time"].as_i64().unwrap_or(0);
        assert!(
            time_ms > 1_700_000_000_000,
            "unseen GCP fallback {u} MUST preserve real _hoisted_time_ms > 0, got {time_ms}: {out}"
        );
        assert_eq!(
            out["unmapped"]["parse_fallback"],
            Value::Bool(true),
            "unseen GCP fallback {u} MUST stamp unmapped.parse_fallback = true: {out}"
        );
        assert!(has_truthy_parse_fallback(&out));
        assert!(
            !is_intentional_base_event_output(&out, &raw, &artifact.ir),
            "unseen fallback {u} must never be classified as intentional Base Event"
        );
        assert!(
            !is_intentional_base_event_output(&out, &raw, &ir_with_base_branch),
            "unseen fallback {u} must never be classified as intentional Base Event even when IR has a Base branch"
        );
    }

    // Framing-failed garbage line must also stamp `unmapped.parse_fallback = true` with `time == 0`.
    let garbage = "<<<NOT_JSON_GCP_GARBAGE_987654>>>";
    let g_out = execute_vrl_on_sample(&compiled, garbage).expect("garbage fallback");
    assert_eq!(g_out["class_uid"].as_u64(), Some(0));
    assert_eq!(g_out["time"].as_i64(), Some(0));
    assert_eq!(g_out["unmapped"]["parse_fallback"], Value::Bool(true));
    assert!(!is_intentional_base_event_output(
        &g_out,
        garbage,
        &ir_with_base_branch
    ));

    eprintln!(
        "[NAN-6205] GCP multi-project stress: 1,200 covered + 100 unseen fallbacks across 50 unseen scopes passed in {:.2?}; class_counts={class_counts:?}",
        t0.elapsed()
    );
}

fn build_crowdstrike_branch(idx: usize) -> BranchSpec {
    let event_name = format!("CrowdStrikeEvent_{idx:03}");
    let time_op = TransformOp::ParseTimestamp {
        input: Box::new(TransformOp::Path {
            segments: vec!["timestamp".to_string()],
        }),
        format_hint: None,
    };
    let status = Some(StatusRule {
        source: TransformOp::Path {
            segments: vec!["Outcome".to_string()],
        },
        failure_values: vec!["FAIL".to_string(), "BLOCKED".to_string()],
        success_values: vec!["OK".to_string(), "ALLOW".to_string()],
        emit_disposition: false,
    });
    let sev = Some(TransformOp::Path {
        segments: vec!["Severity".to_string()],
    });
    let path_b = |target: &str, seg: &str| FieldBinding {
        target_path: target.to_string(),
        transform: TransformOp::Path {
            segments: vec![seg.to_string()],
        },
        omit_if_empty: true,
    };
    let int_b = |target: &str, seg: &str| FieldBinding {
        target_path: target.to_string(),
        transform: TransformOp::ToInt {
            input: Box::new(TransformOp::Path {
                segments: vec![seg.to_string()],
            }),
        },
        omit_if_empty: true,
    };
    let ip_b = |target: &str, seg: &str| FieldBinding {
        target_path: target.to_string(),
        transform: TransformOp::IpGuard {
            input: Box::new(TransformOp::Path {
                segments: vec![seg.to_string()],
            }),
        },
        omit_if_empty: true,
    };

    // 24 realistic distinct OCSF (class_uid, activity_id, bindings) shapes across 100 distinct
    // CrowdStrike `event_simpleName` branches (1,300 total bindings > old 1,024 cap; ~300+ KiB
    // compiled VRL > old 256 KiB cap and <= new 512 KiB cap!).
    let sub_variant = (idx / 6) % 4;
    let tag_binding = FieldBinding {
        target_path: "metadata.event_code".to_string(),
        transform: TransformOp::Path {
            segments: vec!["event_simpleName".to_string()],
        },
        omit_if_empty: true,
    };

    match idx % 6 {
        0 => {
            let (act_id, act_name) = match sub_variant {
                0 => (1, "Launch"),
                1 => (2, "Terminate"),
                2 => (3, "Open"),
                _ => (4, "Inject"),
            };
            BranchSpec {
                name: format!("cs_proc_{idx:03}"),
                match_values: vec![event_name],
                match_conditions: Vec::new(),
                class_uid: 1007,
                class_name: "Process Activity".to_string(),
                category_uid: 1,
                category_name: "System Activity".to_string(),
                activity: ActivityRule::Constant {
                    activity_id: act_id,
                    activity_name: act_name.to_string(),
                },
                time: Some(time_op),
                status,
                severity_source: sev,
                bindings: vec![
                    path_b("device.hostname", "ComputerName"),
                    path_b("device.uid", "aid"),
                    ip_b("device.ip", "LocalAddressIP4"),
                    path_b("actor.user.name", "UserName"),
                    path_b("actor.user.uid", "UserSid"),
                    path_b("process.name", "ImageFileName"),
                    path_b("process.cmd_line", "CommandLine"),
                    int_b("process.pid", "TargetProcessId"),
                    path_b("process.file.path", "ImageFilePath"),
                    path_b("process.parent_process.name", "ParentBaseFileName"),
                    int_b("process.parent_process.pid", "ParentProcessId"),
                    path_b("message", "Summary"),
                    tag_binding,
                ],
                explicit_profiles: Vec::new(),
            }
        }
        1 => {
            let (act_id, act_name) = match sub_variant {
                0 => (1, "Open"),
                1 => (2, "Close"),
                2 => (3, "Reset"),
                _ => (4, "Fail"),
            };
            BranchSpec {
                name: format!("cs_net_{idx:03}"),
                match_values: vec![event_name],
                match_conditions: Vec::new(),
                class_uid: 4001,
                class_name: "Network Activity".to_string(),
                category_uid: 4,
                category_name: "Network Activity".to_string(),
                activity: ActivityRule::Constant {
                    activity_id: act_id,
                    activity_name: act_name.to_string(),
                },
                time: Some(time_op),
                status,
                severity_source: sev,
                bindings: vec![
                    path_b("device.uid", "aid"),
                    ip_b("src_endpoint.ip", "LocalAddressIP4"),
                    int_b("src_endpoint.port", "LocalPort"),
                    ip_b("dst_endpoint.ip", "RemoteAddressIP4"),
                    int_b("dst_endpoint.port", "RemotePort"),
                    path_b("connection_info.protocol_name", "ProtocolName"),
                    int_b("traffic.bytes_out", "BytesOut"),
                    int_b("traffic.bytes_in", "BytesIn"),
                    int_b("traffic.packets_out", "PacketsOut"),
                    path_b("actor.user.name", "UserName"),
                    path_b("actor.process.name", "ImageFileName"),
                    path_b("message", "Summary"),
                    tag_binding,
                ],
                explicit_profiles: Vec::new(),
            }
        }
        2 => {
            let (act_id, act_name) = match sub_variant {
                0 => (1, "Query"),
                1 => (2, "Response"),
                2 => (6, "Traffic"),
                _ => (99, "Other"),
            };
            BranchSpec {
                name: format!("cs_dns_{idx:03}"),
                match_values: vec![event_name],
                match_conditions: Vec::new(),
                class_uid: 4003,
                class_name: "DNS Activity".to_string(),
                category_uid: 4,
                category_name: "Network Activity".to_string(),
                activity: ActivityRule::Constant {
                    activity_id: act_id,
                    activity_name: act_name.to_string(),
                },
                time: Some(time_op),
                status,
                severity_source: sev,
                bindings: vec![
                    path_b("device.uid", "aid"),
                    ip_b("src_endpoint.ip", "LocalAddressIP4"),
                    int_b("src_endpoint.port", "LocalPort"),
                    ip_b("dst_endpoint.ip", "RemoteAddressIP4"),
                    int_b("dst_endpoint.port", "RemotePort"),
                    path_b("query.hostname", "DomainName"),
                    path_b("query.type", "RequestType"),
                    path_b("rcode", "ResponseCode"),
                    path_b("connection_info.protocol_name", "ProtocolName"),
                    path_b("actor.user.name", "UserName"),
                    path_b("actor.process.name", "ImageFileName"),
                    path_b("message", "Summary"),
                    tag_binding,
                ],
                explicit_profiles: Vec::new(),
            }
        }
        3 => {
            let (act_id, act_name) = match sub_variant {
                0 => (1, "Logon"),
                1 => (2, "Logoff"),
                2 => (3, "Authentication Ticket"),
                _ => (4, "Service Ticket Request"),
            };
            BranchSpec {
                name: format!("cs_auth_{idx:03}"),
                match_values: vec![event_name],
                match_conditions: Vec::new(),
                class_uid: 3002,
                class_name: "Authentication".to_string(),
                category_uid: 3,
                category_name: "Identity & Access Management".to_string(),
                activity: ActivityRule::Constant {
                    activity_id: act_id,
                    activity_name: act_name.to_string(),
                },
                time: Some(time_op),
                status,
                severity_source: sev,
                bindings: vec![
                    path_b("device.hostname", "ComputerName"),
                    path_b("device.uid", "aid"),
                    ip_b("src_endpoint.ip", "RemoteAddressIP4"),
                    int_b("src_endpoint.port", "RemotePort"),
                    ip_b("dst_endpoint.ip", "LocalAddressIP4"),
                    path_b("user.name", "UserName"),
                    path_b("user.uid", "UserSid"),
                    path_b("user.domain", "LogonDomain"),
                    path_b("service.name", "ServiceName"),
                    path_b("auth_protocol", "AuthProtocol"),
                    path_b("status_detail", "Reason"),
                    path_b("message", "Summary"),
                    tag_binding,
                ],
                explicit_profiles: Vec::new(),
            }
        }
        4 => {
            let (act_id, act_name) = match sub_variant {
                0 => (1, "Create"),
                1 => (2, "Read"),
                2 => (3, "Update"),
                _ => (4, "Delete"),
            };
            BranchSpec {
                name: format!("cs_file_{idx:03}"),
                match_values: vec![event_name],
                match_conditions: Vec::new(),
                class_uid: 1001,
                class_name: "File System Activity".to_string(),
                category_uid: 1,
                category_name: "System Activity".to_string(),
                activity: ActivityRule::Constant {
                    activity_id: act_id,
                    activity_name: act_name.to_string(),
                },
                time: Some(time_op),
                status,
                severity_source: sev,
                bindings: vec![
                    path_b("device.hostname", "ComputerName"),
                    path_b("device.uid", "aid"),
                    ip_b("device.ip", "LocalAddressIP4"),
                    path_b("actor.user.name", "UserName"),
                    path_b("actor.user.uid", "UserSid"),
                    path_b("actor.process.name", "ImageFileName"),
                    int_b("actor.process.pid", "TargetProcessId"),
                    path_b("file.name", "TargetFileName"),
                    path_b("file.path", "TargetFilePath"),
                    int_b("file.size", "FileSize"),
                    path_b("file.desc", "FileDesc"),
                    path_b("message", "Summary"),
                    tag_binding,
                ],
                explicit_profiles: Vec::new(),
            }
        }
        _ => {
            let (act_id, act_name) = match sub_variant {
                0 => (1, "Create"),
                1 => (2, "Read"),
                2 => (3, "Update"),
                _ => (4, "Delete"),
            };
            BranchSpec {
                name: format!("cs_api_{idx:03}"),
                match_values: vec![event_name],
                match_conditions: Vec::new(),
                class_uid: 6003,
                class_name: "API Activity".to_string(),
                category_uid: 6,
                category_name: "Application Activity".to_string(),
                activity: ActivityRule::Constant {
                    activity_id: act_id,
                    activity_name: act_name.to_string(),
                },
                time: Some(time_op),
                status,
                severity_source: sev,
                bindings: vec![
                    path_b("device.hostname", "ComputerName"),
                    path_b("device.uid", "aid"),
                    ip_b("src_endpoint.ip", "RemoteAddressIP4"),
                    path_b("actor.user.name", "UserName"),
                    path_b("actor.user.uid", "UserSid"),
                    path_b("api.operation", "ApiOperation"),
                    path_b("api.service.name", "ServiceName"),
                    path_b("api.request.uid", "RequestId"),
                    path_b("http_request.user_agent", "UserAgent"),
                    path_b("cloud.provider", "CloudProvider"),
                    path_b("cloud.region", "CloudRegion"),
                    path_b("message", "Summary"),
                    tag_binding,
                ],
                explicit_profiles: vec!["cloud".to_string()],
            }
        }
    }
}

fn make_crowdstrike_event(branch_idx: usize, var_idx: usize) -> String {
    let sec = (branch_idx + var_idx) % 60;
    let min = (branch_idx * 3 + var_idx) % 60;
    let hr = (branch_idx + var_idx * 2) % 24;
    let event_name = format!("CrowdStrikeEvent_{branch_idx:03}");
    let ts = format!("2026-12-26T{hr:02}:{min:02}:{sec:02}.123Z");
    let host = format!("wkstn-{:03}.corp.local", (branch_idx + var_idx) % 250);
    let aid = format!("aid-{branch_idx:03}-{var_idx:03}");
    let local_ip = format!("10.10.{}.{}", (branch_idx % 200) + 1, (var_idx % 200) + 1);
    let remote_ip = format!("198.51.100.{}", ((branch_idx + var_idx) % 200) + 1);
    let user = format!("analyst_{}", (branch_idx + var_idx) % 40);
    let sid = format!("S-1-5-21-1000-2000-{}", 1000 + branch_idx * 10 + var_idx);
    let outcome = if var_idx.is_multiple_of(4) {
        "FAIL"
    } else {
        "OK"
    };
    let summary = format!("CrowdStrike event {branch_idx:03} variation {var_idx}");

    match branch_idx % 6 {
        0 => json!({
            "event_simpleName": event_name,
            "timestamp": ts,
            "ComputerName": host,
            "aid": aid,
            "LocalAddressIP4": local_ip,
            "UserName": user,
            "UserSid": sid,
            "ImageFileName": format!("tool_{branch_idx:03}.exe"),
            "ImageFilePath": format!("C:\\Program Files\\Tools\\tool_{branch_idx:03}.exe"),
            "CommandLine": format!("tool_{branch_idx:03}.exe --run --iter {var_idx}"),
            "TargetProcessId": 1000 + branch_idx * 20 + var_idx,
            "ParentBaseFileName": "services.exe",
            "ParentProcessId": 640,
            "Outcome": outcome,
            "Severity": "Informational",
            "Summary": summary
        }),
        1 => json!({
            "event_simpleName": event_name,
            "timestamp": ts,
            "aid": aid,
            "LocalAddressIP4": local_ip,
            "LocalPort": 40000 + ((branch_idx * 17 + var_idx) % 20000),
            "RemoteAddressIP4": remote_ip,
            "RemotePort": 443,
            "ProtocolName": "TCP",
            "BytesOut": 512 + var_idx * 100,
            "BytesIn": 1024 + var_idx * 50,
            "PacketsOut": 8 + var_idx,
            "UserName": user,
            "ImageFileName": format!("tool_{branch_idx:03}.exe"),
            "Outcome": outcome,
            "Severity": "Informational",
            "Summary": summary
        }),
        2 => json!({
            "event_simpleName": event_name,
            "timestamp": ts,
            "aid": aid,
            "LocalAddressIP4": local_ip,
            "LocalPort": 40000 + ((branch_idx * 17 + var_idx) % 20000),
            "RemoteAddressIP4": remote_ip,
            "RemotePort": 53,
            "ProtocolName": "UDP",
            "DomainName": format!("host-{branch_idx:03}-{var_idx:02}.example.net"),
            "RequestType": "A",
            "ResponseCode": "NOERROR",
            "UserName": user,
            "ImageFileName": format!("tool_{branch_idx:03}.exe"),
            "Outcome": outcome,
            "Severity": "Informational",
            "Summary": summary
        }),
        3 => json!({
            "event_simpleName": event_name,
            "timestamp": ts,
            "ComputerName": host,
            "aid": aid,
            "RemoteAddressIP4": remote_ip,
            "RemotePort": 443,
            "LocalAddressIP4": local_ip,
            "UserName": user,
            "UserSid": sid,
            "LogonDomain": "CORP",
            "ServiceName": format!("falcon-svc-{}", branch_idx % 10),
            "AuthProtocol": "Kerberos",
            "Reason": "InteractiveLogon",
            "Outcome": outcome,
            "Severity": "Informational",
            "Summary": summary
        }),
        4 => json!({
            "event_simpleName": event_name,
            "timestamp": ts,
            "ComputerName": host,
            "aid": aid,
            "LocalAddressIP4": local_ip,
            "UserName": user,
            "UserSid": sid,
            "ImageFileName": format!("tool_{branch_idx:03}.exe"),
            "TargetProcessId": 1000 + branch_idx * 20 + var_idx,
            "TargetFileName": format!("report_{branch_idx:03}_{var_idx:02}.log"),
            "TargetFilePath": format!("C:\\Temp\\report_{branch_idx:03}_{var_idx:02}.log"),
            "FileSize": 4096 + var_idx * 32,
            "FileDesc": "Audit artifact",
            "Outcome": outcome,
            "Severity": "Informational",
            "Summary": summary
        }),
        _ => json!({
            "event_simpleName": event_name,
            "timestamp": ts,
            "ComputerName": host,
            "aid": aid,
            "RemoteAddressIP4": remote_ip,
            "UserName": user,
            "UserSid": sid,
            "ApiOperation": format!("UpdatePolicy_{branch_idx:03}"),
            "ServiceName": format!("falcon-svc-{}", branch_idx % 10),
            "RequestId": format!("req-{branch_idx:03}-{var_idx:04}"),
            "UserAgent": "FalconAPI/2.0",
            "CloudProvider": "AWS",
            "CloudRegion": "us-east-1",
            "Outcome": outcome,
            "Severity": "Informational",
            "Summary": summary
        }),
    }
    .to_string()
}

#[test]
fn crowdstrike_100_branch_polymorphic_scale_1000_variations() {
    ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
    let t0 = Instant::now();
    let contract = OcsfContract::global();

    let mut branches = Vec::with_capacity(100);
    let mut goldens = Vec::with_capacity(100);
    let mut one_per_branch_samples = Vec::with_capacity(100);
    for idx in 0..100 {
        let b = build_crowdstrike_branch(idx);
        let raw = make_crowdstrike_event(idx, 0);
        let exp_act = match &b.activity {
            ActivityRule::Constant { activity_id, .. } => Some(*activity_id),
            ActivityRule::Mapped { .. } => None,
        };
        goldens.push(GoldenSample {
            raw: raw.clone(),
            expect_class_uid: b.class_uid,
            expect_activity_id: exp_act,
        });
        one_per_branch_samples.push(raw);
        branches.push(b);
    }

    let total_bindings: usize = branches.iter().map(|b| b.bindings.len()).sum();
    assert_eq!(branches.len(), 100);
    assert_eq!(
        total_bindings, 1_300,
        "100-branch IR must exceed old 1,024 binding cap"
    );

    let ir = OcsfParserIr {
        parser_name: "crowdstrike_fdr_100_ocsf".to_string(),
        source_type: "crowdstrike_fdr_100".to_string(),
        vendor_name: "CrowdStrike".to_string(),
        product_name: "Falcon FDR".to_string(),
        ocsf_version: contract.version().to_string(),
        framing: FramingSpec {
            envelope: EnvelopeKind::None,
            format: DetectedFormat::Json,
            regex_templates: Vec::new(),
        },
        router: RouterSpec {
            discriminator_path: Some(vec!["event_simpleName".to_string()]),
            discriminator_normalize: None,
            branches,
        },
        golden_samples: goldens,
    };

    ir.validate_static().expect("100-branch IR static validation");

    let metrics = compile_ir_to_vrl_with_metrics(&ir, contract)
        .expect("100-branch CrowdStrike IR must compile cleanly");
    assert_eq!(metrics.vrl_byte_limit, MAX_SAFE_VRL_SOURCE_BYTES);
    assert_eq!(MAX_SAFE_VRL_SOURCE_BYTES, 512 * 1024);
    assert_eq!(metrics.branch_vrl_bytes.len(), 24);
    assert!(
        metrics.vrl_bytes > 256 * 1024 && metrics.vrl_bytes <= MAX_SAFE_VRL_SOURCE_BYTES,
        "100-branch compiled VRL ({} bytes) must exceed old 256 KiB cap and fit under new 512 KiB cap ({})",
        metrics.vrl_bytes,
        MAX_SAFE_VRL_SOURCE_BYTES
    );

    let compiled = compile_vrl_safe(&metrics.vrl)
        .expect("100-branch compiled VRL must pass compile_vrl_safe under 512 KiB limit");

    let yaml = render_parser_yaml(&ir, &metrics.vrl).expect("render_parser_yaml");
    assert!(
        yaml.len() < 2 * 1024 * 1024,
        "100-branch parser.yaml ({} bytes) must fit under 2 MiB MAX_PARSER_YAML_BYTES",
        yaml.len()
    );

    // Verify recommended_embedded_golden_cap(100) preserves ALL 100 branch goldens without truncation!
    assert_eq!(MAX_EMBEDDED_GOLDEN_CAP, 256);
    assert_eq!(recommended_embedded_golden_cap(100), 100);
    assert_eq!(recommended_embedded_golden_cap(256), 256);
    assert_eq!(recommended_embedded_golden_cap(300), 256);

    let embedded_yaml =
        embed_sanitized_golden_samples_in_yaml(&yaml, &[], recommended_embedded_golden_cap(100))
            .expect("embed 100 stratified goldens");
    let parsed_embedded = parse_parser_yaml(&embedded_yaml).expect("parse embedded yaml");
    assert_eq!(
        parsed_embedded.golden_samples.len(),
        100,
        "all 100 branch goldens must be preserved without truncation"
    );

    let marker_vrl = compile_ir_to_vrl_with_branch_markers(&ir, contract).unwrap();
    let marker_compiled = compile_vrl_safe(&marker_vrl).unwrap();
    let mut hit_branches = BTreeSet::new();
    for g in &parsed_embedded.golden_samples {
        let out = execute_vrl_on_sample(&marker_compiled, &g.raw).unwrap();
        hit_branches.insert(out[BRANCH_MARKER_KEY].as_u64().unwrap() as usize);
    }
    assert_eq!(
        hit_branches.len(),
        100,
        "all 100 distinct branches must be covered by embedded goldens"
    );

    // Verify byte-budget enforcement (MAX_EMBEDDED_GOLDEN_TOTAL_BYTES = 256 KiB) while prioritizing
    // 1 golden per branch over huge payloads.
    let mut huge_external = Vec::new();
    let huge_pad = "Z".repeat(25_000);
    for idx in 0..20 {
        let mut obj: serde_json::Map<String, Value> =
            serde_json::from_str(&make_crowdstrike_event(idx, 1)).unwrap();
        obj.insert("ExtraBlob".to_string(), Value::String(huge_pad.clone()));
        huge_external.push(Value::Object(obj).to_string());
    }
    let mut ir_empty_g = ir.clone();
    ir_empty_g.golden_samples.clear();
    let yaml_empty_g = render_parser_yaml(&ir_empty_g, &metrics.vrl).unwrap();
    let bounded_yaml = embed_sanitized_golden_samples_in_yaml(&yaml_empty_g, &huge_external, 100)
        .expect("byte-bounded golden embedding");
    let parsed_bounded = parse_parser_yaml(&bounded_yaml).unwrap();
    let bounded_bytes: usize = parsed_bounded
        .golden_samples
        .iter()
        .map(|g| g.raw.len())
        .sum();
    assert!(
        bounded_bytes <= MAX_EMBEDDED_GOLDEN_TOTAL_BYTES,
        "embedded golden total bytes ({bounded_bytes}) must stay <= {MAX_EMBEDDED_GOLDEN_TOTAL_BYTES}"
    );
    assert!(
        parsed_bounded.golden_samples.len() >= 8 && parsed_bounded.golden_samples.len() < 20,
        "20x25KiB goldens must be byte-capped cleanly, got {} goldens ({bounded_bytes} bytes)",
        parsed_bounded.golden_samples.len()
    );

    // Execute 1,200 variations (12 per branch x 100 branches) and assert 100% accuracy & contract validity!
    let expected_classes = [1007u32, 4001, 4003, 3002, 1001, 6003];
    let mut executed = 0usize;
    for branch_idx in 0..100 {
        let exp_class = expected_classes[branch_idx % 6];
        for var_idx in 0..12 {
            let raw = make_crowdstrike_event(branch_idx, var_idx);
            let out = execute_vrl_on_sample(&compiled, &raw).unwrap_or_else(|e| {
                panic!("VRL runtime error on branch {branch_idx} var {var_idx}: {e}")
            });
            assert_eq!(
                out["class_uid"].as_u64(),
                Some(u64::from(exp_class)),
                "branch {branch_idx} var {var_idx} wrong class_uid: {out}"
            );
            assert!(
                out["time"].as_i64().unwrap_or(0) > 1_700_000_000_000,
                "branch {branch_idx} var {var_idx} missing positive time"
            );
            assert!(!has_truthy_parse_fallback(&out));
            let val = contract.validate_event(&out);
            assert!(
                val.valid && val.errors.is_empty(),
                "branch {branch_idx} var {var_idx} failed OCSF validation: {:?}",
                val.errors
            );
            executed += 1;
        }
    }
    assert_eq!(executed, 1_200);

    // Full 5-Gate verification across all 100 branches!
    let profile = ocsf_forge::profiler::profile_samples(&one_per_branch_samples);
    let report = verify_parser_with_contract(
        &profile,
        &ir,
        &metrics.vrl,
        &one_per_branch_samples,
        0.55,
        contract,
    );
    assert!(
        report.passed,
        "100-branch CrowdStrike parser must pass all 5 gates: errors={:?}",
        report.errors
    );
    assert_eq!(report.samples_parsed_ok, 100);

    // Verify 100 unseen CrowdStrike event names fall back cleanly with real time + parse_fallback=true!
    for u in 0..100 {
        let raw = json!({
            "event_simpleName": format!("NovelFalconEvent_{u:03}"),
            "timestamp": format!("2026-12-26T16:{:02}:{:02}.000Z", u / 60, u % 60),
            "ComputerName": "wkstn-999.corp.local",
            "aid": "aid-unknown"
        })
        .to_string();
        let out = execute_vrl_on_sample(&compiled, &raw).unwrap();
        assert_eq!(out["class_uid"].as_u64(), Some(0));
        assert!(out["time"].as_i64().unwrap_or(0) > 1_700_000_000_000);
        assert_eq!(out["unmapped"]["parse_fallback"], Value::Bool(true));
        assert!(!is_intentional_base_event_output(&out, &raw, &ir));
    }

    eprintln!(
        "[NAN-6205] CrowdStrike 100-branch stress: vrl={}B, yaml={}B, 1,200 variations + 5-Gate + 100 fallbacks passed in {:.2?}",
        metrics.vrl_bytes,
        yaml.len(),
        t0.elapsed()
    );
}

fn build_parity_router_ir(
    name: &str,
    norm: Option<DiscriminatorNormalize>,
    branches: Vec<BranchSpec>,
) -> OcsfParserIr {
    OcsfParserIr {
        parser_name: format!("{name}_ocsf"),
        source_type: name.to_string(),
        vendor_name: "ParityTest".to_string(),
        product_name: "Parity".to_string(),
        ocsf_version: OcsfContract::global().version().to_string(),
        framing: FramingSpec {
            envelope: EnvelopeKind::None,
            format: DetectedFormat::Json,
            regex_templates: Vec::new(),
        },
        router: RouterSpec {
            discriminator_path: Some(vec!["disc".to_string()]),
            discriminator_normalize: norm,
            branches,
        },
        golden_samples: Vec::new(),
    }
}

fn simple_api_branch(
    name: &str,
    match_values: Vec<String>,
    match_conditions: Vec<BranchMatch>,
    class_uid: u32,
) -> BranchSpec {
    let (class_name, category_uid, category_name, activity_id, activity_name, extra_bindings) =
        match class_uid {
            3002 => (
                "Authentication",
                3,
                "Identity & Access Management",
                1,
                "Logon",
                vec![FieldBinding {
                    target_path: "user.name".to_string(),
                    transform: TransformOp::Path {
                        segments: vec!["actor".to_string()],
                    },
                    omit_if_empty: true,
                }],
            ),
            4001 => (
                "Network Activity",
                4,
                "Network Activity",
                1,
                "Open",
                vec![FieldBinding {
                    target_path: "src_endpoint.ip".to_string(),
                    transform: TransformOp::IpGuard {
                        input: Box::new(TransformOp::Path {
                            segments: vec!["ip".to_string()],
                        }),
                    },
                    omit_if_empty: true,
                }],
            ),
            _ => (
                "API Activity",
                6,
                "Application Activity",
                1,
                "Create",
                vec![
                    FieldBinding {
                        target_path: "api.operation".to_string(),
                        transform: TransformOp::Path {
                            segments: vec!["op".to_string()],
                        },
                        omit_if_empty: true,
                    },
                    FieldBinding {
                        target_path: "actor.user.name".to_string(),
                        transform: TransformOp::Path {
                            segments: vec!["actor".to_string()],
                        },
                        omit_if_empty: true,
                    },
                ],
            ),
        };
    BranchSpec {
        name: name.to_string(),
        match_values,
        match_conditions,
        class_uid,
        class_name: class_name.to_string(),
        category_uid,
        category_name: category_name.to_string(),
        activity: ActivityRule::Constant {
            activity_id,
            activity_name: activity_name.to_string(),
        },
        time: Some(TransformOp::ParseTimestamp {
            input: Box::new(TransformOp::Path {
                segments: vec!["ts".to_string()],
            }),
            format_hint: None,
        }),
        status: None,
        severity_source: None,
        bindings: extra_bindings,
        explicit_profiles: Vec::new(),
    }
}

#[test]
fn discriminator_normalize_rust_vs_vrl_parity_1000_variations_and_ends_with() {
    ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
    let t0 = Instant::now();

    // 0. Static validation rejects empty/oversized normalizer delimiters and empty EndsWith suffix.
    let bad_after = build_parity_router_ir(
        "bad_after",
        Some(DiscriminatorNormalize::AfterDelimiter {
            delimiter: String::new(),
        }),
        vec![simple_api_branch("a", vec!["x".into()], vec![], 6003)],
    );
    assert!(bad_after.validate_static().is_err());

    let bad_after_long = build_parity_router_ir(
        "bad_after_long",
        Some(DiscriminatorNormalize::AfterDelimiter {
            delimiter: "x".repeat(65),
        }),
        vec![simple_api_branch("a", vec!["x".into()], vec![], 6003)],
    );
    assert!(bad_after_long.validate_static().is_err());

    let bad_last = build_parity_router_ir(
        "bad_last",
        Some(DiscriminatorNormalize::LastSegment {
            delimiter: String::new(),
        }),
        vec![simple_api_branch("a", vec!["x".into()], vec![], 6003)],
    );
    assert!(bad_last.validate_static().is_err());

    let bad_endswith = build_parity_router_ir(
        "bad_ew",
        None,
        vec![simple_api_branch(
            "a",
            vec![],
            vec![BranchMatch::EndsWith {
                suffix: String::new(),
                field_path: None,
            }],
            6003,
        )],
    );
    assert!(bad_endswith.validate_static().is_err());

    // 1. Profiler normalizer auto-detection thresholds (>= 80%).
    assert_eq!(
        detect_discriminator_normalizer(&[
            "projects/p1/logs/nat",
            "organizations/123/logs/audit",
            "folders/456/logs/fw",
            "billingAccounts/789/logs/bill",
            "plain_noise",
        ]),
        Some(DiscriminatorNormalize::AfterDelimiter {
            delimiter: "/logs/".to_string()
        })
    );
    assert_eq!(
        detect_discriminator_normalizer(&[
            "projects/p1/logs/nat",
            "projects/p2/logs/fw",
            "plain_a",
            "plain_b",
        ]),
        None,
        "50% < 80% must not trigger normalizer"
    );
    assert_eq!(
        detect_discriminator_normalizer(&[
            "arn:aws:iam::111122223333:role/Admin",
            "arn:aws-us-gov:sts::444455556666:assumed-role/Ops/sess1",
            "arn:aws:lambda:us-east-1:777788889999:function:audit:1",
            "arn:aws:ec2:eu-west-1:000011112222:instance/i-1234",
        ]),
        Some(DiscriminatorNormalize::AwsArnResource)
    );
    assert_eq!(
        detect_discriminator_normalizer(&[
            "https://a.example.com/v1/users/123",
            "https://b.example.com:8443/v1/sessions/456?x=1",
            "http://c.example.com/v2/auth/login",
            "https://d.example.com/v1/audit/events",
        ]),
        Some(DiscriminatorNormalize::UrlPath)
    );

    let mut total_checked = 0usize;

    // 2. AWS ARN normalization: 350+ variations across unseen partitions/accounts/regions + edge cases.
    let arn_norm = DiscriminatorNormalize::AwsArnResource;
    let arn_ir = build_parity_router_ir(
        "aws_arn_parity",
        Some(arn_norm.clone()),
        vec![
            simple_api_branch("iam_role", vec!["iam:role".into()], vec![], 3002),
            simple_api_branch("sts_assumed", vec!["sts:assumed-role".into()], vec![], 3002),
            simple_api_branch("ec2_inst", vec!["ec2:instance".into()], vec![], 4001),
            simple_api_branch("lambda_fn", vec!["lambda:function".into()], vec![], 6003),
            simple_api_branch("kms_key", vec!["kms:key".into()], vec![], 6003),
            simple_api_branch("iam_root", vec!["iam:root".into()], vec![], 3002),
        ],
    );
    let arn_vrl = compile_ir_to_vrl(&arn_ir).expect("compile AWS ARN normalizer IR");
    let arn_compiled = compile_vrl_safe(&arn_vrl).expect("compile_vrl_safe AWS ARN");

    let partitions = ["aws", "aws-cn", "aws-us-gov"];
    let regions = ["", "us-east-1", "eu-west-1", "ap-southeast-2", "us-gov-west-1"];
    let arn_templates: &[(&str, &str, u32)] = &[
        ("iam", "role/AdminRole-{}", 3002),
        ("sts", "assumed-role/SecOps-{}/session-{}", 3002),
        ("ec2", "instance/i-0abcdef{:06x}", 4001),
        ("lambda", "function:audit-fn-{}:prod", 6003),
        ("kms", "key/550e8400-e29b-41d4-a716-{:012}", 6003),
        ("iam", "root", 3002),
        ("s3", "tenant-bucket-{}/logs/a.json", 0), // unseen resource -> fallback!
        ("not-an-arn-{}", "", 0),                  // malformed -> fallback!
    ];
    for i in 0..360 {
        let part = partitions[i % partitions.len()];
        let reg = regions[i % regions.len()];
        let acct = format!("{:012}", 100_000_000_000u64 + i as u64 * 137);
        let (svc, res_tpl, exp_class) = arn_templates[i % arn_templates.len()];
        let raw_disc = if res_tpl.is_empty() {
            svc.replace("{}", &i.to_string())
        } else if res_tpl.contains("{:06x}") {
            format!("arn:{part}:{svc}:{reg}:{acct}:instance/i-0abcdef{i:06x}")
        } else if res_tpl.contains("{:012}") {
            format!(
                "arn:{part}:{svc}:{reg}:{acct}:key/550e8400-e29b-41d4-a716-{i:012}"
            )
        } else if res_tpl == "root" {
            format!("arn:{part}:{svc}:{reg}:{acct}:root")
        } else {
            let res = res_tpl.replace("{}", &i.to_string());
            format!("arn:{part}:{svc}:{reg}:{acct}:{res}")
        };
        let rust_norm = arn_norm.apply(&raw_disc);
        let expected_from_rust = match rust_norm.as_str() {
            "iam:role" | "sts:assumed-role" | "iam:root" => 3002,
            "ec2:instance" => 4001,
            "lambda:function" | "kms:key" => 6003,
            _ => 0,
        };
        assert_eq!(expected_from_rust, exp_class, "Rust apply mismatch on {raw_disc}");

        let raw_ev = json!({
            "disc": raw_disc,
            "ts": "2026-12-26T12:00:00Z",
            "actor": "alice",
            "ip": "198.51.100.10",
            "op": "Invoke"
        })
        .to_string();
        let out = execute_vrl_on_sample(&arn_compiled, &raw_ev).unwrap();
        assert_eq!(
            out["class_uid"].as_u64(),
            Some(u64::from(expected_from_rust)),
            "AWS ARN Rust-vs-VRL parity failure on {raw_disc} (rust={rust_norm:?}): {out}"
        );
        if exp_class == 0 {
            assert_eq!(out["unmapped"]["parse_fallback"], Value::Bool(true));
            assert!(out["time"].as_i64().unwrap_or(0) > 1_700_000_000_000);
        }
        total_checked += 1;
    }

    // 3. URL Path normalization: 360+ variations across unseen hosts/ports/queries/fragments/IDs.
    let url_norm = DiscriminatorNormalize::UrlPath;
    let url_ir = build_parity_router_ir(
        "url_path_parity",
        Some(url_norm.clone()),
        vec![
            simple_api_branch("user_sess", vec!["/v1/users/{id}/sessions/{id}".into()], vec![], 3002),
            simple_api_branch("multi_num", vec!["/api/{id}/{id}/{id}/{id}".into()], vec![], 6003),
            simple_api_branch("root_hit", vec!["/".into()], vec![], 4001),
            simple_api_branch("bare_item", vec!["/v2/items/{id}".into()], vec![], 6003),
        ],
    );
    let url_vrl = compile_ir_to_vrl(&url_ir).expect("compile URL path IR");
    let url_compiled = compile_vrl_safe(&url_vrl).expect("compile_vrl_safe URL");

    for i in 0..360 {
        let host = format!("tenant-{i:03}.edge.example.com");
        let uuid = format!("550e8400-e29b-41d4-a716-{i:012x}");
        let raw_disc = match i % 6 {
            0 => format!("https://{host}:8443/v1/users/{}/sessions/{uuid}?token=abc&v={i}#top", 1000 + i),
            1 => format!("HTTP://{host}/api/{}/{}/{}/{}#frag?q=1", i, i + 1, i + 2, i + 3),
            2 => format!("https://{host}?health=1#ok"),
            3 => format!("/v2/items/{}?expand=true#sec", 50000 + i),
            4 => format!("https://{host}/unseen/path/{i}"),
            _ => format!("plain_non_url_{i}"),
        };
        let rust_norm = url_norm.apply(&raw_disc);
        let expected_from_rust: u32 = match rust_norm.as_str() {
            "/v1/users/{id}/sessions/{id}" => 3002,
            "/api/{id}/{id}/{id}/{id}" | "/v2/items/{id}" => 6003,
            "/" => 4001,
            _ => 0,
        };
        let raw_ev = json!({
            "disc": raw_disc,
            "ts": "2026-12-26T12:00:00Z",
            "actor": "bob",
            "ip": "198.51.100.20",
            "op": "Get"
        })
        .to_string();
        let out = execute_vrl_on_sample(&url_compiled, &raw_ev).unwrap();
        assert_eq!(
            out["class_uid"].as_u64(),
            Some(u64::from(expected_from_rust)),
            "URL Path Rust-vs-VRL parity failure on {raw_disc} (rust={rust_norm:?}): {out}"
        );
        total_checked += 1;
    }

    // 4. LastSegment (including multi-char `::` delimiter & trailing delimiters) + AfterDelimiter: 200 variations.
    let ls_norm = DiscriminatorNormalize::LastSegment {
        delimiter: "::".to_string(),
    };
    let ls_ir = build_parity_router_ir(
        "last_seg_parity",
        Some(ls_norm.clone()),
        vec![
            simple_api_branch("login", vec!["login".into()], vec![], 3002),
            simple_api_branch("flow", vec!["flow".into()], vec![], 4001),
            simple_api_branch("audit", vec!["audit".into()], vec![], 6003),
        ],
    );
    let ls_vrl = compile_ir_to_vrl(&ls_ir).expect("compile LastSegment IR");
    let ls_compiled = compile_vrl_safe(&ls_vrl).expect("compile_vrl_safe LastSegment");

    for i in 0..200 {
        let raw_disc = match i % 5 {
            0 => format!("org_{i}::auth::login"),
            1 => format!("org_{i}::net::flow::::"),
            2 => "::audit::".to_string(),
            3 => "login".to_string(),
            _ => format!("org_{i}::unknown_{i}"),
        };
        let rust_norm = ls_norm.apply(&raw_disc);
        let expected_from_rust: u32 = match rust_norm.as_str() {
            "login" => 3002,
            "flow" => 4001,
            "audit" => 6003,
            _ => 0,
        };
        let raw_ev = json!({
            "disc": raw_disc,
            "ts": "2026-12-26T12:00:00Z",
            "actor": "carol",
            "ip": "198.51.100.30",
            "op": "Audit"
        })
        .to_string();
        let out = execute_vrl_on_sample(&ls_compiled, &raw_ev).unwrap();
        assert_eq!(
            out["class_uid"].as_u64(),
            Some(u64::from(expected_from_rust)),
            "LastSegment Rust-vs-VRL parity failure on {raw_disc} (rust={rust_norm:?}): {out}"
        );
        total_checked += 1;
    }

    // 5. BranchMatch::EndsWith (both default disc and field_path override) + Recipe YAML round-trip: 150 variations.
    let ew_ir = build_parity_router_ir(
        "ends_with_parity",
        None,
        vec![
            simple_api_branch(
                "nat_suffix",
                vec![],
                vec![BranchMatch::EndsWith {
                    suffix: "%2Fnat_flows".to_string(),
                    field_path: None,
                }],
                4001,
            ),
            simple_api_branch(
                "auth_override_suffix",
                vec![],
                vec![BranchMatch::EndsWith {
                    suffix: ".auth.login".to_string(),
                    field_path: Some(vec!["sub_channel".to_string()]),
                }],
                3002,
            ),
        ],
    );
    let ew_recipe = ir_to_recipe_yaml(&ew_ir).expect("EndsWith recipe yaml");
    let ew_rt = recipe_yaml_to_ir(&ew_recipe, OcsfContract::global()).expect("EndsWith rt");
    assert_eq!(
        ew_rt.router.branches[0].match_conditions,
        ew_ir.router.branches[0].match_conditions
    );
    let ew_vrl = compile_ir_to_vrl(&ew_ir).expect("compile EndsWith IR");
    let ew_compiled = compile_vrl_safe(&ew_vrl).expect("compile_vrl_safe EndsWith");

    for i in 0..150 {
        let (disc, sub, exp_class) = match i % 3 {
            0 => (
                format!("projects/p-{i}/logs/compute.googleapis.com%2Fnat_flows"),
                "none".to_string(),
                4001u32,
            ),
            1 => (
                format!("projects/p-{i}/logs/other"),
                format!("tenant-{i}.auth.login"),
                3002u32,
            ),
            _ => (
                format!("projects/p-{i}/logs/unmatched_{i}"),
                format!("tenant-{i}.misc"),
                0u32,
            ),
        };
        let raw_ev = json!({
            "disc": disc,
            "sub_channel": sub,
            "ts": "2026-12-26T12:00:00Z",
            "actor": "dave",
            "ip": "198.51.100.40",
            "op": "Other"
        })
        .to_string();
        let out = execute_vrl_on_sample(&ew_compiled, &raw_ev).unwrap();
        assert_eq!(out["class_uid"].as_u64(), Some(u64::from(exp_class)));
        if exp_class == 0 {
            assert_eq!(out["unmapped"]["parse_fallback"], Value::Bool(true));
            assert!(out["time"].as_i64().unwrap_or(0) > 1_700_000_000_000);
        }
        total_checked += 1;
    }

    // 6. Static validation + delta-merge invariants for DiscriminatorNormalize & EndsWith.
    let mut bad_ctrl = build_parity_router_ir(
        "bad_ctrl_delim",
        Some(DiscriminatorNormalize::LastSegment {
            delimiter: "\n".to_string(),
        }),
        vec![simple_api_branch("b0", vec!["x".into()], vec![], 6003)],
    );
    assert!(
        bad_ctrl.validate_static().is_err(),
        "control-character discriminator delimiter must be rejected by validate_static"
    );
    bad_ctrl.router.discriminator_normalize = None;
    bad_ctrl.router.branches[0].match_conditions = vec![BranchMatch::EndsWith {
        suffix: String::new(),
        field_path: None,
    }];
    assert!(
        bad_ctrl.validate_static().is_err(),
        "empty BranchMatch::EndsWith suffix must be rejected by validate_static"
    );

    // Recipe YAML round-trip preserves DiscriminatorNormalize cleanly.
    let ls_recipe = ir_to_recipe_yaml(&ls_ir).expect("LastSegment recipe yaml");
    let ls_rt = recipe_yaml_to_ir(&ls_recipe, OcsfContract::global()).expect("LastSegment rt");
    assert_eq!(
        ls_rt.router.discriminator_normalize,
        ls_ir.router.discriminator_normalize
    );

    // Delta merge preserves prior_ir's DiscriminatorNormalize AND never mutates a legacy prior_ir
    // that already has a discriminator_path without normalization.
    let prior_gcp = build_parity_router_ir(
        "prior_gcp",
        Some(DiscriminatorNormalize::AfterDelimiter {
            delimiter: "/logs/".to_string(),
        }),
        vec![simple_api_branch(
            "nat",
            vec!["projects/legacy-p/logs/compute.googleapis.com%2Fnat_flows".into()],
            vec![],
            4001,
        )],
    );
    let delta_gcp = build_parity_router_ir(
        "delta_gcp",
        Some(DiscriminatorNormalize::AfterDelimiter {
            delimiter: "/logs/".to_string(),
        }),
        vec![
            // Duplicate normalized key must be stripped instead of colliding with v1 rule.
            simple_api_branch(
                "nat_dup",
                vec!["compute.googleapis.com%2Fnat_flows".into()],
                vec![],
                4001,
            ),
            simple_api_branch(
                "audit_new",
                vec!["cloudaudit.googleapis.com%2Factivity".into()],
                vec![],
                6003,
            ),
        ],
    );
    let merged_gcp = ocsf_forge::ir::merge_delta_rules_into_prior_ir(&prior_gcp, &delta_gcp)
        .expect("merge delta GCP IR");
    assert_eq!(
        merged_gcp.router.discriminator_normalize,
        prior_gcp.router.discriminator_normalize
    );
    assert_eq!(
        merged_gcp.router.branches.len(),
        2,
        "normalized duplicate branch must be stripped while new delta branch is appended"
    );

    let legacy_prior = build_parity_router_ir(
        "legacy_no_norm",
        None,
        vec![simple_api_branch(
            "legacy_prefix",
            vec![],
            vec![BranchMatch::StartsWith {
                prefix: "projects/legacy/".to_string(),
                field_path: None,
            }],
            4001,
        )],
    );
    let merged_legacy = ocsf_forge::ir::merge_delta_rules_into_prior_ir(&legacy_prior, &delta_gcp)
        .expect("merge into legacy prior IR");
    assert_eq!(
        merged_legacy.router.discriminator_normalize, None,
        "delta merge must NEVER mutate an existing v1 router's discriminator_normalize"
    );

    assert!(
        total_checked >= 1_000,
        "parity suite must test >= 1,000 variations, got {total_checked}"
    );
    eprintln!(
        "[NAN-6205] DiscriminatorNormalize + EndsWith parity stress: {total_checked} variations passed in {:.2?}",
        t0.elapsed()
    );
}

#[test]
fn fable_r1_regressions_after_delimiter_last_segment_spoof_golden_and_vrl_guard() {
    ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
    let contract = OcsfContract::global();

    // P1-1: Non-idempotent AfterDelimiter{"/"} on "tenant-a/auth/login" with branch literal "auth/login"
    // MUST NOT double-strip "auth/login" to "login" in _disc_routes or branch matching!
    let slash_norm = DiscriminatorNormalize::AfterDelimiter {
        delimiter: "/".to_string(),
    };
    let slash_ir = build_parity_router_ir(
        "after_delim_non_idempotent",
        Some(slash_norm.clone()),
        vec![
            simple_api_branch("auth_login", vec!["auth/login".into()], vec![], 3002),
            simple_api_branch("net_flow", vec!["net/flow".into()], vec![], 4001),
        ],
    );
    let slash_vrl = compile_ir_to_vrl(&slash_ir).expect("compile slash AfterDelimiter IR");
    assert!(
        slash_vrl.contains("\"auth/login\""),
        "_disc_routes must keep already-normalized literal \"auth/login\" intact"
    );
    let slash_compiled = compile_vrl_safe(&slash_vrl).expect("compile_vrl_safe slash IR");
    for tenant in ["tenant-a", "tenant-b", "prod-eu-west-01"] {
        let raw_auth = json!({
            "disc": format!("{tenant}/auth/login"),
            "ts": "2026-12-26T12:00:00Z",
            "actor": "alice",
            "ip": "198.51.100.5",
            "op": "Login"
        })
        .to_string();
        let out = execute_vrl_on_sample(&slash_compiled, &raw_auth).unwrap();
        assert_eq!(
            out["class_uid"].as_u64(),
            Some(3002),
            "tenant {tenant}/auth/login must route to 3002: {out}"
        );
        assert!(!has_truthy_parse_fallback(&out));
    }

    // P1-2: LastSegment Rust-vs-VRL exact parity on overlapping multi-char delimiters.
    for (delim, inputs) in [
        ("::", vec!["org:::login", "foo:::::", "org::auth::login", "::::"]),
        ("--", vec!["a---b", "x----y", "only--", "----"]),
        ("aba", vec!["xababaY", "xababa", "ababab", "abaz"]),
    ] {
        let norm = DiscriminatorNormalize::LastSegment {
            delimiter: delim.to_string(),
        };
        let expected_vals: Vec<String> = inputs.iter().map(|s| norm.apply(s)).collect();
        let mut unique_vals = expected_vals.clone();
        unique_vals.sort();
        unique_vals.dedup();
        let branches: Vec<BranchSpec> = unique_vals
            .iter()
            .enumerate()
            .map(|(i, v)| {
                simple_api_branch(
                    &format!("seg_{i}"),
                    vec![v.clone()],
                    vec![],
                    if i.is_multiple_of(2) { 6003 } else { 4001 },
                )
            })
            .collect();
        let ir = build_parity_router_ir("last_seg_overlap", Some(norm.clone()), branches);
        let vrl = compile_ir_to_vrl(&ir).expect("compile LastSegment overlap IR");
        let compiled = compile_vrl_safe(&vrl).expect("compile_vrl_safe LastSegment overlap IR");
        for (raw_disc, rust_norm) in inputs.iter().zip(expected_vals.iter()) {
            let expected_class = unique_vals
                .iter()
                .position(|u| u == rust_norm)
                .map(|i| if i.is_multiple_of(2) { 6003u64 } else { 4001u64 })
                .unwrap();
            let ev = json!({
                "disc": raw_disc,
                "ts": "2026-12-26T12:00:00Z",
                "actor": "bob",
                "ip": "198.51.100.6",
                "op": "Check"
            })
            .to_string();
            let out = execute_vrl_on_sample(&compiled, &ev).unwrap();
            assert_eq!(
                out["class_uid"].as_u64(),
                Some(expected_class),
                "LastSegment(delim={delim:?}) Rust ({rust_norm:?}) vs VRL mismatch on {raw_disc:?}: {out}"
            );
        }
    }

    // P1-3: Untrusted sender spoofing `parse_fallback`, `parse_error`, `parse_failure` on a
    // healthy matched event MUST NOT leak into `.unmapped`!
    let spoof_ev = json!({
        "disc": "tenant-spoof/auth/login",
        "ts": "2026-12-26T12:00:00Z",
        "actor": "mallory",
        "ip": "198.51.100.99",
        "op": "Login",
        "parse_fallback": true,
        "parse_error": "spoofed_error",
        "parse_failure": "1",
        "benign_extra": "keep_me"
    })
    .to_string();
    let spoof_out = execute_vrl_on_sample(&slash_compiled, &spoof_ev).unwrap();
    assert_eq!(spoof_out["class_uid"].as_u64(), Some(3002));
    assert!(
        !has_truthy_parse_fallback(&spoof_out),
        "spoofed sender parse_fallback must be stripped on healthy matched event: {spoof_out}"
    );
    let unmapped = spoof_out["unmapped"]
        .as_object()
        .expect("benign_extra stays in unmapped");
    assert_eq!(unmapped.get("benign_extra").and_then(Value::as_str), Some("keep_me"));
    assert!(unmapped.get("parse_fallback").is_none());
    assert!(unmapped.get("parse_error").is_none());
    assert!(unmapped.get("parse_failure").is_none());

    // P1-4: Golden embedding MUST reject router-fallback events (`unmapped.parse_fallback: true`)
    // instead of persisting them as `expect: { class_uid: 0 }` goldens!
    let good_ev = json!({
        "disc": "tenant-1/auth/login",
        "ts": "2026-12-26T12:00:00Z",
        "actor": "alice",
        "ip": "198.51.100.10",
        "op": "Login"
    })
    .to_string();
    let unmatched_ev = json!({
        "disc": "tenant-1/unseen/shape",
        "ts": "2026-12-26T12:00:00Z",
        "actor": "alice",
        "ip": "198.51.100.10",
        "op": "Other"
    })
    .to_string();
    let base_yaml = render_parser_yaml(&slash_ir, &slash_vrl).expect("render slash yaml");
    let embedded_yaml = embed_sanitized_golden_samples_in_yaml(
        &base_yaml,
        &[unmatched_ev.clone(), good_ev.clone()],
        12,
    )
    .expect("embed goldens skipping fallback");
    let parsed_doc = parse_parser_yaml(&embedded_yaml).expect("parse embedded yaml");
    assert_eq!(parsed_doc.golden_samples.len(), 1);
    assert_eq!(
        parsed_doc.golden_samples[0].expect_class_uid, 3002,
        "unmatched router fallback must NEVER be embedded as a class_uid: 0 golden"
    );

    // P1-5: 100-branch IR where branches 0, 1, 2 carry ~85 KiB payloads and branches 3..100
    // carry compact ~1 KiB payloads MUST cover >= 98 branches (all 97 compact + 1 large), NOT 4!
    let mut branches_100 = Vec::with_capacity(100);
    let mut samples_100 = Vec::with_capacity(100);
    for idx in 0..100 {
        branches_100.push(build_crowdstrike_branch(idx));
        let mut raw_v: Value =
            serde_json::from_str(&make_crowdstrike_event(idx, 0)).expect("valid json");
        if idx < 3 {
            raw_v["HugePayload"] = Value::String("Z".repeat(85 * 1024));
        }
        samples_100.push(raw_v.to_string());
    }
    let ir_100 = OcsfParserIr {
        parser_name: "cs_100_strat_fairness_ocsf".to_string(),
        source_type: "cs_100_strat_fairness".to_string(),
        vendor_name: "CrowdStrike".to_string(),
        product_name: "Falcon".to_string(),
        ocsf_version: contract.version().to_string(),
        framing: FramingSpec {
            envelope: EnvelopeKind::None,
            format: DetectedFormat::Json,
            regex_templates: Vec::new(),
        },
        router: RouterSpec {
            discriminator_path: Some(vec!["event_simpleName".to_string()]),
            discriminator_normalize: None,
            branches: branches_100,
        },
        golden_samples: Vec::new(),
    };
    let vrl_100 = compile_ir_to_vrl(&ir_100).expect("compile 100-branch fairness IR");
    let yaml_100 = render_parser_yaml(&ir_100, &vrl_100).expect("render 100-branch yaml");
    let strat_yaml = embed_sanitized_golden_samples_in_yaml(
        &yaml_100,
        &samples_100,
        recommended_embedded_golden_cap(100),
    )
    .expect("stratify 100 branches with 3 huge + 97 compact payloads");
    let strat_doc = parse_parser_yaml(&strat_yaml).expect("parse stratified yaml");
    let total_strat_bytes: usize = strat_doc.golden_samples.iter().map(|g| g.raw.len()).sum();
    assert!(
        strat_doc.golden_samples.len() >= 98,
        "expected >= 98 branches covered (all 97 compact + >=1 huge), got {}",
        strat_doc.golden_samples.len()
    );
    assert!(
        total_strat_bytes <= ocsf_forge::vrl_compiler::MAX_EMBEDDED_GOLDEN_TOTAL_BYTES,
        "stratified goldens must respect 256 KiB byte budget, got {total_strat_bytes}B"
    );

    // P2-1: compile_vrl_safe blocks nested-if (3^D) and nested-call (2^C) compile bombs pre-parse,
    // AND compiles large >8 KiB VRL safely on a small 2 MiB caller stack via 32 MiB scoped stack.
    let mut nested_if_bomb = String::new();
    for i in 0..14 {
        nested_if_bomb.push_str(&format!("if .f{i} == 1 {{ "));
    }
    nested_if_bomb.push_str(".hit = true; .a = 1; .b = 2; .c = 3; .d = 4 ");
    for _ in 0..14 {
        nested_if_bomb.push_str("} ");
    }
    let if_err = match compile_vrl_safe(&nested_if_bomb) {
        Err(err) => err,
        Ok(_) => panic!("14-deep nested `if` bomb must be rejected pre-parse"),
    };
    assert!(
        if_err.contains("type-check work budget"),
        "expected type-check work budget error for nested `if` bomb, got: {if_err}"
    );

    // Fable R2 P1-1 regression: object literals inside `if` predicates (`if {} == {} { ... }`
    // and `if .a == {} { ... }`) MUST NOT bypass `MAX_SAFE_VRL_IF_NESTING_DEPTH` (both lexer
    // `prev == Value` guard and AST `vrl_ast_safety_check` enforce the bound).
    for (label, pred) in [
        ("empty_obj_eq", "if {} == {} { "),
        ("field_eq_obj", "if .a == {} { "),
    ] {
        let mut obj_if_bomb = String::new();
        for _ in 0..14 {
            obj_if_bomb.push_str(pred);
        }
        obj_if_bomb.push_str(".hit = true ");
        for _ in 0..14 {
            obj_if_bomb.push_str("} ");
        }
        let err = match compile_vrl_safe(&obj_if_bomb) {
            Err(e) => e,
            Ok(_) => panic!("14-deep `{label}` nested `if` bomb must be rejected"),
        };
        assert!(
            err.contains("nested `if` depth") || err.contains("type-check work budget"),
            "expected nested `if` depth / work budget error for `{label}`, got: {err}"
        );
    }

    let mut nested_call_bomb = String::from(".x = ");
    for _ in 0..22 {
        nested_call_bomb.push_str("to_string!(");
    }
    nested_call_bomb.push_str("\"a\"");
    for _ in 0..22 {
        nested_call_bomb.push(')');
    }
    let call_err = match compile_vrl_safe(&nested_call_bomb) {
        Err(err) => err,
        Ok(_) => panic!("22-deep nested call bomb must be rejected pre-parse"),
    };
    assert!(
        call_err.contains("type-check work budget"),
        "expected type-check work budget error for nested call bomb, got: {call_err}"
    );

    // Compile our 367 KiB 100-branch VRL from a 2 MiB worker thread (verifying 32 MiB scoped stack).
    let vrl_for_thread = vrl_100.clone();
    std::thread::Builder::new()
        .name("tiny-2m-caller".to_string())
        .stack_size(2 * 1024 * 1024)
        .spawn(move || {
            compile_vrl_safe(&vrl_for_thread)
                .expect("367 KiB VRL must compile cleanly from a 2 MiB thread via 32 MiB scoped stack");
        })
        .expect("spawn 2 MiB caller thread")
        .join()
        .expect("2 MiB caller thread must not overflow stack");

    // P3-1: `has_truthy_parse_fallback` parity ("null" and 0 falsy; 1 and true truthy).
    assert!(!has_truthy_parse_fallback(&json!({ "unmapped": { "parse_fallback": "null" } })));
    assert!(!has_truthy_parse_fallback(&json!({ "unmapped": { "parse_fallback": "NULL" } })));
    assert!(!has_truthy_parse_fallback(&json!({ "unmapped": { "parse_fallback": 0 } })));
    assert!(has_truthy_parse_fallback(&json!({ "unmapped": { "parse_fallback": 1 } })));
    assert!(has_truthy_parse_fallback(&json!({ "unmapped": { "parse_fallback": true } })));
}
