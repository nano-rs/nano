// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6207 Mandatory 1,000+ Variation Skewed-Stream E2E Stress Suite:
//!
//! 1. **CrowdStrike 1,500-event 90/10 skewed stream:**
//!    Feeds 1,500 events across 25 distinct `event_simpleName` types (1,350 noisy `DnsRequest` +
//!    150 rare events spread across 24 distinct security event types, including 1- and 2-occurrence
//!    shapes!) through `ParserRegistry` -> `SourceShapeCatalog` -> `sample_stratified(All, 64)` ->
//!    asserts ALL 25 distinct shapes appear -> runs Etch synthesis (`ForgeEngine::offline`) ->
//!    compiles & executes generated VRL against ALL 1,500 events -> asserts 100% pass OCSF 1.10.0
//!    contract (`class_uid > 0`, `time > 0`, no `parse_fallback`, no `unmapped.unmapped.*`).
//!
//! 2. **Multi-project GCP Cloud Logging 1,000-event skewed stream:**
//!    Feeds 1,000 events across 10 GCP projects (`proj-01`..`proj-10`) & 4 `logName` families
//!    (`compute.googleapis.com%2Fnat_flows`, `stdout`, `cloudaudit.googleapis.com%2Factivity`,
//!    `compute.googleapis.com%2Ffirewall`) through `SourceShapeCatalog` -> asserts `logName`
//!    normalization collapses projects into **4 shapes** (NOT 40!) -> runs Etch synthesis ->
//!    asserts 0 baked project IDs in VRL/IR -> executes against 1,000 events across **unseen
//!    projects `proj-99`..`proj-105`** (plus `organizations/` and `folders/`) -> asserts 100%
//!    clean OCSF 1.10.0 parse!
//!
//! 3. **AWS CloudTrail 500-event Phase 1 -> Phase 2 incremental drift:**
//!    Synthesizes Phase-1 Etch v1 (3 `eventName` types), hot-swaps v1 into `ParserRegistry`,
//!    streams 500 mixed events introducing 6 rare unseen CloudTrail event types -> captures
//!    unmatched events in `ParserRegistry::shape_catalog()` -> `sample_stratified(Unmatched, 64)`
//!    -> runs `NAN-6206` additive repair (`repair_on_drift_with_prior_ir`) -> executes v2 against
//!    ALL 500 events (Phase 1 + Phase 2) -> asserts 100% pass OCSF 1.10.0 with 0 regressions!
//!
//! 4. **Security, GDPR Art. 17 & Global Memory Cap E2E:**
//!    Cross-tenant isolation (`tenant-a` vs `tenant-b` vs `Tenant-A`), GDPR Art. 17 scrub purging
//!    matching PII exemplars with exact `global_bytes` accounting, and tight
//!    `NANO_SHAPE_CATALOG_MAX_BYTES` global LRU eviction under multi-tenant flood.

use nano_spool::ingest::{
    compute_shape_key, ParserRegistry, SampleMode, SourceShapeCatalog, MAX_EXEMPLAR_BYTES,
};
use nano_spool::storage::live_store::{GdprErasureMode, GdprErasureRule, GdprMemoryScrubber};
use ocsf_forge::cegis::{ForgeConfig, ForgeEngine};
use ocsf_forge::contract::OcsfContract;
use ocsf_forge::ir::DiscriminatorNormalize;
use ocsf_forge::verifier::{
    compile_vrl_safe, execute_vrl_on_sample, has_truthy_parse_fallback,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

fn json_non_empty_str<'a>(root: &'a Value, path: &[&str]) -> bool {
    let mut cur = root;
    for seg in path {
        let Some(next) = cur.get(*seg) else {
            return false;
        };
        cur = next;
    }
    cur.as_str().is_some_and(|s| !s.trim().is_empty())
}

fn assert_ocsf_1_10_clean(contract: &OcsfContract, out: &Value, ctx: &str) {
    let class_uid = out["class_uid"].as_u64().unwrap_or(0) as u32;
    assert_ne!(class_uid, 0, "{ctx}: fell back to base class_uid=0: {out}");
    let time_ms = out["time"].as_i64().unwrap_or(0);
    assert!(
        time_ms > 1_700_000_000_000,
        "{ctx}: expected valid epoch ms `time > 1_700_000_000_000`, got {time_ms}: {out}"
    );
    assert!(
        !has_truthy_parse_fallback(out),
        "{ctx}: unexpected truthy unmapped.parse_fallback: {out}"
    );
    if let Some(um) = out.get("unmapped").and_then(Value::as_object) {
        assert!(
            !um.contains_key("unmapped"),
            "{ctx}: double-wrapped unmapped.unmapped.* detected: {out}"
        );
    }
    let val = contract.validate_event(out);
    assert!(
        val.valid && val.errors.is_empty(),
        "{ctx}: OCSF 1.10.0 contract validation failed: errors={:?}, out={out}",
        val.errors
    );
}

// =============================================================================
// 1. CrowdStrike 1,500-event 90/10 skewed stream across 25 distinct shapes
// =============================================================================

const CS_RARE_TYPES: [&str; 24] = [
    "ProcessRollup2",
    "SyntheticProcessRollup2",
    "ProcessBlocked",
    "ScriptControlScanTelemetry",
    "ProcessInject",
    "NetworkConnectIP4",
    "NetworkListenIP4",
    "NetworkReceiveAcceptIP4",
    "NetworkCloseIP4",
    "HttpRequestDetect",
    "UserLogon",
    "UserLogonFailed2",
    "UserLogoff",
    "UserIdentity",
    "KerberosTicketRequest",
    "PeFileWritten",
    "NewExecutableWritten",
    "ElfFileWritten",
    "MachOFileWritten",
    "FileDeleteInfo",
    "SuspiciousDnsRequest",
    "DnsLookupsFailed",
    "AsepValueUpdate",
    "DriverLoad",
];

fn make_cs_event(event_name: &str, family: usize, idx: usize) -> String {
    let sec = idx % 60;
    let min = (idx / 60) % 60;
    let hr = (idx / 3600) % 24;
    let ts = format!("2026-12-26T{hr:02}:{min:02}:{sec:02}.123Z");
    let host = format!("wkstn-{:03}.corp.local", idx % 200);
    let local_ip = format!("10.20.{}.{}", (idx / 200) % 200 + 1, (idx % 200) + 1);
    let remote_ip = format!("198.51.100.{}", (idx % 200) + 1);
    let user = format!("user_{}", idx % 60);

    match family {
        // DNS Activity (4003)
        0 => json!({
            "event_simpleName": event_name,
            "timestamp": ts,
            "src_ip": local_ip,
            "dst_ip": "198.51.100.53",
            "qname": format!("host-{idx:04}.svc.example.net"),
            "qtype": if idx % 5 == 0 { "AAAA" } else { "A" },
            "rcode": if idx % 17 == 0 { "NXDOMAIN" } else { "NOERROR" },
            "protocol": "udp"
        }),
        // Process Activity (1007)
        1 => json!({
            "event_simpleName": event_name,
            "timestamp": ts,
            "ComputerName": host,
            "UserName": user,
            "ImageFileName": format!("/usr/bin/edr_bin_{}", idx % 25),
            "CommandLine": format!("edr_bin_{} --flag {idx}", idx % 25),
            "TargetProcessId": 2000 + idx,
            "ParentBaseFileName": "systemd"
        }),
        // Network Activity (4001)
        2 => json!({
            "event_simpleName": event_name,
            "timestamp": ts,
            "src_ip": local_ip,
            "src_port": 35000 + (idx % 20000),
            "dst_ip": remote_ip,
            "dst_port": 443,
            "protocol": "tcp",
            "action": "allow",
            "bytes_out": 256 + idx * 12
        }),
        // Authentication (3002)
        3 => json!({
            "event_simpleName": event_name,
            "timestamp": ts,
            "ComputerName": host,
            "src_ip": remote_ip,
            "user": user,
            "auth_protocol": "kerberos",
            "auth_result": if idx % 4 == 0 { "failure" } else { "success" }
        }),
        // File System Activity (1001)
        _ => json!({
            "event_simpleName": event_name,
            "timestamp": ts,
            "ComputerName": host,
            "actor_user": user,
            "file_path": format!("/var/lib/app/file_{idx:04}.bin"),
            "file_name": format!("file_{idx:04}.bin"),
            "file_action": "create"
        }),
    }
    .to_string()
}

#[tokio::test]
async fn crowdstrike_1500_skewed_90_10_stream_25_shapes_e2e_etch() {
    let t0 = Instant::now();
    let contract = OcsfContract::v1_10_0();
    let registry = ParserRegistry::new();
    let base_ts = 1_766_758_000_000_i64;

    // Distribution across 150 rare events covering all 24 rare shapes (including 1- and 2-count ultra-rare shapes!).
    // Sum = 4*1 + 4*2 + 4*4 + 4*6 + 4*9 + 4*15 + 2 = 4 + 8 + 16 + 24 + 36 + 60 + 2 = 150!
    let rare_counts: [usize; 24] = [
        1, 1, 1, 1, // 4 ultra-rare shapes appearing ONCE out of 1,500 (0.067%!)
        2, 2, 2, 2, // 4 ultra-rare shapes appearing TWICE
        4, 4, 4, 4, // 4 rare shapes
        6, 6, 6, 6, // 4 rare shapes
        9, 9, 9, 9, // 4 uncommon shapes
        16, 16, 15, 15, // 4 moderate shapes
    ];
    assert_eq!(rare_counts.iter().sum::<usize>(), 150);

    let mut all_events: Vec<(String, String)> = Vec::with_capacity(1_500);
    // Interleave 1,350 noisy DnsRequest (90%) with the 150 rare events (10%), placing several
    // 1-count shapes near the VERY END of the 1,500-event stream!
    let mut rare_queue: Vec<(String, String)> = Vec::with_capacity(150);
    for (r_idx, (&ev_name, &count)) in CS_RARE_TYPES.iter().zip(rare_counts.iter()).enumerate() {
        let family = match r_idx {
            0..=4 => 1,   // Process
            5..=9 => 2,   // Network
            10..=14 => 3, // Auth
            15..=19 => 4, // File
            20..=21 => 0, // DNS
            _ => 1,       // Process
        };
        for c in 0..count {
            let raw = make_cs_event(ev_name, family, r_idx * 100 + c + 1);
            rare_queue.push((ev_name.to_string(), raw));
        }
    }
    assert_eq!(rare_queue.len(), 150);
    // Reverse so the 1-count shapes appear late (around indices 1460..1499).
    rare_queue.reverse();

    let mut rare_iter = rare_queue.into_iter();
    for i in 0..1_350usize {
        all_events.push(("DnsRequest".to_string(), make_cs_event("DnsRequest", 0, i)));
        if (i + 1) % 9 == 0 {
            if let Some(rare) = rare_iter.next() {
                all_events.push(rare);
            }
        }
    }
    all_events.extend(rare_iter);
    assert_eq!(all_events.len(), 1_500);

    // Feed ALL 1,500 events through the real `ParserRegistry` ingest hot path (no parser installed yet
    // -> every event is unmatched, exercising 100% unmatched capture into `SourceShapeCatalog`).
    for (seq, (_name, raw)) in all_events.iter().enumerate() {
        let _rec = registry.parse_raw_for_tenant(
            "tenant-cs",
            Some("crowdstrike_fdr"),
            raw,
            base_ts + seq as i64,
            0,
        );
    }

    // Stratified sampling with limit = 64 MUST surface ALL 25 distinct shapes despite 90% DnsRequest noise!
    let stratified = registry.shape_catalog().sample_stratified(
        "tenant-cs",
        "crowdstrike_fdr",
        SampleMode::All,
        64,
    );
    assert_eq!(
        stratified.total_shapes_seen, 25,
        "catalog must track all 25 CrowdStrike shapes"
    );
    assert_eq!(stratified.unmatched_shapes_seen, 25);

    let mut seen_names: BTreeSet<String> = BTreeSet::new();
    for sample in &stratified.samples {
        let v: Value = serde_json::from_str(sample).expect("valid JSON sample");
        if let Some(n) = v["event_simpleName"].as_str() {
            seen_names.insert(n.to_string());
        }
    }
    assert!(
        seen_names.contains("DnsRequest"),
        "stratified set missing DnsRequest"
    );
    for expected in CS_RARE_TYPES {
        assert!(
            seen_names.contains(expected),
            "0.07% rare shape `{expected}` was drowned out! seen={seen_names:?}"
        );
    }
    assert_eq!(seen_names.len(), 25, "ALL 25 distinct shapes must appear in stratified samples");

    // Synthesize OCSF 1.10.0 parser with Etch (`ForgeEngine::offline`) from the stratified samples.
    let engine = ForgeEngine::offline(ForgeConfig::default());
    let artifact = engine
        .forge(&stratified.samples, Some("crowdstrike_fdr"))
        .await
        .expect("Etch synthesis on 25-shape CrowdStrike stratified samples must succeed");
    assert!(
        artifact.verification.passed,
        "CrowdStrike 25-branch parser must pass all 5 gates: errors={:?}",
        artifact.verification.errors
    );
    assert!(
        artifact.ir.router.branches.len() >= 5,
        "synthesized IR must contain multi-branch router covering all 25 event_simpleName types, got {}",
        artifact.ir.router.branches.len()
    );

    // Compile and execute the synthesized VRL against ALL 1,500 events!
    let compiled = compile_vrl_safe(&artifact.parser_vrl).expect("compile_vrl_safe");
    let mut class_counts: BTreeMap<u32, usize> = BTreeMap::new();
    let mut mapped_dns_qname = 0usize;
    let mut mapped_proc_cmd = 0usize;
    let mut mapped_net_src_ip = 0usize;
    let mut mapped_auth_user = 0usize;
    let mut mapped_file_name = 0usize;
    for (idx, (ev_name, raw)) in all_events.iter().enumerate() {
        let out = execute_vrl_on_sample(&compiled.program, raw)
            .unwrap_or_else(|e| panic!("CrowdStrike VRL error idx={idx} ({ev_name}): {e}"));
        assert_ocsf_1_10_clean(contract, &out, &format!("cs idx={idx} ({ev_name})"));
        let uid = out["class_uid"].as_u64().unwrap_or(0) as u32;
        *class_counts.entry(uid).or_insert(0) += 1;
        if uid == 4003 && json_non_empty_str(&out, &["query", "hostname"]) {
            mapped_dns_qname += 1;
        }
        if uid == 1007 && json_non_empty_str(&out, &["process", "cmd_line"]) {
            mapped_proc_cmd += 1;
        }
        if uid == 4001 && json_non_empty_str(&out, &["src_endpoint", "ip"]) {
            mapped_net_src_ip += 1;
        }
        if uid == 3002
            && (json_non_empty_str(&out, &["user", "name"])
                || json_non_empty_str(&out, &["actor", "user", "name"]))
        {
            mapped_auth_user += 1;
        }
        if uid == 1001
            && (json_non_empty_str(&out, &["file", "name"])
                || json_non_empty_str(&out, &["file", "path"]))
        {
            mapped_file_name += 1;
        }
    }
    assert_eq!(
        class_counts.values().sum::<usize>(),
        1_500,
        "100% of 1,500 events must parse cleanly"
    );
    assert!(
        class_counts.len() >= 4,
        "expected >= 4 distinct OCSF classes across 25 CrowdStrike types, got {class_counts:?}"
    );
    assert_eq!(mapped_dns_qname, *class_counts.get(&4003).unwrap_or(&0), "DNS query.hostname must be mapped");
    assert!(mapped_proc_cmd > 0, "Process Activity process.cmd_line must be mapped");
    assert!(mapped_net_src_ip > 0, "Network Activity src_endpoint.ip must be mapped");
    assert!(mapped_auth_user > 0, "Authentication user.name must be mapped");
    assert!(mapped_file_name > 0, "File System Activity file.name/path must be mapped");
    eprintln!(
        "[NAN-6207 E2E 1/4] CrowdStrike 1,500 skewed events (25 shapes, 90/10 skew) -> 100% OCSF 1.10.0 clean in {:.2}s (classes={class_counts:?})",
        t0.elapsed().as_secs_f64()
    );
}

// =============================================================================
// 2. Multi-project GCP Cloud Logging 1,000-event skewed stream (10 projects -> 4 shapes!)
// =============================================================================

fn make_gcp_nat(scope: &str, proj_label: &str, idx: usize) -> String {
    let sec = idx % 60;
    let min = (idx / 60) % 60;
    let hr = (idx / 3600) % 24;
    json!({
        "insertId": format!("nat-{idx:06}"),
        "logName": format!("{scope}/logs/compute.googleapis.com%2Fnat_flows"),
        "timestamp": format!("2026-12-26T{hr:02}:{min:02}:{sec:02}.100Z"),
        "severity": "INFO",
        "resource": {
            "type": "nat_gateway",
            "labels": { "project_id": proj_label, "region": "us-central1" }
        },
        "jsonPayload": {
            "allocation_status": "OK",
            "connection": {
                "src_ip": format!("10.20.{}.{}", (idx / 200) % 200 + 1, (idx % 200) + 1),
                "src_port": 30000 + (idx % 20000),
                "dest_ip": format!("198.51.100.{}", (idx % 200) + 1),
                "dest_port": 443,
                "protocol": 6
            },
            "nat_ip": format!("203.0.113.{}", (idx % 200) + 1),
            "bytes_sent": 1024 + idx * 13,
            "packets_sent": 10 + (idx % 50)
        }
    })
    .to_string()
}

fn make_gcp_stdout(scope: &str, proj_label: &str, idx: usize) -> String {
    let sec = idx % 60;
    let min = (idx / 60) % 60;
    let hr = (idx / 3600) % 24;
    json!({
        "insertId": format!("std-{idx:06}"),
        "logName": format!("{scope}/logs/stdout"),
        "timestamp": format!("2026-12-26T{hr:02}:{min:02}:{sec:02}.150Z"),
        "severity": "INFO",
        "resource": {
            "type": "k8s_container",
            "labels": { "project_id": proj_label }
        },
        "jsonPayload": {
            "client_ip": format!("10.60.{}.{}", (idx / 200) % 200 + 1, (idx % 200) + 1),
            "http_method": if idx % 2 == 0 { "GET" } else { "POST" },
            "url": format!("https://api.corp.example/v1/items/{idx}"),
            "status_code": 200,
            "user_agent": "gke-ingress/1.28"
        }
    })
    .to_string()
}

fn make_gcp_audit(scope: &str, proj_label: &str, idx: usize) -> String {
    let sec = idx % 60;
    let min = (idx / 60) % 60;
    let hr = (idx / 3600) % 24;
    let methods = [
        "google.iam.admin.v1.CreateServiceAccount",
        "google.iam.admin.v1.SetIamPolicy",
        "v1.compute.instances.insert",
        "storage.buckets.update",
    ];
    let res_types = ["gce_instance", "service_account", "gcs_bucket"];
    json!({
        "insertId": format!("aud-{idx:06}"),
        "logName": format!("{scope}/logs/cloudaudit.googleapis.com%2Factivity"),
        "timestamp": format!("2026-12-26T{hr:02}:{min:02}:{sec:02}.200Z"),
        "severity": "NOTICE",
        "resource": {
            "type": res_types[idx % res_types.len()],
            "labels": { "project_id": proj_label }
        },
        "protoPayload": {
            "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
            "serviceName": "iam.googleapis.com",
            "methodName": methods[idx % methods.len()],
            "resourceName": format!("{scope}/serviceAccounts/sa-{idx}"),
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

fn make_gcp_firewall(scope: &str, proj_label: &str, idx: usize) -> String {
    let sec = idx % 60;
    let min = (idx / 60) % 60;
    let hr = (idx / 3600) % 24;
    let disp = if idx % 3 == 0 { "DENIED" } else { "ALLOWED" };
    json!({
        "insertId": format!("fw-{idx:06}"),
        "logName": format!("{scope}/logs/compute.googleapis.com%2Ffirewall"),
        "timestamp": format!("2026-12-26T{hr:02}:{min:02}:{sec:02}.300Z"),
        "severity": "NOTICE",
        "resource": {
            "type": "gce_subnetwork",
            "labels": { "project_id": proj_label }
        },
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
async fn gcp_cloud_logging_1000_multi_project_4_shapes_collapse_e2e_etch() {
    let t0 = Instant::now();
    let contract = OcsfContract::v1_10_0();
    let catalog = SourceShapeCatalog::with_max_bytes(4 * 1024 * 1024);
    let base_ts = 1_766_758_000_000_i64;

    // Stream 1,000 skewed events across 10 GCP projects (`proj-01`..`proj-10`) and 4 `logName` families:
    // 780 nat_flows, 140 stdout, 60 cloudaudit, 20 firewall.
    for idx in 0..1_000usize {
        let proj = format!("proj-{:02}", (idx % 10) + 1);
        let scope = format!("projects/{proj}");
        let raw = if idx < 780 {
            make_gcp_nat(&scope, &proj, idx)
        } else if idx < 920 {
            make_gcp_stdout(&scope, &proj, idx)
        } else if idx < 980 {
            make_gcp_audit(&scope, &proj, idx)
        } else {
            make_gcp_firewall(&scope, &proj, idx)
        };
        catalog.record_event("tenant-gcp", "gcp_cloud_logging", &raw, true, false, base_ts + idx as i64);
    }

    let stratified = catalog.sample_stratified("tenant-gcp", "gcp_cloud_logging", SampleMode::All, 64);
    assert_eq!(
        stratified.total_shapes_seen, 4,
        "10 GCP projects across 4 logName families MUST collapse into 4 shapes (NOT 40!): shapes={:?}",
        stratified.shapes
    );
    assert_eq!(stratified.shapes.len(), 4);
    assert!(
        stratified.samples.len() >= 4,
        "expected >= 4 exemplars across 4 shapes, got {}",
        stratified.samples.len()
    );

    // Synthesize GCP parser via Etch (`ForgeEngine::offline`).
    let engine = ForgeEngine::offline(ForgeConfig::default());
    let artifact = engine
        .forge(&stratified.samples, Some("gcp_cloud_logging"))
        .await
        .expect("Etch synthesis for 4-family multi-project GCP must succeed");
    assert!(
        artifact.verification.passed,
        "GCP parser must pass all 5 gates: errors={:?}",
        artifact.verification.errors
    );
    assert_eq!(
        artifact.ir.router.discriminator_normalize,
        Some(DiscriminatorNormalize::AfterDelimiter {
            delimiter: "/logs/".to_string()
        }),
        "GCP router must use AfterDelimiter(/logs/) normalizer"
    );

    // Zero baked project IDs in compiled VRL or serialized IR router!
    // (Note: `artifact.ir.golden_samples` intentionally preserves verbatim training inputs;
    //  the router rules & compiled VRL must contain ZERO literal project IDs.)
    let router_json = serde_json::to_string(&artifact.ir.router).expect("serialize IR router");
    for p in 1..=10 {
        let pid = format!("proj-{p:02}");
        assert!(
            !artifact.parser_vrl.contains(&pid),
            "compiled VRL baked literal project ID `{pid}`:\n{}",
            artifact.parser_vrl
        );
        assert!(
            !router_json.contains(&pid),
            "serialized IR router baked literal project ID `{pid}`: {router_json}"
        );
    }

    // Compile and execute against 1,000 events across COMPLETELY UNSEEN projects `proj-99`..`proj-105`
    // plus `organizations/` and `folders/` scopes!
    let compiled = compile_vrl_safe(&artifact.parser_vrl).expect("compile GCP VRL");
    let unseen_scopes = [
        ("projects/proj-99", "proj-99"),
        ("projects/proj-100", "proj-100"),
        ("projects/proj-101", "proj-101"),
        ("projects/proj-102", "proj-102"),
        ("projects/proj-103", "proj-103"),
        ("projects/proj-104", "proj-104"),
        ("projects/proj-105", "proj-105"),
        ("organizations/555000111222", "org-555"),
        ("folders/888000333444", "folder-888"),
        ("projects/enterprise-unseen-prod-analytics-99999", "enterprise-99999"),
    ];
    let mut class_counts: BTreeMap<u32, usize> = BTreeMap::new();
    let mut gcp_src_ip_mapped = 0usize;
    let mut gcp_api_op_mapped = 0usize;
    let mut gcp_http_url_mapped = 0usize;
    for idx in 0..1_000usize {
        let (scope, proj_label) = unseen_scopes[idx % unseen_scopes.len()];
        let raw = match idx % 4 {
            0 => make_gcp_nat(scope, proj_label, idx),
            1 => make_gcp_stdout(scope, proj_label, idx),
            2 => make_gcp_audit(scope, proj_label, idx),
            _ => make_gcp_firewall(scope, proj_label, idx),
        };
        let out = execute_vrl_on_sample(&compiled.program, &raw)
            .unwrap_or_else(|e| panic!("GCP unseen VRL error idx={idx} ({scope}): {e}"));
        assert_ocsf_1_10_clean(contract, &out, &format!("gcp unseen idx={idx} ({scope})"));
        let uid = out["class_uid"].as_u64().unwrap_or(0) as u32;
        *class_counts.entry(uid).or_insert(0) += 1;
        if json_non_empty_str(&out, &["src_endpoint", "ip"]) {
            gcp_src_ip_mapped += 1;
        }
        if json_non_empty_str(&out, &["api", "operation"]) {
            gcp_api_op_mapped += 1;
        }
        if json_non_empty_str(&out, &["http_request", "url", "url_string"])
            || json_non_empty_str(&out, &["http_request", "http_method"])
        {
            gcp_http_url_mapped += 1;
        }
    }
    assert_eq!(class_counts.values().sum::<usize>(), 1_000);
    assert!(
        class_counts.len() >= 3,
        "expected >= 3 distinct OCSF classes across 4 GCP families, got {class_counts:?}"
    );
    assert!(gcp_src_ip_mapped >= 500, "GCP NAT/Firewall/HTTP src_endpoint.ip must be mapped (got {gcp_src_ip_mapped})");
    assert_eq!(gcp_api_op_mapped, 250, "all 250 GCP Cloud Audit events must map api.operation");
    assert_eq!(gcp_http_url_mapped, 250, "all 250 GCP stdout HTTP events must map http_request fields");
    eprintln!(
        "[NAN-6207 E2E 2/4] GCP 1,000 multi-project events (10 projects -> 4 shapes, 0 baked IDs, 1,000 unseen-project executions) -> 100% OCSF 1.10.0 clean in {:.2}s (classes={class_counts:?})",
        t0.elapsed().as_secs_f64()
    );
}

// =============================================================================
// 3. AWS CloudTrail 500-event Phase 1 -> Phase 2 incremental drift auto-heal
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
                "AuthorizeSecurityGroupIngress" | "RunInstances" | "CreateSnapshot" => "ec2.amazonaws.com",
                "StopLogging" => "cloudtrail.amazonaws.com",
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
async fn aws_cloudtrail_500_phase1_to_phase2_drift_auto_heal_e2e() {
    let t0 = Instant::now();
    let contract = OcsfContract::v1_10_0();
    let engine = ForgeEngine::offline(ForgeConfig::default());

    let phase1_types = [
        "ConsoleLogin",
        "CreateAccessKey",
        "AuthorizeSecurityGroupIngress",
    ];
    let phase2_unseen_types = [
        "PutBucketPolicy",
        "CreateUser",
        "AttachRolePolicy",
        "RunInstances",
        "StopLogging",
        "CreateSnapshot",
    ];

    // Phase 1: Synthesize v1 CloudTrail parser on 3 initial event types.
    let mut v1_samples = Vec::new();
    for &ev in &phase1_types {
        for i in 0..3 {
            v1_samples.push(make_cloudtrail_event(ev, i));
        }
    }
    let v1 = engine
        .forge(&v1_samples, Some("aws_cloudtrail_custom"))
        .await
        .expect("Phase 1 CloudTrail v1 synthesis must succeed");
    assert!(
        v1.verification.passed,
        "CloudTrail v1 must pass 5 gates: {:?}",
        v1.verification.errors
    );
    assert_eq!(v1.ir.router.branches.len(), 3);

    // Hot-swap v1 into a live `ParserRegistry`.
    let registry = ParserRegistry::new();
    registry
        .hot_swap_parser_with_options(
            "aws_cloudtrail_custom_ocsf",
            &v1.parser_vrl,
            "1.10.0",
            &["aws_cloudtrail_custom".to_string()],
            None,
        )
        .expect("hot-swap CloudTrail v1");

    // Stream 500 mixed events (440 known Phase-1 + 60 rare unseen Phase-2 across 6 new event types).
    // Include ultra-rare 2-occurrence unseen types!
    let unseen_counts: [usize; 6] = [2, 3, 5, 10, 15, 25];
    assert_eq!(unseen_counts.iter().sum::<usize>(), 60);

    let mut stream_500: Vec<(String, String)> = Vec::with_capacity(500);
    for i in 0..440usize {
        let ev = phase1_types[i % phase1_types.len()];
        stream_500.push((ev.to_string(), make_cloudtrail_event(ev, i + 10)));
    }
    for (u_idx, (&ev, &count)) in phase2_unseen_types
        .iter()
        .zip(unseen_counts.iter())
        .enumerate()
    {
        for c in 0..count {
            stream_500.push((ev.to_string(), make_cloudtrail_event(ev, 1000 + u_idx * 50 + c)));
        }
    }
    assert_eq!(stream_500.len(), 500);

    let base_ts = 1_766_758_100_000_i64;
    let mut v1_matched = 0usize;
    let mut v1_unmatched = 0usize;
    for (seq, (_ev, raw)) in stream_500.iter().enumerate() {
        let rec = registry.parse_raw_for_tenant(
            "tenant-aws",
            Some("aws_cloudtrail_custom"),
            raw,
            base_ts + seq as i64,
            0,
        );
        if rec.class_uid > 0 && !has_truthy_parse_fallback(&rec.payload) {
            v1_matched += 1;
        } else {
            v1_unmatched += 1;
        }
    }
    assert_eq!(v1_matched, 440, "all 440 Phase-1 events must match v1 cleanly");
    assert_eq!(v1_unmatched, 60, "all 60 unseen Phase-2 events must fall back in v1");

    // Extract stratified UNMATCHED samples from `SourceShapeCatalog`!
    let unmatched = registry.shape_catalog().sample_stratified(
        "tenant-aws",
        "aws_cloudtrail_custom",
        SampleMode::Unmatched,
        64,
    );
    let mut unseen_captured: BTreeSet<String> = BTreeSet::new();
    for s in &unmatched.samples {
        let v: Value = serde_json::from_str(s).expect("valid JSON");
        if let Some(n) = v["eventName"].as_str() {
            unseen_captured.insert(n.to_string());
        }
    }
    for expected in phase2_unseen_types {
        assert!(
            unseen_captured.contains(expected),
            "unseen Phase-2 CloudTrail type `{expected}` missing from unmatched stratified samples: {unseen_captured:?}"
        );
    }
    for p1 in phase1_types {
        assert!(
            !unseen_captured.contains(p1),
            "healthy Phase-1 type `{p1}` should NOT appear in SampleMode::Unmatched"
        );
    }

    // Run NAN-6206 additive evolution (`repair_on_drift_with_prior_ir`) on the stratified unmatched shapes!
    let repair = engine
        .repair_on_drift_with_prior_ir(&v1.parser_yaml, &unmatched.samples, Some(&v1.ir))
        .await
        .expect("Phase 2 CloudTrail additive drift repair must succeed");
    assert!(
        repair.promotion_allowed,
        "CloudTrail v2 promotion must be allowed; regressions={:?}, errors={:?}",
        repair.regression_errors, repair.artifact.verification.errors
    );
    assert!(repair.regression_errors.is_empty());
    assert_eq!(repair.branches_before, 3);
    assert!(
        repair.branches_after > repair.branches_before,
        "expected additive branches after Phase-2 drift repair (coalescing allowed via OneOf), before={} after={}",
        repair.branches_before,
        repair.branches_after
    );

    // Execute compiled v2 VRL against ALL 500 events (Phase 1 + Phase 2) -> 100% clean, 0 regressions!
    let v2_compiled = compile_vrl_safe(&repair.artifact.parser_vrl).expect("compile CloudTrail v2");
    let mut parsed_types: BTreeSet<String> = BTreeSet::new();
    let mut ct_src_ip_mapped = 0usize;
    let mut ct_api_or_user_mapped = 0usize;
    for (idx, (ev_name, raw)) in stream_500.iter().enumerate() {
        let out = execute_vrl_on_sample(&v2_compiled.program, raw)
            .unwrap_or_else(|e| panic!("CloudTrail v2 error idx={idx} ({ev_name}): {e}"));
        assert_ocsf_1_10_clean(contract, &out, &format!("cloudtrail v2 idx={idx} ({ev_name})"));
        if json_non_empty_str(&out, &["src_endpoint", "ip"]) {
            ct_src_ip_mapped += 1;
        }
        if json_non_empty_str(&out, &["api", "operation"])
            || json_non_empty_str(&out, &["actor", "user", "name"])
            || json_non_empty_str(&out, &["user", "name"])
        {
            ct_api_or_user_mapped += 1;
        }
        parsed_types.insert(ev_name.clone());
    }
    assert_eq!(
        parsed_types.len(),
        9,
        "ALL 9 CloudTrail event types (3 Phase-1 + 6 Phase-2) must parse cleanly: {parsed_types:?}"
    );
    assert_eq!(ct_src_ip_mapped, 500, "all 500 CloudTrail events must map src_endpoint.ip");
    assert_eq!(ct_api_or_user_mapped, 500, "all 500 CloudTrail events must map api.operation or user.name");
    eprintln!(
        "[NAN-6207 E2E 3/4] CloudTrail 500 events (3 Phase-1 -> +6 rare unseen Phase-2) -> 100% OCSF 1.10.0 clean (0 regressions) in {:.2}s",
        t0.elapsed().as_secs_f64()
    );
}

// =============================================================================
// 4. Security (Tenant Isolation), GDPR Art. 17 Scrub, & Global Memory Cap LRU
// =============================================================================

#[test]
fn shape_catalog_tenant_isolation_gdpr_erasure_and_global_memory_cap_e2e() {
    // 1. Cross-tenant isolation + canonical lowercase tenant normalization through full ParserRegistry.
    let reg = ParserRegistry::new();
    let pii_drop = r#"{"eventName":"UserLogin","email":"drop.victim@tenant-a.example","ip":"10.0.1.1"}"#;
    let pii_redact = r#"{"eventName":"redact.victim@tenant-a.example","email":"redact.victim@tenant-a.example","ip":"10.0.1.3"}"#;
    let clean_a = r#"{"eventName":"UserLogin","email":"keep.a@tenant-a.example","ip":"10.0.1.2"}"#;
    let pii_b = r#"{"eventName":"UserLogin","email":"drop.victim@tenant-a.example","ip":"10.0.2.1"}"#;
    let mixed_case_a = r#"{"eventName":"MfaChallenge","email":"drop.victim@tenant-a.example","ip":"10.0.3.1"}"#;

    reg.parse_raw_for_tenant("tenant-a", Some("auth_src"), pii_drop, 1_000, 0);
    reg.parse_raw_for_tenant("tenant-a", Some("auth_src"), clean_a, 1_001, 0);
    reg.parse_raw_for_tenant("tenant-a", Some("auth_src"), pii_redact, 1_002, 0);
    // Mixed-case `"Tenant-A"` unifies canonically with `"tenant-a"`!
    reg.parse_raw_for_tenant("Tenant-A", Some("auth_src"), mixed_case_a, 1_003, 0);
    reg.parse_raw_for_tenant("tenant-b", Some("auth_src"), pii_b, 1_004, 0);

    let a_pre = reg
        .shape_catalog()
        .sample_stratified("tenant-a", "auth_src", SampleMode::All, 16);
    assert_eq!(a_pre.total_shapes_seen, 3);
    assert_eq!(a_pre.samples.len(), 4);
    assert!(a_pre.samples.iter().any(|s| s.contains("10.0.3.1")), "Tenant-A must unify with tenant-a");
    assert!(a_pre.samples.iter().all(|s| !s.contains("10.0.2.1")), "tenant-b must never bleed into tenant-a");

    let b_pre = reg
        .shape_catalog()
        .sample_stratified("tenant-b", "auth_src", SampleMode::All, 16);
    assert_eq!(b_pre.samples, vec![pii_b.to_string()]);

    // 2. GDPR Art. 17 erasure using REAL `GdprMemoryScrubber` covering BOTH `DropMatchingRows` AND
    //    `RedactMatchingFields` + PII embedded inside `shape_label`!
    let expected_pre_bytes =
        pii_drop.len() + clean_a.len() + pii_redact.len() + mixed_case_a.len() + pii_b.len();
    assert_eq!(reg.shape_catalog().global_bytes(), expected_pre_bytes);

    let scrubber = GdprMemoryScrubber::new(&[
        GdprErasureRule {
            rule_id: "gdpr-drop-1".into(),
            tenant_id: "tenant-a".into(),
            subject_values: vec!["drop.victim@tenant-a.example".into()],
            subject_hashes: vec![],
            subject_lengths: vec![],
            created_at_ms: 0,
            mode: GdprErasureMode::DropMatchingRows,
            subject_hash_alg: None,
        },
        GdprErasureRule {
            rule_id: "gdpr-redact-2".into(),
            tenant_id: "tenant-a".into(),
            subject_values: vec!["redact.victim@tenant-a.example".into()],
            subject_hashes: vec![],
            subject_lengths: vec![],
            created_at_ms: 0,
            mode: GdprErasureMode::RedactFields,
            subject_hash_alg: None,
        },
    ]);

    // Also add a non-matching sibling exemplar to the PII-in-shape_label shape so the shape stays
    // alive with `shape_label` scrubbed to `"scrubbed"`!
    let pii_label_keep = r#"{"eventName":"redact.victim@tenant-a.example","email":"other@tenant-a.example","ip":"10.0.1.9"}"#;
    let _ = pii_label_keep; // Note: eventName itself contains the PII so every exemplar of that shape is scrubbed & shape removed.

    let _ = reg.quarantine().scrub_samples(&|tenant: &str, sample: &mut String| {
        scrubber.scrub_text(tenant, sample)
    });

    // Also verify shape_label scrubbing directly when an exemplar stays clean while shape_label had PII.
    let direct_cat = SourceShapeCatalog::with_max_bytes(1024 * 1024);
    direct_cat.record_event(
        "Tenant-A",
        "label_src",
        r#"{"eventName":"label.pii@tenant-a.example","note":"clean"}"#,
        true,
        false,
        5_000,
    );
    let label_scrubbed = direct_cat.scrub_for_gdpr("tenant-a", |txt| {
        txt.contains("label.pii@tenant-a.example")
    });
    assert!(label_scrubbed >= 2, "both exemplar and PII shape_label must be scrubbed");
    let direct_after = direct_cat.sample_stratified("tenant-a", "label_src", SampleMode::All, 8);
    assert!(direct_after.samples.is_empty());
    assert!(direct_after.shapes.iter().all(|s| !s.shape_label.contains("label.pii@tenant-a.example")));

    let a_post = reg
        .shape_catalog()
        .sample_stratified("tenant-a", "auth_src", SampleMode::All, 16);
    assert_eq!(a_post.samples, vec![clean_a.to_string()]);
    assert!(
        a_post.shapes.iter().all(|s| !s.shape_label.contains("redact.victim@tenant-a.example")),
        "PII in shape_label must never survive GDPR erasure"
    );
    assert_eq!(reg.shape_catalog().source_bytes("tenant-a", "auth_src"), clean_a.len());

    // tenant-b remains completely untouched!
    let b_post = reg
        .shape_catalog()
        .sample_stratified("tenant-b", "auth_src", SampleMode::All, 16);
    assert_eq!(b_post.samples, vec![pii_b.to_string()]);

    assert_eq!(
        reg.shape_catalog().global_bytes(),
        clean_a.len() + pii_b.len(),
        "global_bytes must decrement accurately after GdprMemoryScrubber erasure"
    );

    // 3. Tight global memory cap LRU eviction under multi-tenant flood!
    let cap = 32 * 1024;
    let flooded = SourceShapeCatalog::with_max_bytes(cap);
    let pad = "p".repeat(1000);
    for i in 0..200usize {
        let tenant = format!("t-{}", i % 10);
        let source = format!("flood-src-{i:03}");
        let raw = format!(r#"{{"eventName":"Flood_{i:03}","blob":"{pad}"}}"#);
        assert!(raw.len() <= MAX_EXEMPLAR_BYTES);
        flooded.record_event(&tenant, &source, &raw, true, false, 10_000 + i as i64);
        assert!(
            flooded.global_bytes() <= cap,
            "global_bytes {} exceeded tight cap {} at iteration {i}",
            flooded.global_bytes(),
            cap
        );
    }
    // Coldest earliest source evicted, hottest latest source preserved.
    assert!(flooded
        .sample_stratified("t-0", "flood-src-000", SampleMode::All, 4)
        .samples
        .is_empty());
    assert_eq!(
        flooded
            .sample_stratified("t-9", "flood-src-199", SampleMode::All, 4)
            .samples
            .len(),
        1
    );

    // Verify exact byte accounting across all 200 buckets.
    let mut sum = 0usize;
    for i in 0..200usize {
        let tenant = format!("t-{}", i % 10);
        let source = format!("flood-src-{i:03}");
        let res = flooded.sample_stratified(&tenant, &source, SampleMode::All, 10);
        let b: usize = res.samples.iter().map(String::len).sum();
        assert_eq!(flooded.source_bytes(&tenant, &source), b);
        sum += b;
    }
    assert_eq!(flooded.global_bytes(), sum);

    // Sanity check compute_shape_key determinism on GCP multi-project samples.
    let (h1, _) = compute_shape_key(&make_gcp_nat("projects/proj-01", "proj-01", 1));
    let (h2, _) = compute_shape_key(&make_gcp_nat("projects/proj-99", "proj-99", 2));
    assert_eq!(h1, h2);
}
