//! End-to-end tests for the 16-source Realistic Enterprise Baseline and 13-Scenario
//! Adversarial Gauntlet, including live VRL parser verification against `deploy/parsers-ocsf/`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde_json::Value;

use event_core::entity::WorldState;
use event_core::event::Event;
use event_core::generators::{
    generate_attack_needle, PayloadProfile, RealisticBaselineConfig, ATTACK_SCENARIO_COUNT,
    ATTACK_SCENARIO_NAMES,
};

use crate::{generate_event, pick_attack_target, spike, EventGenerators};

fn repo_root() -> PathBuf {
    // CARGO_MANIFEST_DIR is `<repo>/tools/log-blaster`.
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("log-blaster sits at tools/log-blaster")
        .to_path_buf()
}

/// Map a `log-blaster` `source_type` to its parser directory in `deploy/parsers-ocsf/`.
fn parser_dir_for_source(source_type: &str) -> &'static str {
    match source_type {
        "apache_access" => "apache",
        "aws_cloudtrail" => "aws_cloudtrail",
        "aws_s3_access" => "aws_s3_access",
        "aws_vpc_flow" => "aws_vpc_flow",
        "azure_signin" => "azure_signin",
        "cisco_umbrella" => "cisco_umbrella",
        "cloudflare" => "cloudflare",
        "conduit_proxy" => "conduit_proxy",
        "crowdstrike_falcon" => "crowdstrike_falcon",
        "fortinet" => "fortinet",
        "github_audit" => "github_audit",
        "kubernetes_audit" => "kubernetes_audit",
        "linux_auditd" => "linux_auditd",
        "linux_sysmon" => "sysmon_linux_xml",
        "microsoft_365" => "microsoft_365",
        "okta" => "okta",
        "windows_event" => "windows_event",
        "windows_sysmon" => "windows_sysmon",
        other => panic!("no OCSF parser mapping defined for source_type `{other}`"),
    }
}

/// Extract `match_values:` entries and the `parser_vrl: |` block from a `parser.yaml` file.
fn load_parser_yaml(yaml_path: &Path) -> (Vec<String>, String) {
    let raw = std::fs::read_to_string(yaml_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", yaml_path.display()));
    let mut match_values = Vec::new();
    let mut in_match = false;
    let mut in_vrl = false;
    let mut vrl_indent: Option<usize> = None;
    let mut vrl_lines = Vec::new();

    for line in raw.lines() {
        if !in_vrl {
            if line.starts_with("match_values:") {
                in_match = true;
                continue;
            }
            if in_match {
                let trimmed = line.trim_start();
                if let Some(rest) = trimmed.strip_prefix("- ") {
                    match_values.push(rest.trim().trim_matches('"').trim_matches('\'').to_string());
                    continue;
                } else if !line.starts_with(' ') && !trimmed.is_empty() {
                    in_match = false;
                }
            }
            if line.trim_end() == "parser_vrl: |"
                || line.trim_end() == "parser_vrl: |-"
                || line.trim_end() == "parser_vrl: |+"
            {
                in_vrl = true;
            }
            continue;
        }

        if line.trim().is_empty() {
            vrl_lines.push(String::new());
            continue;
        }
        let leading = line.len() - line.trim_start_matches(' ').len();
        let indent = match vrl_indent {
            Some(i) => i,
            None => {
                if leading == 0 {
                    break;
                }
                vrl_indent = Some(leading);
                leading
            }
        };
        if leading < indent {
            break;
        }
        vrl_lines.push(line[indent..].to_string());
    }

    let vrl = vrl_lines.join("\n").trim().to_string();
    assert!(
        !vrl.is_empty(),
        "empty parser_vrl block in {}",
        yaml_path.display()
    );
    (match_values, vrl)
}

/// Execute the real `deploy/parsers-ocsf/<dir>/parser.yaml` VRL program
/// **in-process** via the workspace `vrl` crate (`vrl::compiler::compile` +
/// `vrl::stdlib::all()` + `vrl::compiler::runtime::Runtime`) on every event.
///
/// Runs unconditionally in CI without requiring an external `vector` binary or
/// temporary files on disk.
fn run_real_vrl_parser(source_type: &str, events: &[&Event]) -> Vec<Value> {
    let root = repo_root();
    let parser_dir = parser_dir_for_source(source_type);
    let yaml_path = root
        .join("deploy")
        .join("parsers-ocsf")
        .join(parser_dir)
        .join("parser.yaml");
    let (match_values, vrl_src) = load_parser_yaml(&yaml_path);
    assert!(
        match_values.iter().any(|m| m == source_type),
        "parser {} match_values {:?} does not include source_type `{source_type}`",
        yaml_path.display(),
        match_values
    );

    let fns = vrl::stdlib::all();
    let program = vrl::compiler::compile(&vrl_src, &fns)
        .unwrap_or_else(|diags| {
            panic!(
                "VRL failed to compile for `{source_type}` ({}): {diags:?}",
                yaml_path.display()
            )
        })
        .program;
    let tz = vrl::compiler::TimeZone::parse("UTC").expect("UTC timezone is valid");
    let mut runtime =
        vrl::compiler::runtime::Runtime::new(vrl::compiler::state::RuntimeState::default());

    let mut parsed = Vec::with_capacity(events.len());
    for (idx, ev) in events.iter().enumerate() {
        let input = serde_json::json!({
            "message": ev.message,
            "source_type": ev.source_type,
        });
        let mut target = vrl::compiler::TargetValue {
            value: vrl::value::Value::from(input),
            metadata: vrl::value::Value::Object(BTreeMap::new()),
            secrets: vrl::value::Secrets::new(),
        };
        runtime.clear();
        if let Err(err) = runtime.resolve(&mut target, &program, &tz) {
            panic!(
                "VRL runtime error for `{source_type}#{idx}` (parser `{parser_dir}`): {err:?}\nraw={}",
                ev.message
            );
        }
        let rec: Value = target.value.try_into().unwrap_or_else(|e| {
            panic!("failed to convert VRL output to JSON for `{source_type}#{idx}`: {e:?}")
        });
        parsed.push(rec);
    }
    assert_eq!(
        parsed.len(),
        events.len(),
        "in-process VRL record count mismatch for `{source_type}`"
    );
    parsed
}

fn assert_clean_ocsf_record(source_type: &str, idx: usize, rec: &Value, raw_msg: &str) {
    let class_uid = rec["class_uid"].as_u64().unwrap_or(0);
    assert!(
        class_uid > 0,
        "[{source_type}#{idx}] landed in class_uid=0 (Base Event)! raw={raw_msg}\nparsed={rec}"
    );
    let time_ms = rec["time"].as_i64().unwrap_or(0);
    assert!(
        time_ms > 0,
        "[{source_type}#{idx}] failed to parse timestamp (time=0)! raw={raw_msg}\nparsed={rec}"
    );
    assert_ne!(
        rec["metadata"]["log_level"].as_str(),
        Some("error"),
        "[{source_type}#{idx}] parser fell back to error record! raw={raw_msg}\nparsed={rec}"
    );
    assert!(
        rec["unmapped"].get("parse_fallback").is_none(),
        "[{source_type}#{idx}] parser emitted parse_fallback! raw={raw_msg}\nparsed={rec}"
    );
    assert_ne!(
        rec["unmapped"]["parse_status"].as_str(),
        Some("no_key_value_pairs"),
        "[{source_type}#{idx}] parser failed to extract key=value pairs! raw={raw_msg}\nparsed={rec}"
    );
}

#[test]
fn all_13_attack_scenarios_rotate_cleanly_with_valid_timestamps_and_distinct_names() {
    event_core::rng::set_seed(20261224);
    event_core::rng::reseed_thread(0);
    let world = WorldState::new(60);
    let gens = EventGenerators::new();
    let mut rng = event_core::rng::stream_rng(42);
    let base_ts = DateTime::parse_from_rfc3339("2026-12-15T14:00:00Z")
        .unwrap()
        .with_timezone(&Utc);

    let mut seen_names = HashSet::new();
    let mut events_by_scenario: Vec<(&'static str, Vec<Event>)> = Vec::new();

    for seq in 0..(ATTACK_SCENARIO_COUNT as u64) {
        let target = pick_attack_target(seq as usize, world.entities());
        let (name, evs) = generate_attack_needle(
            seq,
            base_ts,
            target,
            &gens.cloudflare,
            &gens.okta,
            &gens.linux_sysmon,
            &mut rng,
        );
        assert_eq!(
            name, ATTACK_SCENARIO_NAMES[seq as usize],
            "scenario index {seq} name mismatch"
        );
        assert!(seen_names.insert(name), "duplicate scenario name `{name}`");
        assert!(
            !evs.is_empty(),
            "scenario `{name}` emitted zero events"
        );

        for ev in &evs {
            assert!(!ev.message.trim().is_empty(), "empty message in `{name}`");
            assert!(
                !ev.source_type.trim().is_empty(),
                "empty source_type in `{name}`"
            );
            let parsed_ts = DateTime::parse_from_rfc3339(&ev.timestamp)
                .unwrap_or_else(|e| panic!("invalid RFC3339 timestamp `{}` in `{name}`: {e}", ev.timestamp))
                .with_timezone(&Utc);
            assert!(
                parsed_ts >= base_ts,
                "attack event timestamp {} predates base_ts {} in `{name}`",
                parsed_ts,
                base_ts
            );
        }

        // Verify wrap-around rotation (`seq + 13` produces the same scenario name)
        let (wrapped_name, wrapped_evs) = generate_attack_needle(
            seq + ATTACK_SCENARIO_COUNT as u64,
            base_ts,
            target,
            &gens.cloudflare,
            &gens.okta,
            &gens.linux_sysmon,
            &mut rng,
        );
        assert_eq!(wrapped_name, name);
        assert_eq!(wrapped_evs.len(), evs.len());

        events_by_scenario.push((name, evs));
    }

    assert_eq!(seen_names.len(), 14);

    // Scenario-specific structural checks for the 7 new enterprise chains (6..=12)
    // Scenario 6: Kafka unauth RCE -> IMDS -> CloudTrail -> EKS
    let s6 = &events_by_scenario[6].1;
    assert!(s6.iter().any(|e| e.source_type == "aws_vpc_flow" && e.message.contains("8083")));
    assert!(s6.iter().any(|e| e.source_type == "aws_vpc_flow" && e.message.contains("9092")));
    assert!(s6.iter().any(|e| e.source_type == "linux_sysmon" && e.message.contains("169.254.169.254")));
    assert!(s6.iter().any(|e| e.source_type == "aws_cloudtrail" && e.message.contains("GetSecretValue")));
    assert!(s6.iter().any(|e| e.source_type == "aws_cloudtrail" && e.message.contains("AccessDenied")));
    assert!(s6.iter().any(|e| e.source_type == "aws_cloudtrail" && e.message.contains("SendCommand")));
    assert!(s6.iter().any(|e| e.source_type == "kubernetes_audit" && e.message.contains("payments-api") && e.message.contains("\"exec\"")));

    // Scenario 7: Web auth bypass -> harvested creds -> direct non-SSO SaaS pivot
    let s7 = &events_by_scenario[7].1;
    assert!(s7.iter().any(|e| e.source_type == "cloudflare" && e.message.contains("blah.auth.company.com") && e.message.contains("/admin/config/encrypted-creds")));
    assert!(s7.iter().any(|e| e.source_type == "apache_access" && e.message.contains("/static/js/vault-decrypt.js")));
    assert!(s7.iter().any(|e| e.source_type == "okta" && e.message.contains("svc_snow_sync") && e.message.contains("local_password")));
    assert!(s7.iter().any(|e| e.source_type == "okta" && e.message.contains("svc_splunk_admin") && e.message.contains("direct_basic")));
    assert!(s7.iter().any(|e| e.source_type == "azure_signin" && e.message.contains("jroberts@corp.example") && e.message.contains("Corp-Admin-Portal")));

    // Scenario 8: AI pentest ZZ* DNS NXDOMAIN/TXT/NULL + rogue hostnames auth failures
    let s8 = &events_by_scenario[8].1;
    assert!(s8.iter().any(|e| e.source_type == "cisco_umbrella" && e.message.contains("\"NXDOMAIN\"") && e.message.contains("\"ZZADD\"")));
    assert!(s8.iter().any(|e| e.source_type == "cisco_umbrella" && e.message.contains("\"TXT\"")));
    assert!(s8.iter().any(|e| e.source_type == "cisco_umbrella" && e.message.contains("\"NULL\"")));
    assert!(s8.iter().any(|e| e.source_type == "windows_event" && e.message.contains("\"zzblah\"") && e.message.contains("\"ZZ_admin\"")));
    assert!(s8.iter().any(|e| e.source_type == "windows_event" && e.message.contains("\"kali-ai-agent\"")));

    // Scenario 9: K8s SA token theft -> kube-system secrets + clusterrolebindings + hostPath daemonset
    let s9 = &events_by_scenario[9].1;
    assert!(s9.iter().any(|e| e.source_type == "linux_auditd" && e.message.contains("/var/run/secrets/kubernetes.io/serviceaccount/token")));
    assert!(s9.iter().any(|e| e.source_type == "kubernetes_audit" && e.message.contains("\"secrets\"") && e.message.contains("\"kube-system\"")));
    assert!(s9.iter().any(|e| e.source_type == "kubernetes_audit" && e.message.contains("\"clusterrolebindings\"") && e.message.contains("cluster-admin")));
    assert!(s9.iter().any(|e| e.source_type == "kubernetes_audit" && e.message.contains("\"daemonsets\"") && e.message.contains("hostPath")));

    // Scenario 10: AD Kerberoast (16 RC4 0x17 SPNs) -> SMB/WinRM lateral -> Domain Admins
    let s10 = &events_by_scenario[10].1;
    let tgs_rc4_count = s10
        .iter()
        .filter(|e| e.source_type == "windows_event" && e.message.contains("\"event_id\":4769") && e.message.contains("\"0x17\""))
        .count();
    assert_eq!(tgs_rc4_count, 16, "expected 16 RC4 Kerberos TGS 4769 requests");
    let lateral_flows = s10
        .iter()
        .filter(|e| e.source_type == "aws_vpc_flow" && (e.message.contains("\"dstport\":445") || e.message.contains("\"dstport\":5985")))
        .count();
    assert_eq!(lateral_flows, 14, "expected SMB + WinRM flows to DC + 6 servers (7 * 2 = 14)");
    assert!(s10.iter().any(|e| e.source_type == "windows_event" && e.message.contains("\"event_id\":4728") && e.message.contains("Domain Admins")));

    // Scenario 11: GitHub CI supply chain & PAT
    let s11 = &events_by_scenario[11].1;
    assert!(s11.iter().any(|e| e.source_type == "github_audit" && e.message.contains("personal_access_token.create")));
    assert!(s11.iter().any(|e| e.source_type == "github_audit" && e.message.contains("public_key.create")));
    assert!(s11.iter().any(|e| e.source_type == "github_audit" && e.message.contains("workflows.modify") && e.message.contains(".github/workflows/release.yml")));
    let clone_count = s11
        .iter()
        .filter(|e| e.source_type == "github_audit" && e.message.contains("\"git.clone\""))
        .count();
    assert_eq!(clone_count, 10, "expected 10 private repo git.clone events");

    // Scenario 12: Office->mshta->PS + Run persistence + ntds.dit + 65 ransomware files + 70 dormant S3/M365 downloads
    let s12 = &events_by_scenario[12].1;
    assert!(s12.iter().any(|e| e.source_type == "windows_sysmon" && e.message.contains("EXCEL.EXE") && e.message.contains("mshta.exe")));
    assert!(s12.iter().any(|e| e.source_type == "windows_sysmon" && e.message.contains("\"event_id\":13") && e.message.contains("CurrentVersion\\\\Run")));
    assert!(s12.iter().any(|e| e.source_type == "windows_event" && e.message.contains("\"event_id\":4663") && e.message.contains("ntds.dit")));
    let ransom_writes = s12
        .iter()
        .filter(|e| e.source_type == "windows_sysmon" && e.message.contains("\"event_id\":11") && e.message.contains(".locked"))
        .count();
    assert_eq!(ransom_writes, 65, "expected 65 rapid ransomware file writes");
    let dormant_downloads = s12
        .iter()
        .filter(|e| {
            (e.source_type == "aws_s3_access" || e.source_type == "microsoft_365")
                && e.message.contains("svc_legacy_archive")
        })
        .count();
    assert_eq!(dormant_downloads, 70, "expected 70 dormant svc_legacy_archive S3/SharePoint downloads");

    // Scenario 13: Routine apache2 -> curl (hidden URL) -> `ajsd833.tk` via EID 3 (4001) + inline URL variant
    let s13 = &events_by_scenario[13].1;
    assert!(s13.iter().any(|e| e.source_type == "linux_sysmon" && e.message.contains("apache2") && e.message.contains("/etc/apache2/webhook.cfg")));
    assert!(s13.iter().any(|e| e.source_type == "linux_sysmon" && e.message.contains("<EventID>3</EventID>") && e.message.contains("ajsd833.tk")));
    assert!(s13.iter().any(|e| e.source_type == "linux_sysmon" && e.message.contains("https://ajsd833.tk/stage.sh")));
}

#[test]
fn realistic_baseline_invariants_and_dormant_account_silence() {
    event_core::rng::set_seed(20261225);
    event_core::rng::reseed_thread(0);
    let world = WorldState::new(80);
    let gens = EventGenerators::new();
    let mut rng = event_core::rng::stream_rng(99);
    let ts = DateTime::parse_from_rfc3339("2026-12-05T10:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let cfg = RealisticBaselineConfig {
        oom_stress_rate: 0.10,
    };

    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut saw_kafka_ct_put_obj = false;
    let mut saw_kafka_ct_cw_metric = false;
    let mut saw_kafka_vpc_9092 = false;
    let mut saw_k8s_coredns = false;
    let mut saw_k8s_argocd = false;
    let mut saw_k8s_prom = false;
    let mut saw_k8s_certmgr = false;
    let mut saw_k8s_kubelet = false;
    let mut saw_snow_sso = false;
    let mut saw_splunk_sso = false;
    let mut saw_tgs_aes = false;
    let mut saw_sysmon_file = false;
    let mut saw_sysmon_reg = false;

    for i in 0..4_000 {
        let entity = world.random_entity();
        let ev = generate_event(
            ts + chrono::Duration::seconds(i),
            entity,
            world.entities(),
            &gens,
            &spike::REALISTIC_BASELINES_MIX,
            Some(cfg),
            PayloadProfile::Standard,
            &mut rng,
        );
        *counts.entry(ev.source_type.clone()).or_default() += 1;

        // Dormant service account invariant: NEVER active during baseline!
        assert!(
            !ev.message.contains("svc_legacy_archive"),
            "dormant account `svc_legacy_archive` leaked into baseline event: {}",
            ev.message
        );

        match ev.source_type.as_str() {
            "aws_cloudtrail" => {
                if ev.message.contains("kafka-uat-ec2-role") {
                    let v: Value = serde_json::from_str(&ev.message).unwrap();
                    let op = v["eventName"].as_str().unwrap();
                    assert!(
                        op == "PutObject" || op == "PutMetricData",
                        "kafka-uat-ec2-role baseline called unexpected op `{op}`"
                    );
                    assert_eq!(v["awsRegion"].as_str(), Some("us-east-1"));
                    assert_eq!(v["sourceIPAddress"].as_str(), Some("10.2.50.10"));
                    if op == "PutObject" {
                        saw_kafka_ct_put_obj = true;
                    } else {
                        saw_kafka_ct_cw_metric = true;
                    }
                }
            }
            "aws_vpc_flow" => {
                if ev.message.contains("\"dstaddr\":\"10.2.50.10\"")
                    && ev.message.contains("\"dstport\":9092")
                {
                    saw_kafka_vpc_9092 = true;
                }
            }
            "kubernetes_audit" => {
                if ev.message.contains("coredns") {
                    saw_k8s_coredns = true;
                }
                if ev.message.contains("argocd-application-controller") {
                    saw_k8s_argocd = true;
                }
                if ev.message.contains("prometheus-k8s") {
                    saw_k8s_prom = true;
                }
                if ev.message.contains("cert-manager") {
                    saw_k8s_certmgr = true;
                }
                if ev.message.contains("kubelet") {
                    saw_k8s_kubelet = true;
                }
            }
            "okta" | "azure_signin" => {
                if ev.message.contains("ServiceNow") && ev.message.contains("svc_snow_sync") {
                    saw_snow_sso = true;
                }
                if ev.message.contains("Splunk") && ev.message.contains("svc_splunk_admin") {
                    saw_splunk_sso = true;
                }
            }
            "windows_event" => {
                if ev.message.contains("\"event_id\":4769") {
                    assert!(
                        ev.message.contains("\"0x12\""),
                        "baseline Kerberos 4769 should use AES256 0x12: {}",
                        ev.message
                    );
                    saw_tgs_aes = true;
                }
            }
            "windows_sysmon" => {
                if ev.message.contains("\"event_id\":11") {
                    saw_sysmon_file = true;
                }
                if ev.message.contains("\"event_id\":12") || ev.message.contains("\"event_id\":13") {
                    saw_sysmon_reg = true;
                }
            }
            _ => {}
        }
    }

    assert_eq!(counts.len(), 16, "expected all 16 source types; got {:?}", counts);
    assert!(saw_kafka_ct_put_obj && saw_kafka_ct_cw_metric);
    assert!(saw_kafka_vpc_9092);
    assert!(saw_k8s_coredns && saw_k8s_argocd && saw_k8s_prom && saw_k8s_certmgr && saw_k8s_kubelet);
    assert!(saw_snow_sso && saw_splunk_sso);
    assert!(saw_tgs_aes);
    assert!(saw_sysmon_file && saw_sysmon_reg);
}

#[test]
fn every_benign_and_attack_event_matches_real_ocsf_parsers_with_zero_class_uid_0() {
    event_core::rng::set_seed(20261226);
    event_core::rng::reseed_thread(0);
    let world = WorldState::new(60);
    let gens = EventGenerators::new();
    let mut rng = event_core::rng::stream_rng(77);
    let ts = DateTime::parse_from_rfc3339("2026-12-10T16:30:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let cfg = RealisticBaselineConfig {
        oom_stress_rate: 0.15,
    };

    // Collect realistic baseline sample covering every one of the 16 source types
    let mut by_source: BTreeMap<String, Vec<Event>> = BTreeMap::new();
    for i in 0..1_200 {
        let entity = world.random_entity();
        let ev = generate_event(
            ts + chrono::Duration::seconds(i),
            entity,
            world.entities(),
            &gens,
            &spike::REALISTIC_BASELINES_MIX,
            Some(cfg),
            PayloadProfile::Standard,
            &mut rng,
        );
        let bucket = by_source.entry(ev.source_type.clone()).or_default();
        if bucket.len() < 25 {
            bucket.push(ev);
        }
    }

    // Collect EVERY event from ALL 13 attack scenarios!
    let mut attack_events_by_scenario: Vec<(&'static str, Vec<Event>)> = Vec::new();
    for seq in 0..(ATTACK_SCENARIO_COUNT as u64) {
        let target = pick_attack_target(seq as usize, world.entities());
        let (name, evs) = generate_attack_needle(
            seq,
            ts + chrono::Duration::minutes(seq as i64 * 10),
            target,
            &gens.cloudflare,
            &gens.okta,
            &gens.linux_sysmon,
            &mut rng,
        );
        for ev in &evs {
            by_source
                .entry(ev.source_type.clone())
                .or_default()
                .push(ev.clone());
        }
        attack_events_by_scenario.push((name, evs));
    }

    // Always verify every emitted `source_type` maps to a real `deploy/parsers-ocsf/*/parser.yaml`
    // whose `match_values` explicitly lists that `source_type`.
    let root = repo_root();
    assert_eq!(
        by_source.len(),
        16,
        "expected all 16 source types in parser verification set; saw {:?}",
        by_source.keys().collect::<Vec<_>>()
    );
    for source_type in by_source.keys() {
        let parser_dir = parser_dir_for_source(source_type);
        let yaml_path = root
            .join("deploy")
            .join("parsers-ocsf")
            .join(parser_dir)
            .join("parser.yaml");
        let (match_values, vrl) = load_parser_yaml(&yaml_path);
        assert!(
            match_values.iter().any(|m| m == source_type),
            "deploy/parsers-ocsf/{parser_dir}/parser.yaml match_values {:?} missing `{source_type}`",
            match_values
        );
        assert!(!vrl.is_empty());
    }

    // Execute REAL `deploy/parsers-ocsf/` VRL parsers in-process on ALL benign + attack events!
    let mut parsed_by_source: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for (source_type, evs) in &by_source {
        let refs: Vec<&Event> = evs.iter().collect();
        let parsed = run_real_vrl_parser(source_type, &refs);
        for (idx, (rec, ev)) in parsed.iter().zip(evs.iter()).enumerate() {
            assert_clean_ocsf_record(source_type, idx, rec, &ev.message);
        }
        parsed_by_source.insert(source_type.clone(), parsed);
    }

    // Verify exact OCSF class_uids & promoted fields populated by the real VRL parsers!
    // 1. Kubernetes Audit -> 6003 with actor.user.name, api.operation, resources
    let k8s_recs = &parsed_by_source["kubernetes_audit"];
    assert!(k8s_recs.iter().all(|r| r["class_uid"] == 6003));
    assert!(k8s_recs.iter().any(|r| {
        r["api"]["operation"] == "list secrets" && r["resources"][0]["namespace"] == "prod"
    }));
    assert!(k8s_recs.iter().any(|r| r["api"]["operation"] == "create pods/exec"));
    assert!(k8s_recs
        .iter()
        .any(|r| r["api"]["operation"] == "create clusterrolebindings"));
    assert!(k8s_recs
        .iter()
        .any(|r| r["api"]["operation"] == "create daemonsets"));

    // 2. GitHub Audit -> 6003 (git.clone, public_key.create, workflows.modify) & 3007 (PAT)
    let gh_recs = &parsed_by_source["github_audit"];
    assert!(gh_recs.iter().any(|r| r["class_uid"] == 3007 && r["activity_id"] == 18));
    assert!(gh_recs
        .iter()
        .any(|r| r["class_uid"] == 6003 && r["api"]["operation"] == "public_key.create"));
    assert!(gh_recs
        .iter()
        .any(|r| r["class_uid"] == 6003 && r["api"]["operation"] == "workflows.modify"));
    assert!(gh_recs
        .iter()
        .any(|r| r["class_uid"] == 6003 && r["api"]["operation"] == "git.clone"));

    // 3. Enterprise DNS (`cisco_umbrella`) -> 4003 with rcode_id=0 (NOERROR) and rcode_id=3 (NXDOMAIN) + TXT/NULL
    let dns_recs = &parsed_by_source["cisco_umbrella"];
    assert!(dns_recs.iter().all(|r| r["class_uid"] == 4003));
    assert!(dns_recs.iter().any(|r| r["rcode_id"] == 0 && r["query"]["type"] == "A"));
    assert!(dns_recs.iter().any(|r| {
        r["rcode_id"] == 3
            && r["query"]["hostname"] == "zzadd"
            && r["src_endpoint"]["hostname"] == "zzblah"
    }));
    assert!(dns_recs.iter().any(|r| r["query"]["type"] == "TXT"));
    assert!(dns_recs.iter().any(|r| r["query"]["type"] == "NULL"));

    // 4. AWS VPC Flow -> 4001 with src_endpoint, dst_endpoint, connection_info.protocol_name
    let vpc_recs = &parsed_by_source["aws_vpc_flow"];
    assert!(vpc_recs.iter().all(|r| r["class_uid"] == 4001));
    assert!(vpc_recs.iter().any(|r| {
        r["src_endpoint"]["ip"] == "198.51.100.77"
            && r["dst_endpoint"]["ip"] == "10.2.50.10"
            && r["dst_endpoint"]["port"] == 8083
            && r["connection_info"]["protocol_name"] == "tcp"
    }));
    assert!(vpc_recs
        .iter()
        .any(|r| r["dst_endpoint"]["ip"] == "169.254.169.254" && r["dst_endpoint"]["port"] == 80));
    assert!(vpc_recs
        .iter()
        .any(|r| r["dst_endpoint"]["ip"] == "10.2.0.10" && r["dst_endpoint"]["port"] == 445));
    assert!(vpc_recs
        .iter()
        .any(|r| r["dst_endpoint"]["ip"] == "10.2.0.10" && r["dst_endpoint"]["port"] == 5985));

    // 5. AWS CloudTrail -> 6003 with kafka-uat-ec2-role actor.user.name, api.operation, status_id=2 on AccessDenied
    let ct_recs = &parsed_by_source["aws_cloudtrail"];
    assert!(ct_recs.iter().all(|r| r["class_uid"] == 6003));
    assert!(ct_recs.iter().any(|r| {
        r["actor"]["user"]["name"] == "kafka-uat-ec2-role"
            && r["src_endpoint"]["ip"] == "198.51.100.77"
            && r["api"]["operation"] == "GetSecretValue"
    }));
    assert!(ct_recs.iter().any(|r| {
        r["actor"]["user"]["name"] == "kafka-uat-ec2-role"
            && r["status_id"] == 2
            && r["status_code"] == "AccessDenied"
    }));

    // 6. Okta & Azure Sign-in -> 3002 with service.name, auth_protocol, is_mfa
    let okta_recs = &parsed_by_source["okta"];
    assert!(okta_recs.iter().all(|r| r["class_uid"] == 3002));
    assert!(okta_recs.iter().any(|r| {
        r["user"]["name"] == "svc_snow_sync@corp.example"
            && r["service"]["name"] == "ServiceNow"
            && r["auth_protocol"] == "local_password"
            && r["is_mfa"] == false
    }));
    assert!(okta_recs.iter().any(|r| {
        r["user"]["name"] == "svc_splunk_admin@corp.example"
            && r["service"]["name"] == "Splunk"
            && r["auth_protocol"] == "direct_basic"
            && r["is_mfa"] == false
    }));

    let az_recs = &parsed_by_source["azure_signin"];
    assert!(az_recs.iter().all(|r| r["class_uid"] == 3002));
    assert!(az_recs.iter().any(|r| {
        r["is_mfa"] == true
            && (r["auth_protocol"] == "SAML" || r["auth_protocol"] == "OpenID")
    }));
    assert!(az_recs.iter().any(|r| {
        r["user"]["name"] == "jroberts@corp.example"
            && r["service"]["name"] == "Corp-Admin-Portal"
            && r["auth_protocol"] == "Basic Authentication"
            && r["is_mfa"] == false
            && r["src_endpoint"]["ip"] == "185.220.101.44"
    }));

    // 7. Windows Event -> 3002 (4769 Kerberos TGS + 4625 rogue host), 3003 (4672), 3006 (4728 Domain Admins), 1001 (4663 ntds.dit)
    let win_recs = &parsed_by_source["windows_event"];
    assert!(win_recs.iter().any(|r| {
        r["class_uid"] == 3002
            && r["activity_id"] == 4
            && r["auth_protocol"] == "Kerberos"
            && r["unmapped"]["ticket_encryption_type"] == "0x17"
    }));
    assert!(win_recs.iter().any(|r| r["class_uid"] == 3003));
    assert!(win_recs.iter().any(|r| {
        r["class_uid"] == 3006
            && r["activity_id"] == 3
            && r["group"]["name"] == "domain admins"
    }));
    assert!(win_recs
        .iter()
        .any(|r| r["class_uid"] == 1001 && r["file"]["name"] == "ntds.dit"));
    assert!(win_recs.iter().any(|r| {
        r["class_uid"] == 3002
            && r["status_id"] == 2
            && r["src_endpoint"]["hostname"] == "zzblah"
    }));

    // 8. Windows Sysmon -> 1007 (mshta/powershell), 1001 (.locked files), 201001 & 201002 (Run persistence), 4003 (DNS)
    let sys_recs = &parsed_by_source["windows_sysmon"];
    assert!(sys_recs.iter().any(|r| {
        r["class_uid"] == 1007
            && r["process"]["name"] == "mshta.exe"
            && r["process"]["parent_process"]["name"] == "EXCEL.EXE"
    }));
    assert!(sys_recs.iter().any(|r| r["class_uid"] == 201001));
    assert!(sys_recs.iter().any(|r| {
        r["class_uid"] == 201002
            && r["reg_value"]["name"] == "WindowsTelemetrySync"
            && r["reg_value"]["path"]
                .as_str()
                .is_some_and(|p| p.contains("CurrentVersion\\Run"))
    }));
    assert!(sys_recs.iter().any(|r| {
        r["class_uid"] == 1001
            && r["file"]["name"]
                .as_str()
                .is_some_and(|n| n.ends_with(".locked"))
    }));

    // 9. Linux auditd -> 1001 (serviceaccount token read) & 1007 (SYSCALL)
    let auditd_recs = &parsed_by_source["linux_auditd"];
    assert!(auditd_recs.iter().any(|r| {
        r["class_uid"] == 1001
            && r["file"]["path"] == "/var/run/secrets/kubernetes.io/serviceaccount/token"
            && r["device"]["hostname"] == "app-lnx-001.corp.local"
    }));

    // 10. AWS S3 Access -> 6003 & Microsoft 365 -> 6006 (dormant svc_legacy_archive exfil)
    let s3_recs = &parsed_by_source["aws_s3_access"];
    assert!(s3_recs.iter().all(|r| r["class_uid"] == 6003));
    assert!(s3_recs.iter().any(|r| {
        r["actor"]["user"]["name"] == "svc_legacy_archive"
            && r["api"]["operation"] == "REST.GET.OBJECT"
    }));

    let m365_recs = &parsed_by_source["microsoft_365"];
    assert!(m365_recs.iter().any(|r| {
        r["class_uid"] == 6006
            && r["activity_id"] == 2
            && r["actor"]["user"]["name"] == "svc_legacy_archive@corp.example"
    }));

    // 11. Cloudflare, Apache, Conduit Proxy, Linux Sysmon
    let cf_recs = &parsed_by_source["cloudflare"];
    assert!(cf_recs.iter().any(|r| {
        r["class_uid"] == 4002
            && r["http_request"]["url"]["hostname"] == "blah.auth.company.com"
            && r["http_request"]["url"]["path"] == "/admin/config/encrypted-creds"
            && r["http_response"]["code"] == 200
    }));
    let ap_recs = &parsed_by_source["apache_access"];
    assert!(ap_recs.iter().all(|r| r["class_uid"] == 4002));
    assert!(ap_recs
        .iter()
        .any(|r| r["http_request"]["url"]["path"] == "/static/js/vault-decrypt.js"));
    let proxy_recs = &parsed_by_source["conduit_proxy"];
    assert!(proxy_recs.iter().all(|r| r["class_uid"] == 4002));
    let lnx_recs = &parsed_by_source["linux_sysmon"];
    assert!(lnx_recs.iter().any(|r| {
        r["class_uid"] == 1007
            && r["device"]["hostname"] == "kafka-uat-01.corp.local"
            && r["process"]["cmd_line"]
                .as_str()
                .is_some_and(|c| c.contains("169.254.169.254"))
    }));
    assert!(lnx_recs.iter().any(|r| {
        r["class_uid"] == 4001
            && r["dst_endpoint"]["ip"] == "169.254.169.254"
            && r["dst_endpoint"]["port"] == 80
    }));

    // Verify Scenario 13 (`common_apache_curl_hidden_url_to_tk`) EID 3 parses to OCSF 4001 with actor.process=curl & dst_endpoint=ajsd833.tk
    assert!(lnx_recs.iter().any(|r| {
        r["class_uid"] == 4001
            && r["actor"]["process"]["name"] == "curl"
            && r["dst_endpoint"]["hostname"] == "ajsd833.tk"
            && r["dst_endpoint"]["port"] == 443
    }));

    assert_eq!(attack_events_by_scenario.len(), ATTACK_SCENARIO_COUNT);
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn output_mode_small_event_count_still_emits_all_13_attack_scenarios() {
    event_core::rng::set_seed(20261227);
    event_core::rng::reseed_thread(0);
    let world = WorldState::new(30);
    let tmp = std::env::temp_dir().join(format!("lb-small-13-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let _guard = TempDirGuard(tmp.clone());
    let path = tmp.join("small.ndjson");
    let start = DateTime::parse_from_rfc3339("2026-12-01T00:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let (written, attacks) = crate::bench::run_output_mode_with_options(
        &world,
        &path,
        20,
        10,
        start,
        0,
        0,
        crate::bench::OutputModeOptions {
            realistic: Some(RealisticBaselineConfig::default()),
            inject_attacks: true,
            payload_profile: PayloadProfile::Standard,
        },
    )
    .unwrap();
    assert_eq!(attacks, ATTACK_SCENARIO_COUNT as u64);
    assert!(written > 200);
}

#[test]
fn enterprise_payload_profile_byte_distribution_and_100pct_ocsf_parse_accuracy() {
    event_core::rng::set_seed(20266236);
    event_core::rng::reseed_thread(0);
    let world = WorldState::new(80);
    let gens = EventGenerators::new();
    let mut rng = event_core::rng::stream_rng(6236);
    let base_ts = DateTime::parse_from_rfc3339("2026-12-27T14:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let cfg = RealisticBaselineConfig {
        oom_stress_rate: 0.05,
    };

    const CORPUS_SIZE: usize = 6_000;
    let mut by_source: BTreeMap<String, Vec<Event>> = BTreeMap::new();
    let mut total_bytes: usize = 0;

    for i in 0..CORPUS_SIZE {
        let entity = world.random_entity();
        let ev = generate_event(
            base_ts + chrono::Duration::milliseconds(i as i64 * 100),
            entity,
            world.entities(),
            &gens,
            &spike::ENTERPRISE_HEAVY_MIX,
            Some(cfg),
            PayloadProfile::Enterprise,
            &mut rng,
        );
        total_bytes += ev.message.len();
        by_source.entry(ev.source_type.clone()).or_default().push(ev);
    }

    let expected_sources = [
        "aws_cloudtrail",
        "azure_signin",
        "cloudflare",
        "crowdstrike_falcon",
        "fortinet",
        "kubernetes_audit",
        "linux_sysmon",
        "okta",
        "windows_event",
        "windows_sysmon",
    ];
    assert_eq!(
        by_source.len(),
        expected_sources.len(),
        "expected exact 10 enterprise sources; saw {:?}",
        by_source.keys().collect::<Vec<_>>()
    );
    for src in expected_sources {
        assert!(
            by_source.contains_key(src),
            "missing enterprise source `{src}`"
        );
    }

    // 1. Overall weighted average strictly inside 1,200..=2,000 B/event
    let overall_avg = total_bytes as f64 / CORPUS_SIZE as f64;
    assert!(
        (1_200.0..=2_000.0).contains(&overall_avg),
        "enterprise weighted avg bytes/event must be in 1,200..=2,000; got {overall_avg:.1}"
    );

    // 2. Natural per-source size ranges & genuine variance across sources (no artificial padding)
    let mut min_src_avg = f64::MAX;
    let mut max_src_avg = 0.0_f64;
    for (src, evs) in &by_source {
        let sum: usize = evs.iter().map(|e| e.message.len()).sum();
        let avg = sum as f64 / evs.len() as f64;
        min_src_avg = min_src_avg.min(avg);
        max_src_avg = max_src_avg.max(avg);
        let (lo, hi) = match src.as_str() {
            "fortinet" => (700.0, 1_050.0),
            "cloudflare" => (1_150.0, 1_750.0),
            "windows_sysmon" => (1_350.0, 2_250.0),
            "windows_event" => (1_350.0, 2_250.0),
            "okta" => (1_450.0, 2_250.0),
            "crowdstrike_falcon" => (1_550.0, 2_450.0),
            "aws_cloudtrail" => (1_750.0, 2_850.0),
            "azure_signin" => (1_950.0, 2_750.0),
            "kubernetes_audit" => (750.0, 1_600.0),
            "linux_sysmon" => (850.0, 1_600.0),
            other => panic!("unexpected source `{other}`"),
        };
        assert!(
            (lo..=hi).contains(&avg),
            "source `{src}` avg bytes {avg:.1} outside realistic range {lo}..={hi} (n={})",
            evs.len()
        );
    }
    assert!(
        min_src_avg < 1_000.0 && max_src_avg > 2_000.0,
        "enterprise corpus should naturally span <1 KB to >2 KB across sources; got min={min_src_avg:.1}, max={max_src_avg:.1}"
    );

    // 3. Verify parser.yaml match_values exist for every enterprise source
    let root = repo_root();
    for source_type in by_source.keys() {
        let parser_dir = parser_dir_for_source(source_type);
        let yaml_path = root
            .join("deploy")
            .join("parsers-ocsf")
            .join(parser_dir)
            .join("parser.yaml");
        let (match_values, vrl) = load_parser_yaml(&yaml_path);
        assert!(
            match_values.iter().any(|m| m == source_type),
            "deploy/parsers-ocsf/{parser_dir}/parser.yaml match_values {:?} missing `{source_type}`",
            match_values
        );
        assert!(!vrl.is_empty());
    }

    // 4. Execute REAL shipped deploy/parsers-ocsf/ VRL parsers in-process on 100% of all 6,000 events!
    let mut parsed_by_source: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for (source_type, evs) in &by_source {
        let refs: Vec<&Event> = evs.iter().collect();
        let parsed = run_real_vrl_parser(source_type, &refs);
        for (idx, (rec, ev)) in parsed.iter().zip(evs.iter()).enumerate() {
            assert_clean_ocsf_record(source_type, idx, rec, &ev.message);
        }
        parsed_by_source.insert(source_type.clone(), parsed);
    }

    // 5. Source-specific OCSF class & enriched-field verification
    // CrowdStrike Falcon -> 1007 (ProcessRollup2), 4001 (NetworkConnectIP4/CloseIP4), 4003 (DnsRequest A/CNAME/AAAA)
    let falcon = &parsed_by_source["crowdstrike_falcon"];
    assert!(falcon.iter().all(|r| r["activity_id"].as_u64() != Some(99)));
    assert!(falcon.iter().any(|r| r["class_uid"] == 1007 && r["activity_id"] == 1));
    assert!(falcon.iter().any(|r| r["class_uid"] == 4001 && r["activity_id"] == 1));
    assert!(falcon.iter().any(|r| r["class_uid"] == 4003 && r["activity_id"] == 1 && r["query"]["type"] == "A"));
    assert!(falcon.iter().any(|r| r["class_uid"] == 4003 && r["activity_id"] == 1 && r["query"]["type"] == "AAAA"));

    // Fortinet FortiGate -> 4001 (traffic), 4002 (webfilter), 4003 (dns), 2004 (ips), 3002 (vpn)
    let forti = &parsed_by_source["fortinet"];
    assert!(forti.iter().all(|r| r["activity_id"].as_u64() != Some(99)));
    assert!(forti.iter().any(|r| r["class_uid"] == 4001));
    assert!(forti.iter().any(|r| r["class_uid"] == 4002));
    assert!(forti.iter().any(|r| r["class_uid"] == 4003));
    assert!(forti.iter().any(|r| r["class_uid"] == 2004));
    assert!(forti.iter().any(|r| r["class_uid"] == 3002));

    // Enriched Windows Sysmon -> multi-hash extraction + 1007/1005/4001/4003/1001/201002
    let sysmon = &parsed_by_source["windows_sysmon"];
    assert!(sysmon.iter().any(|r| {
        r["class_uid"] == 1007
            && r["process"]["file"]["hashes"]
                .as_array()
                .is_some_and(|h| h.len() >= 4)
    }));
    assert!(sysmon.iter().any(|r| r["class_uid"] == 1005));
    assert!(sysmon.iter().any(|r| r["class_uid"] == 4001));
    assert!(sysmon.iter().any(|r| r["class_uid"] == 4003));

    // Enriched Windows Event -> 3002, 3003, 1007
    let winevt = &parsed_by_source["windows_event"];
    assert!(winevt.iter().any(|r| r["class_uid"] == 3002));
    assert!(winevt.iter().any(|r| r["class_uid"] == 3003));
    assert!(winevt.iter().any(|r| r["class_uid"] == 1007));

    // Enriched CloudTrail -> 6003 with resources[]
    let ct = &parsed_by_source["aws_cloudtrail"];
    assert!(ct.iter().all(|r| r["class_uid"] == 6003));
    assert!(ct
        .iter()
        .all(|r| r["resources"].as_array().is_some_and(|a| !a.is_empty())));

    // Enriched Okta -> 3002 & 3006 with debug/request_uri/geo
    let okta = &parsed_by_source["okta"];
    assert!(okta.iter().any(|r| r["class_uid"] == 3002 && r["unmapped"].get("request_uri").is_some()));
    assert!(okta.iter().any(|r| r["class_uid"] == 3006));

    // Enriched Azure Sign-In -> 3002 with conditional_access_policies & network_location_details
    let az = &parsed_by_source["azure_signin"];
    assert!(az.iter().all(|r| {
        r["class_uid"] == 3002
            && r["unmapped"].get("conditional_access_policies").is_some()
            && r["unmapped"].get("network_location_details").is_some()
    }));

    // Enriched Cloudflare -> 4002 (HTTP) & 4003 (DNS) with TLS/JA4/bot metadata
    let cf = &parsed_by_source["cloudflare"];
    assert!(cf
        .iter()
        .any(|r| r["class_uid"] == 4002 && r["unmapped"].get("ja4").is_some()));
    assert!(cf.iter().any(|r| r["class_uid"] == 4003));
}

#[test]
fn enterprise_payload_profile_is_byte_deterministic_under_seed() {
    let base_ts = DateTime::parse_from_rfc3339("2026-12-20T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let gens = EventGenerators::new();
    let cfg = RealisticBaselineConfig {
        oom_stress_rate: 0.15,
    };
    let world = WorldState::new(40);

    let run_once = || -> Vec<(String, String)> {
        let mut rng = event_core::rng::stream_rng_seeded(2026_6236, 7);
        let ents = world.entities();
        (0..400)
            .map(|i| {
                let entity = &ents[i % ents.len()];
                let ev = generate_event(
                    base_ts + chrono::Duration::milliseconds(i as i64 * 250),
                    entity,
                    ents,
                    &gens,
                    &spike::ENTERPRISE_HEAVY_MIX,
                    Some(cfg),
                    PayloadProfile::Enterprise,
                    &mut rng,
                );
                (ev.source_type, ev.message)
            })
            .collect()
    };

    let first = run_once();
    let second = run_once();
    assert_eq!(
        first, second,
        "enterprise profile (including crowdstrike_falcon & fortinet UUIDs) must be 100% deterministic from caller RNG"
    );
    assert!(first.iter().any(|(s, _)| s == "crowdstrike_falcon"));
    assert!(first.iter().any(|(s, _)| s == "fortinet"));
}
