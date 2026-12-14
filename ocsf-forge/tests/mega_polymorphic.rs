// SPDX-License-Identifier: AGPL-3.0-or-later

//! Mega-Polymorphic Enterprise Multi-Event Integration & Stress Benchmark (`NAN-6071`).
//!
//! Exercises `ocsf-forge` end-to-end on a realistic **32-event-type** synthetic enterprise
//! EDR / Cloud / Network telemetry stream (zero PII, zero built-in parser) modeled on
//! CrowdStrike FDR / Windows / CloudTrail multi-domain feeds:
//! - Automatic sharded per-discriminator synthesis (`shard_subcluster_threshold = 8`,
//!   `shard_batch_size = 5`, bounded parallel Tokio `Semaphore`)
//! - Deterministic Rust IR merge into ONE unified VRL 0.38 program
//! - Dynamic OCSF 1.10.0 profile detection & `metadata.profiles` emission
//! - Exact `TokenUsage` telemetry accounting
//! - Incremental Delta Drift Repair (+10 brand-new event types onto an existing 25-type parser)
//!
//! Run offline suite:
//!   `cargo test --offline -p ocsf-forge --test mega_polymorphic -- --nocapture`
//!
//! Run live provider/model-agnostic LLM benchmark (`#[ignore]`):
//!   `FORGE_BENCH_LIVE=1 FORGE_BENCH_PROVIDER=anthropic FORGE_BENCH_MODEL=<model> \
//!    cargo test --offline -p ocsf-forge --test mega_polymorphic -- --ignored live_mega_polymorphic_crowdstrike_scale_benchmark --nocapture`

use anyhow::{anyhow, bail, Result};
use ocsf_forge::backend::{
    AnthropicBackend, DeterministicBackend, EscalatingBackend, GeminiBackend, OpenAiCompatBackend,
    SynthesizerBackend,
};
use ocsf_forge::cegis::{ForgeConfig, ForgeEngine};
use ocsf_forge::contract::OcsfContract;
use ocsf_forge::types::TokenUsage;
use ocsf_forge::verifier::{compile_vrl_safe, execute_vrl_on_sample};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Instant;

/// Build a realistic 32-event-type synthetic enterprise EDR/Cloud/Network feed (64 samples: 2 per
/// event type) spanning Process (1007), File (1001), Network (4001), HTTP (4002), DNS (4003),
/// Authentication (3002), Detection Finding (2004), and Cloud API Activity (6003), carrying
/// OCSF 1.10.0 profile attributes (`host`, `security_control`, `cloud`, `container`,
/// `linux/linux_users`, `network_proxy`, `load_balancer`, TLS/JA4, malware/MITRE).
///
/// 100% synthetic RFC5737/RFC1918 IPs, `.example` domains, fictional usernames — zero PII.
fn build_32_event_type_mega_feed() -> (Vec<String>, BTreeSet<String>) {
    let mut samples = Vec::with_capacity(64);
    let mut event_kinds = BTreeSet::new();

    // 1. Process Activity (1007) — 5 event types (including container + Linux audit user attrs)
    let proc_kinds = [
        ("ProcessRollup2", "/usr/bin/curl", "/bin/bash", "curl -s https://updates.acme.example/pkg"),
        ("SyntheticProcessRollup2", "/usr/bin/python3", "/usr/sbin/sshd", "python3 /opt/jobs/sync.py"),
        ("ProcessTerminate", "/usr/bin/awk", "/bin/sh", "awk '{print $1}' /var/log/app.log"),
        ("ContainerProcessExec", "/usr/bin/sh", "/usr/bin/containerd-shim", "sh -c id"),
        ("LinuxExecveAudit", "/usr/bin/sudo", "/bin/zsh", "sudo systemctl restart nginx"),
    ];
    for (idx, &(kind, img, parent, cmd)) in proc_kinds.iter().enumerate() {
        event_kinds.insert(kind.to_string());
        for rep in 0..2usize {
            samples.push(format!(
                r#"{{"timestamp":"2026-11-27T16:00:{:02}Z","event_kind":"{kind}","hostname":"prod-node-{idx:02}","user":"svc_eng_{rep}","image":"{img}","parent_image":"{parent}","command_line":"{cmd}","pid":{},"ppid":{},"auid":1000,"euid":0,"container_name":"api-pod-{idx}","pod_name":"api-pod-{idx}-7f9b"}}"#,
                idx * 2 + rep,
                3100 + idx * 10 + rep,
                2100 + idx
            ));
        }
    }

    // 2. File System Activity (1001) — 4 event types
    let file_kinds = [
        ("NewExecutableWritten", "create", "/opt/app/bin/worker", "worker"),
        ("FileModified", "update", "/etc/nginx/conf.d/default.conf", "default.conf"),
        ("FileDeleted", "delete", "/var/tmp/staging_payload.tmp", "staging_payload.tmp"),
        ("FileQuarantined", "delete", "/tmp/dropper_test.elf", "dropper_test.elf"),
    ];
    for (idx, &(kind, act, path, fname)) in file_kinds.iter().enumerate() {
        event_kinds.insert(kind.to_string());
        for rep in 0..2usize {
            let sha = format!("{:064x}", 0xabc0_1000_u64 + (idx as u64) * 16 + rep as u64);
            samples.push(format!(
                r#"{{"timestamp":"2026-11-27T16:01:{:02}Z","event_kind":"{kind}","hostname":"prod-node-{idx:02}","actor_user":"ops_{rep}","file_path":"{path}","file_name":"{fname}","file_size":{},"sha256":"{sha}","file_action":"{act}","disposition":"allowed"}}"#,
                idx * 2 + rep,
                4096 + rep * 512
            ));
        }
    }

    // 3. Network Activity (4001) — 5 event types (including firewall/TLS/JA4/cloud/load_balancer)
    let net_kinds = [
        ("NetworkConnectIP4", "allow", 443, "TCP"),
        ("NetworkCloseIP4", "allow", 8443, "TCP"),
        ("FirewallRuleBlock", "deny", 22, "TCP"),
        ("TlsHandshakeFlow", "allow", 443, "TCP"),
        ("LoadBalancerForward", "allow", 8080, "TCP"),
    ];
    for (idx, &(kind, act, dport, proto)) in net_kinds.iter().enumerate() {
        event_kinds.insert(kind.to_string());
        for rep in 0..2usize {
            samples.push(format!(
                r#"{{"timestamp":"2026-11-27T16:02:{:02}Z","event_kind":"{kind}","src_ip":"10.40.{idx}.{}","src_port":{},"dst_ip":"198.51.100.{}","dst_port":{dport},"protocol":"{proto}","action":"{act}","bytes_in":{},"bytes_out":{},"firewall_rule_id":"fw-pol-{idx:02}","tls_cipher":"TLS_AES_256_GCM_SHA384","ja4":"t13d1516h2_8daaf6152771_e5627efa2ab1","aws_region":"us-east-1","aws_account_id":"111122223333","lb_name":"edge-alb-01"}}"#,
                idx * 2 + rep,
                10 + rep,
                51000 + idx * 10 + rep,
                20 + idx * 2 + rep,
                8192 + rep * 1024,
                2048 + rep * 256
            ));
        }
    }

    // 4. HTTP Activity (4002) — 4 event types (proxy + WAF + REST)
    let http_kinds = [
        ("HttpProxyGet", "GET", 200, "/v1/catalog", "allow"),
        ("HttpProxyPost", "POST", 201, "/v1/orders", "allow"),
        ("HttpWafBlock", "POST", 403, "/admin/debug", "block"),
        ("HttpGatewayDelete", "DELETE", 204, "/v1/sessions/9", "allow"),
    ];
    for (idx, &(kind, method, status, path, act)) in http_kinds.iter().enumerate() {
        event_kinds.insert(kind.to_string());
        for rep in 0..2usize {
            samples.push(format!(
                r#"{{"timestamp":"2026-11-27T16:03:{:02}Z","event_kind":"{kind}","client_ip":"203.0.113.{}","http_method":"{method}","host":"api-{idx}.acme.example","url_path":"{path}","full_url":"https://api-{idx}.acme.example{path}","http_status":{status},"user_agent":"acme-client/2.{rep}","action":"{act}","x_forwarded_for":"192.0.2.{}","bytes_out":512,"bytes_in":2048}}"#,
                idx * 2 + rep,
                10 + idx * 2 + rep,
                40 + rep
            ));
        }
    }

    // 5. DNS Activity (4003) — 4 event types
    let dns_kinds = [
        ("DnsRequestA", "A", "NOERROR", "198.51.100.77", "allow"),
        ("DnsRequestAAAA", "AAAA", "NOERROR", "2001:db8::42", "allow"),
        ("DnsRequestTXT", "TXT", "NOERROR", "v=spf1 -all", "allow"),
        ("DnsSinkholeBlock", "A", "NXDOMAIN", "0.0.0.0", "block"),
    ];
    for (idx, &(kind, qtype, rcode, rdata, act)) in dns_kinds.iter().enumerate() {
        event_kinds.insert(kind.to_string());
        for rep in 0..2usize {
            samples.push(format!(
                r#"{{"timestamp":"2026-11-27T16:04:{:02}Z","event_kind":"{kind}","src_ip":"10.50.0.{}","query_name":"svc-{idx}-{rep}.acme.example","query_type":"{qtype}","rcode":"{rcode}","rdata":"{rdata}","action":"{act}"}}"#,
                idx * 2 + rep,
                10 + idx * 2 + rep
            ));
        }
    }

    // 6. Authentication (3002) — 4 event types
    let auth_kinds = [
        ("UserLogonSso", "OIDC", "success", true),
        ("UserLogonFailed", "Password", "failure", false),
        ("UserLogoffSession", "OIDC", "success", true),
        ("KerberosTgtIssued", "Kerberos", "success", true),
    ];
    for (idx, &(kind, proto, outcome, mfa)) in auth_kinds.iter().enumerate() {
        event_kinds.insert(kind.to_string());
        for rep in 0..2usize {
            samples.push(format!(
                r#"{{"timestamp":"2026-11-27T16:05:{:02}Z","event_kind":"{kind}","username":"analyst_{idx}_{rep}","src_ip":"198.51.100.{}","auth_protocol":"{proto}","is_mfa":{mfa},"outcome":"{outcome}","service":"corp-sso","aws_region":"us-west-2"}}"#,
                idx * 2 + rep,
                100 + idx * 2 + rep
            ));
        }
    }

    // 7. Detection Finding (2004) / Security Alert — 3 event types (with malware/MITRE/OSINT)
    let detect_kinds = [
        ("EdrMalwareAlert", "Suspicious binary quarantined", "TestMalwareFamily", "T1059"),
        ("EdrMitreBehavior", "Encoded shell execution detected", "BehaviorRule", "T1027"),
        ("ThreatIntelIocMatch", "Known C2 domain beacon match", "BeaconTracker", "T1071"),
    ];
    for (idx, &(kind, title, family, mitre)) in detect_kinds.iter().enumerate() {
        event_kinds.insert(kind.to_string());
        for rep in 0..2usize {
            samples.push(format!(
                r#"{{"timestamp":"2026-11-27T16:06:{:02}Z","event_kind":"{kind}","finding_uid":"det-{idx:02}-{rep:02}","finding_title":"{title}","severity":"high","hostname":"prod-node-{idx:02}","malware_family":"{family}","mitre_technique":"{mitre}","osint_ioc":"c2-{idx}.bad.example","action":"block","aws_account_id":"111122223333"}}"#,
                idx * 2 + rep
            ));
        }
    }

    // 8. Cloud API Activity (6003) — 3 event types
    let api_kinds = [
        ("CloudIamCreateAccessKey", "CreateAccessKey", "iam.amazonaws.com"),
        ("CloudS3PutBucketPolicy", "PutBucketPolicy", "s3.amazonaws.com"),
        ("CloudKmsDecryptSecret", "Decrypt", "kms.amazonaws.com"),
    ];
    for (idx, &(kind, op, svc)) in api_kinds.iter().enumerate() {
        event_kinds.insert(kind.to_string());
        for rep in 0..2usize {
            samples.push(format!(
                r#"{{"timestamp":"2026-11-27T16:07:{:02}Z","event_kind":"{kind}","actor_user":"cloud_admin_{rep}","src_ip":"192.0.2.{}","api_operation":"{op}","api_service":"{svc}","cloud_provider":"AWS","aws_region":"us-east-1","aws_account_id":"111122223333","resource_name":"arn:aws:iam::111122223333:role/app-{idx}","status":"success"}}"#,
                idx * 2 + rep,
                80 + idx * 2 + rep
            ));
        }
    }

    assert_eq!(event_kinds.len(), 32, "mega feed must have exactly 32 distinct event types");
    assert_eq!(samples.len(), 64, "mega feed must have 64 samples (2 per event type)");
    (samples, event_kinds)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn offline_mega_polymorphic_32_event_types_sharded_synthesis_passes_5_gates() {
    let (samples, expected_kinds) = build_32_event_type_mega_feed();

    let started = Instant::now();
    let engine = ForgeEngine::offline(ForgeConfig {
        max_rounds: 4,
        min_entity_coverage: 0.55,
        shard_subcluster_threshold: 8,
        shard_batch_size: 5,
        shard_concurrency: 4,
        ..ForgeConfig::default()
    });
    let artifact = engine
        .forge(&samples, Some("enterprise_mega_edr"))
        .await
        .expect("sharded offline forge of 32-event-type mega feed must succeed");
    let total_ms = started.elapsed().as_secs_f64() * 1000.0;

    assert!(
        artifact.verification.passed,
        "32-event-type unified parser MUST pass all 5 verification gates! errors={:?}",
        artifact.verification.errors
    );
    assert_eq!(
        artifact.profile.discriminator_path,
        Some(vec!["event_kind".to_string()]),
        "profiler must discover event_kind discriminator"
    );
    assert_eq!(
        artifact.profile.sub_clusters.len(),
        32,
        "all 32 event types must form distinct sub-clusters"
    );
    // ceil(32 / 5) == 7 shards
    assert_eq!(
        artifact.shards_synthesized, 7,
        "32 sub-clusters with shard_batch_size=5 must run 7 shards"
    );
    assert_eq!(
        artifact.token_usage,
        TokenUsage::default(),
        "offline synthesis must record 0 tokens and 0 llm_calls"
    );
    assert!(
        artifact.distinct_ocsf_paths_mapped >= 15,
        "expected >= 15 distinct canonical OCSF 1.10.0 paths mapped, got {}",
        artifact.distinct_ocsf_paths_mapped
    );

    // Compile ONE unified VRL 0.38 program and verify all 32 event types + OCSF 1.10.0 contract + profiles + speed!
    let contract = OcsfContract::v1_10_0();
    let compiled = compile_vrl_safe(&artifact.parser_vrl).expect("safe VRL 0.38 compile");
    let exec_start = Instant::now();
    let mut routed_classes: BTreeMap<u32, usize> = BTreeMap::new();
    let mut seen_profiles: BTreeSet<String> = BTreeSet::new();
    let mut non_base_kinds: BTreeSet<String> = BTreeSet::new();

    for raw in &samples {
        let out = execute_vrl_on_sample(&compiled.program, raw).expect("VRL exec");
        let val = contract.validate_event(&out);
        assert!(
            val.valid,
            "output failed OCSF 1.10.0 contract validation: {:?} | out={out}",
            val.errors
        );
        let uid = out["class_uid"].as_u64().unwrap_or(0) as u32;
        *routed_classes.entry(uid).or_default() += 1;
        if let Some(arr) = out
            .pointer("/metadata/profiles")
            .and_then(Value::as_array)
        {
            for p in arr.iter().filter_map(Value::as_str) {
                seen_profiles.insert(p.to_string());
            }
        }
        let raw_json: Value = serde_json::from_str(raw).unwrap();
        let kind = raw_json["event_kind"].as_str().unwrap().to_string();
        if uid != 0 {
            non_base_kinds.insert(kind);
        }
    }
    let exec_us_per_event =
        exec_start.elapsed().as_micros() as f64 / samples.len().max(1) as f64;

    assert_eq!(
        non_base_kinds.len(),
        expected_kinds.len(),
        "every one of the 32 event types must route to a non-Base OCSF 1.10.0 class! missing={:?}",
        expected_kinds.difference(&non_base_kinds).collect::<Vec<_>>()
    );
    assert!(
        routed_classes.len() >= 6,
        "expected >= 6 distinct OCSF 1.10.0 classes across 32 event types, got {routed_classes:?}"
    );
    assert!(
        !seen_profiles.is_empty(),
        "expected non-empty OCSF 1.10.0 metadata.profiles emitted across 32 event types"
    );

    println!(
        "MEGA-POLYMORPHIC OFFLINE PASS | types=32 | shards={} | classes={:?} | profiles={:?} | distinct_paths={} | cov={:.1}% | total={:.1}ms | vrl_compile={}us | exec={:.1}us/ev",
        artifact.shards_synthesized,
        routed_classes,
        seen_profiles,
        artifact.distinct_ocsf_paths_mapped,
        artifact.verification.entity_coverage_score * 100.0,
        total_ms,
        compiled.compile_us,
        exec_us_per_event
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn offline_mega_polymorphic_delta_drift_adds_10_new_types_onto_25_with_100pct_v1_retention() {
    let (all_samples, _) = build_32_event_type_mega_feed();
    // First 25 event types (50 samples) form v1; remaining 7 + 3 brand-new = 10 unseen event types!
    let v1_samples: Vec<String> = all_samples[..50].to_vec();
    let mut new_drift_samples: Vec<String> = all_samples[50..].to_vec(); // 7 event types (14 samples)
    // Add 3 more unseen event types (6 samples) -> total 10 unseen event types!
    for i in 0..3usize {
        for rep in 0..2usize {
            new_drift_samples.push(format!(
                r#"{{"timestamp":"2026-11-27T17:00:{:02}Z","event_kind":"CloudNewApiEvent_{i:02}","actor_user":"deploy_{rep}","src_ip":"192.0.2.{}","api_operation":"AssumeRole","api_service":"sts.amazonaws.com","cloud_provider":"AWS","aws_region":"eu-west-1","status":"success"}}"#,
                i * 2 + rep,
                120 + i * 2 + rep
            ));
        }
    }

    let engine = ForgeEngine::offline(ForgeConfig {
        shard_subcluster_threshold: 8,
        shard_batch_size: 5,
        shard_concurrency: 4,
        ..ForgeConfig::default()
    });
    let v1 = engine
        .forge(&v1_samples, Some("enterprise_mega_v1"))
        .await
        .expect("forge v1 25-type parser");
    assert!(
        v1.verification.passed,
        "v1 25-type parser must pass; errors={:?}",
        v1.verification.errors
    );

    let repair = engine
        .repair_on_drift_with_prior_ir(&v1.parser_yaml, &new_drift_samples, Some(&v1.ir))
        .await
        .expect("incremental delta drift repair");
    assert!(
        repair.promotion_allowed,
        "delta drift repair must allow promotion; regressions={:?}, errs={:?}",
        repair.regression_errors, repair.artifact.verification.errors
    );
    assert_eq!(repair.golden_passed, repair.golden_total);
    assert!(
        (repair.v1_field_retention_ratio - 1.0).abs() < 1e-9,
        "expected 100% v1 field retention, got {}",
        repair.v1_field_retention_ratio
    );
    // 10 unseen event types / batch_size 5 -> 2 delta shards
    assert_eq!(repair.artifact.shards_synthesized, 2);

    // Verify ALL 35 event types (25 original + 10 brand-new) route to non-Base OCSF 1.10.0 classes!
    let contract = OcsfContract::v1_10_0();
    let compiled = compile_vrl_safe(&repair.artifact.parser_vrl).expect("compile v2 VRL");
    let mut routed_kinds = BTreeSet::new();
    for raw in v1_samples.iter().chain(new_drift_samples.iter()) {
        let out = execute_vrl_on_sample(&compiled.program, raw).expect("exec v2 VRL");
        let val = contract.validate_event(&out);
        assert!(val.valid, "v2 output invalid: {:?}", val.errors);
        assert_ne!(out["class_uid"], 0, "event fell back to Base Event: {raw}");
        let raw_json: Value = serde_json::from_str(raw).unwrap();
        routed_kinds.insert(raw_json["event_kind"].as_str().unwrap().to_string());
    }
    assert_eq!(routed_kinds.len(), 35, "all 35 event types (25 v1 + 10 v2) must route cleanly");
}

fn build_live_backend_from_env() -> Result<(Arc<dyn SynthesizerBackend>, String)> {
    let get = |k: &str| {
        std::env::var(k)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    let provider = get("FORGE_BENCH_PROVIDER").ok_or_else(|| {
        anyhow!("FORGE_BENCH_PROVIDER is required (openai, anthropic, gemini, ollama, escalating)")
    })?;
    let model = get("FORGE_BENCH_MODEL").ok_or_else(|| {
        anyhow!("FORGE_BENCH_MODEL is required (zero hardcoded LLM names)")
    })?;
    let timeout_secs = get("FORGE_BENCH_TIMEOUT_SECS")
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(180);

    let norm = provider.to_ascii_lowercase();
    let primary: Arc<dyn SynthesizerBackend> = match norm.as_str() {
        "offline" | "deterministic" => Arc::new(DeterministicBackend),
        "openai" | "openai-compat" | "ollama" | "vllm" | "local" => {
            let base_url = get("FORGE_BENCH_BASE_URL").unwrap_or_else(|| {
                if norm == "openai" || norm == "openai-compat" {
                    "https://api.openai.com/v1".to_string()
                } else {
                    "http://127.0.0.1:11434/v1".to_string()
                }
            });
            let key = get("FORGE_BENCH_API_KEY").or_else(|| get("OPENAI_API_KEY"));
            Arc::new(OpenAiCompatBackend::new(base_url, key, &model, timeout_secs))
        }
        "anthropic" | "claude" => {
            let key = get("FORGE_BENCH_API_KEY")
                .or_else(|| get("ANTHROPIC_API_KEY"))
                .ok_or_else(|| anyhow!("FORGE_BENCH_API_KEY or ANTHROPIC_API_KEY required"))?;
            let base_url = get("FORGE_BENCH_BASE_URL")
                .unwrap_or_else(|| "https://api.anthropic.com".to_string());
            Arc::new(AnthropicBackend::new(base_url, key, &model, timeout_secs))
        }
        "gemini" | "google" => {
            let key = get("FORGE_BENCH_API_KEY")
                .or_else(|| get("GEMINI_API_KEY"))
                .ok_or_else(|| anyhow!("FORGE_BENCH_API_KEY or GEMINI_API_KEY required"))?;
            let base_url = get("FORGE_BENCH_BASE_URL")
                .unwrap_or_else(|| "https://generativelanguage.googleapis.com/v1beta".to_string());
            Arc::new(GeminiBackend::new(base_url, key, &model, timeout_secs))
        }
        other => bail!("unsupported FORGE_BENCH_PROVIDER '{other}'"),
    };

    if let (Some(fb_prov), Some(fb_model)) = (
        get("FORGE_BENCH_FALLBACK_PROVIDER"),
        get("FORGE_BENCH_FALLBACK_MODEL"),
    ) {
        let fb_norm = fb_prov.to_ascii_lowercase();
        let fallback: Arc<dyn SynthesizerBackend> = match fb_norm.as_str() {
            "anthropic" | "claude" => {
                let key = get("FORGE_BENCH_FALLBACK_API_KEY")
                    .or_else(|| get("ANTHROPIC_API_KEY"))
                    .ok_or_else(|| anyhow!("fallback Anthropic API key required"))?;
                let base_url = get("FORGE_BENCH_FALLBACK_BASE_URL")
                    .unwrap_or_else(|| "https://api.anthropic.com".to_string());
                Arc::new(AnthropicBackend::new(base_url, key, &fb_model, timeout_secs))
            }
            "gemini" | "google" => {
                let key = get("FORGE_BENCH_FALLBACK_API_KEY")
                    .or_else(|| get("GEMINI_API_KEY"))
                    .ok_or_else(|| anyhow!("fallback Gemini API key required"))?;
                let base_url = get("FORGE_BENCH_FALLBACK_BASE_URL")
                    .unwrap_or_else(|| {
                        "https://generativelanguage.googleapis.com/v1beta".to_string()
                    });
                Arc::new(GeminiBackend::new(base_url, key, &fb_model, timeout_secs))
            }
            _ => {
                let base_url = get("FORGE_BENCH_FALLBACK_BASE_URL")
                    .unwrap_or_else(|| "https://api.openai.com/v1".to_string());
                let key = get("FORGE_BENCH_FALLBACK_API_KEY").or_else(|| get("OPENAI_API_KEY"));
                Arc::new(OpenAiCompatBackend::new(
                    base_url,
                    key,
                    &fb_model,
                    timeout_secs,
                ))
            }
        };
        return Ok((
            EscalatingBackend::new(primary, Some(fallback)).into_arc(),
            format!("{model}_to_{fb_model}"),
        ));
    }

    Ok((primary, model))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires FORGE_BENCH_LIVE=1"]
async fn live_mega_polymorphic_crowdstrike_scale_benchmark() {
    let live_enabled = std::env::var("FORGE_BENCH_LIVE")
        .ok()
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    assert!(
        live_enabled,
        "set FORGE_BENCH_LIVE=1 along with FORGE_BENCH_PROVIDER and FORGE_BENCH_MODEL to run live mega-polymorphic benchmark"
    );

    let (backend, model_label) =
        build_live_backend_from_env().expect("invalid live benchmark backend configuration");
    let (samples, _) = build_32_event_type_mega_feed();

    let shard_batch_size = std::env::var("FORGE_SHARD_BATCH_SIZE")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(5);
    let shard_concurrency = std::env::var("FORGE_SHARD_CONCURRENCY")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(4);

    let engine = ForgeEngine::with_backend(
        ForgeConfig {
            max_rounds: 4,
            min_entity_coverage: 0.55,
            shard_subcluster_threshold: 8,
            shard_batch_size,
            shard_concurrency,
            ..ForgeConfig::default()
        },
        backend,
    );

    let started = Instant::now();
    let artifact = engine
        .forge(&samples, Some("enterprise_mega_edr"))
        .await
        .expect("live sharded forge of 32-event-type mega feed");
    let synth_compile_ms = started.elapsed().as_secs_f64() * 1000.0;

    let compiled = compile_vrl_safe(&artifact.parser_vrl).expect("compile unified VRL");
    let exec_start = Instant::now();
    for _ in 0..5 {
        for raw in &samples {
            let _ = execute_vrl_on_sample(&compiled.program, raw);
        }
    }
    let exec_us_per_event =
        exec_start.elapsed().as_micros() as f64 / (5 * samples.len()).max(1) as f64;

    println!("\n## Mega-Polymorphic 32-Event-Type Live Benchmark (`{model_label}`)");
    println!("- **Passed All 5 Gates:** {}", artifact.verification.passed);
    println!("- **Shards Synthesized:** {}", artifact.shards_synthesized);
    println!(
        "- **TokenUsage:** input={} | output={} | cache_read={} | cache_create={} | total={} | llm_calls={}",
        artifact.token_usage.input_tokens,
        artifact.token_usage.output_tokens,
        artifact.token_usage.cache_read_tokens,
        artifact.token_usage.cache_creation_tokens,
        artifact.token_usage.total_tokens(),
        artifact.token_usage.llm_calls
    );
    println!(
        "- **Distinct OCSF 1.10.0 Paths Mapped:** {}",
        artifact.distinct_ocsf_paths_mapped
    );
    println!(
        "- **Entity Coverage:** {:.1}% | **Unmapped Ratio:** {:.1}%",
        artifact.verification.entity_coverage_score * 100.0,
        artifact.verification.unmapped_ratio * 100.0
    );
    println!(
        "- **Class Distribution:** {:?}",
        artifact.verification.class_uid_distribution
    );
    println!(
        "- **Latency:** synth+compile={:.1} ms | vrl_compile={} us | exec={:.2} us/event\n",
        synth_compile_ms, compiled.compile_us, exec_us_per_event
    );

    assert!(
        artifact.verification.passed,
        "live mega-polymorphic 32-event-type benchmark failed 5 gates: {:?}",
        artifact.verification.errors
    );
    assert!(artifact.token_usage.llm_calls >= artifact.shards_synthesized as u64);
    assert!(artifact.token_usage.total_tokens() > 0);
}
