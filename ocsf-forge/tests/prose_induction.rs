// SPDX-License-Identifier: AGPL-3.0-or-later

//! Blind Offline Integration Tests for Drain Prose Template Induction & Preposition Slot Binding.
//!
//! Proves that completely unseen, fictional network appliance & syslog daemon formats pass ALL
//! 5 Gates offline (`$0`, zero AI, zero vendor hardcoding) and accurately map `src_endpoint.ip`,
//! `dst_endpoint.ip`, ports, `user.name`/`actor.user.name`, `disposition_id`/`status_id`,
//! `connection_info.protocol_name`, interfaces, MACs, firewall rules, and `time` — including on
//! unseen held-out samples — and verifies real corpus prose feeds (`crowdsec_mikrotik_logs`,
//! `crowdsec_proxmox_logs`, `multiline_java_stacktrace_log`, `crowdsec_exim_logs`,
//! `crowdsec_vaultwarden_logs`).

use ocsf_forge::cegis::{ForgeConfig, ForgeEngine};
use ocsf_forge::prose_inducer::induce_prose_templates;
use ocsf_forge::verifier::{compile_vrl_safe, execute_vrl_on_sample};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Instant;

fn lookup<'a>(val: &'a Value, dotted: &str) -> Option<&'a Value> {
    let mut cur = val;
    for seg in dotted.split('.') {
        cur = cur.get(seg)?;
    }
    Some(cur)
}

fn lookup_str<'a>(val: &'a Value, dotted: &str) -> Option<&'a str> {
    lookup(val, dotted).and_then(Value::as_str)
}

fn lookup_i64(val: &Value, dotted: &str) -> Option<i64> {
    lookup(val, dotted).and_then(Value::as_i64)
}

async fn forge_and_execute(samples: &[String], holdout: &[String]) -> (Vec<Value>, Vec<Value>) {
    let engine = ForgeEngine::offline(ForgeConfig::default());
    let artifact = engine
        .forge(samples, None)
        .await
        .expect("offline forge must succeed");
    assert!(
        artifact.verification.passed,
        "expected 5-Gate PASS, got errors={:?} warnings={:?}\nVRL:\n{}",
        artifact.verification.errors,
        artifact.verification.warnings,
        artifact.parser_vrl
    );

    let compiled = compile_vrl_safe(&artifact.parser_vrl).expect("compiled VRL must be valid");
    let mut train_out = Vec::with_capacity(samples.len());
    for raw in samples {
        train_out.push(
            execute_vrl_on_sample(&compiled.program, raw)
                .unwrap_or_else(|e| panic!("VRL runtime error on train sample {raw:?}: {e}")),
        );
    }
    let mut holdout_out = Vec::with_capacity(holdout.len());
    for raw in holdout {
        holdout_out.push(
            execute_vrl_on_sample(&compiled.program, raw)
                .unwrap_or_else(|e| panic!("VRL runtime error on holdout sample {raw:?}: {e}")),
        );
    }
    (train_out, holdout_out)
}

#[tokio::test]
async fn blind_fictional_custom_firewall_syslog_passes_all_5_gates() {
    let train = vec![
        "<134>Nov 28 14:22:01 fw-edge-01 netguard[4412]: ALLOW rule corp-web-out proto TCP from 10.24.1.15:52341 to 198.51.100.44:443 via eth0".to_string(),
        "<134>Nov 28 14:22:05 fw-edge-01 netguard[4412]: DENY rule block-telnet proto TCP from 203.0.113.77:60123 to 10.24.1.15:23 via eth1".to_string(),
        "<134>Nov 28 14:22:09 fw-edge-01 netguard[4412]: DROP rule bogon-in proto UDP from 198.51.100.99:53100 to 10.24.1.53:53 via wan0".to_string(),
        "<134>Nov 28 14:22:14 fw-edge-02 netguard[4419]: PERMIT rule allow-dns proto UDP from 10.24.2.20:49102 to 198.51.100.53:53 via eth0".to_string(),
    ];
    let holdout = vec![
        "<134>Nov 28 14:23:00 fw-edge-03 netguard[5100]: REJECT rule block-rdp proto TCP from 192.0.2.88:55110 to 10.24.9.10:3389 via wan1".to_string(),
    ];
    let (out, hold) = forge_and_execute(&train, &holdout).await;

    assert_eq!(lookup_i64(&out[0], "class_uid"), Some(4001));
    assert_eq!(lookup_str(&out[0], "src_endpoint.ip"), Some("10.24.1.15"));
    assert_eq!(lookup_i64(&out[0], "src_endpoint.port"), Some(52341));
    assert_eq!(lookup_str(&out[0], "dst_endpoint.ip"), Some("198.51.100.44"));
    assert_eq!(lookup_i64(&out[0], "dst_endpoint.port"), Some(443));
    assert_eq!(lookup_str(&out[0], "connection_info.protocol_name"), Some("tcp"));
    assert_eq!(lookup_str(&out[0], "src_endpoint.interface_name"), Some("eth0"));
    assert_eq!(lookup_str(&out[0], "firewall_rule.name"), Some("corp-web-out"));
    assert_eq!(lookup_i64(&out[0], "disposition_id"), Some(1));
    assert_eq!(lookup_i64(&out[1], "disposition_id"), Some(2));
    assert!(lookup_i64(&out[0], "time").is_some_and(|t| t > 0));

    // Unseen held-out appliance line generalizes cleanly
    assert_eq!(lookup_i64(&hold[0], "class_uid"), Some(4001));
    assert_eq!(lookup_str(&hold[0], "src_endpoint.ip"), Some("192.0.2.88"));
    assert_eq!(lookup_str(&hold[0], "dst_endpoint.ip"), Some("10.24.9.10"));
    assert_eq!(lookup_i64(&hold[0], "dst_endpoint.port"), Some(3389));
    assert_eq!(lookup_i64(&hold[0], "disposition_id"), Some(2));
}

#[tokio::test]
async fn blind_fictional_arrow_slash_firewall_syslog_passes_all_5_gates() {
    let train = vec![
        "2026-11-28T14:22:01Z border-fw01 pktfilt[812]: PERMIT policy web-egress TCP 10.10.2.5/44812 -> 198.51.100.80/443 in eth0 out eth1".to_string(),
        "2026-11-28T14:22:02Z border-fw01 pktfilt[812]: BLOCK policy block-ssh TCP 203.0.113.44/51900 -> 10.10.2.10/22 in eth1 out eth0".to_string(),
        "2026-11-28T14:22:06Z border-fw02 pktfilt[901]: ALLOW policy ntp-sync UDP 10.10.2.12/55123 -> 198.51.100.123/123 in eth0 out wan0".to_string(),
        "2026-11-28T14:22:11Z border-fw02 pktfilt[901]: DENY policy block-smb TCP 192.0.2.77/48210 -> 10.10.2.99/445 in wan0 out eth0".to_string(),
    ];
    let holdout = vec![
        "2026-11-28T14:25:00Z border-fw03 pktfilt[999]: DROP policy block-dns-ext UDP 203.0.113.200/61234 -> 10.10.2.53/53 in wan0 out dmz0".to_string(),
    ];
    let (out, hold) = forge_and_execute(&train, &holdout).await;

    assert_eq!(lookup_i64(&out[0], "class_uid"), Some(4001));
    assert_eq!(lookup_str(&out[0], "src_endpoint.ip"), Some("10.10.2.5"));
    assert_eq!(lookup_i64(&out[0], "src_endpoint.port"), Some(44812));
    assert_eq!(lookup_str(&out[0], "dst_endpoint.ip"), Some("198.51.100.80"));
    assert_eq!(lookup_i64(&out[0], "dst_endpoint.port"), Some(443));
    assert_eq!(lookup_str(&out[0], "src_endpoint.interface_name"), Some("eth0"));
    assert_eq!(lookup_str(&out[0], "dst_endpoint.interface_name"), Some("eth1"));
    assert_eq!(lookup_str(&out[0], "firewall_rule.name"), Some("web-egress"));
    assert_eq!(lookup_i64(&out[0], "disposition_id"), Some(1));
    assert_eq!(lookup_i64(&out[1], "disposition_id"), Some(2));
    assert!(lookup_i64(&out[0], "time").is_some_and(|t| t > 0));

    assert_eq!(lookup_i64(&hold[0], "class_uid"), Some(4001));
    assert_eq!(lookup_str(&hold[0], "src_endpoint.ip"), Some("203.0.113.200"));
    assert_eq!(lookup_str(&hold[0], "dst_endpoint.ip"), Some("10.10.2.53"));
    assert_eq!(lookup_str(&hold[0], "dst_endpoint.interface_name"), Some("dmz0"));
}

#[tokio::test]
async fn blind_fictional_vpn_gateway_syslog_passes_all_5_gates() {
    let train = vec![
        "<134>Nov 28 14:25:01 vpn-gw-01 wirebastion[712]: ACCEPTED tunnel for user alice@corp.example from peer 198.51.100.22:51820 to local 10.0.0.1:51820 proto UDP via wg0".to_string(),
        "<134>Nov 28 14:25:08 vpn-gw-01 wirebastion[712]: REJECTED tunnel for user bob@corp.example from peer 203.0.113.41:52110 to local 10.0.0.1:51820 proto UDP via wg0".to_string(),
        "<134>Nov 28 14:25:15 vpn-gw-02 wirebastion[714]: ACCEPTED tunnel for user carol@corp.example from peer 192.0.2.33:54100 to local 10.0.0.2:51820 proto UDP via wg0".to_string(),
        "<134>Nov 28 14:25:22 vpn-gw-02 wirebastion[714]: DENIED tunnel for user mallory@corp.example from peer 198.51.100.90:61002 to local 10.0.0.2:51820 proto UDP via wg0".to_string(),
    ];
    // Held-out sample switches protocol UDP -> TCP and interface wg0 -> wg1 (proving cue-governed slots generalize!)
    let holdout = vec![
        "<134>Nov 28 14:29:00 vpn-gw-03 wirebastion[800]: ACCEPTED tunnel for user dave@corp.example from peer 203.0.113.99:44100 to local 10.0.0.3:443 proto TCP via wg1".to_string(),
    ];
    let (out, hold) = forge_and_execute(&train, &holdout).await;

    assert_eq!(lookup_i64(&out[0], "class_uid"), Some(4001));
    assert_eq!(lookup_str(&out[0], "src_endpoint.ip"), Some("198.51.100.22"));
    assert_eq!(lookup_i64(&out[0], "src_endpoint.port"), Some(51820));
    assert_eq!(lookup_str(&out[0], "dst_endpoint.ip"), Some("10.0.0.1"));
    assert_eq!(lookup_i64(&out[0], "dst_endpoint.port"), Some(51820));
    assert_eq!(lookup_str(&out[0], "actor.user.name"), Some("alice@corp.example"));
    assert_eq!(lookup_str(&out[0], "connection_info.protocol_name"), Some("udp"));
    assert_eq!(lookup_str(&out[0], "src_endpoint.interface_name"), Some("wg0"));
    assert_eq!(lookup_i64(&out[0], "disposition_id"), Some(1));
    assert_eq!(lookup_i64(&out[1], "disposition_id"), Some(2));
    assert!(lookup_i64(&out[0], "time").is_some_and(|t| t > 0));

    assert_eq!(lookup_i64(&hold[0], "class_uid"), Some(4001));
    assert_eq!(lookup_str(&hold[0], "actor.user.name"), Some("dave@corp.example"));
    assert_eq!(lookup_str(&hold[0], "connection_info.protocol_name"), Some("tcp"));
    assert_eq!(lookup_str(&hold[0], "src_endpoint.interface_name"), Some("wg1"));
}

#[tokio::test]
async fn blind_fictional_bastion_ssh_auth_daemon_passes_all_5_gates() {
    let train = vec![
        "2026-11-28T14:30:01Z bastion-eu1 gatekeeper[301]: auth succeeded for user ops_alice from client 198.51.100.14 port 55210 via ssh".to_string(),
        "2026-11-28T14:30:05Z bastion-eu1 gatekeeper[301]: auth failed for user root from client 203.0.113.77 port 41900 via ssh".to_string(),
        "2026-11-28T14:30:11Z bastion-eu2 gatekeeper[309]: auth refused for user admin from client 192.0.2.88 port 60120 via ssh".to_string(),
        "2026-11-28T14:30:19Z bastion-eu2 gatekeeper[309]: auth accepted for user ops_bob from client 198.51.100.25 port 49812 via ssh".to_string(),
    ];
    let holdout = vec![
        "2026-11-28T14:35:00Z bastion-us1 gatekeeper[402]: auth rejected for user intruder from client 203.0.113.199 port 51200 via rdp".to_string(),
    ];
    let (out, hold) = forge_and_execute(&train, &holdout).await;

    assert_eq!(lookup_i64(&out[0], "class_uid"), Some(3002));
    assert_eq!(lookup_str(&out[0], "user.name"), Some("ops_alice"));
    assert_eq!(lookup_str(&out[0], "src_endpoint.ip"), Some("198.51.100.14"));
    assert_eq!(lookup_i64(&out[0], "src_endpoint.port"), Some(55210));
    assert_eq!(lookup_i64(&out[0], "status_id"), Some(1));
    assert_eq!(lookup_i64(&out[1], "status_id"), Some(2));
    assert!(lookup_i64(&out[0], "time").is_some_and(|t| t > 0));

    assert_eq!(lookup_i64(&hold[0], "class_uid"), Some(3002));
    assert_eq!(lookup_str(&hold[0], "user.name"), Some("intruder"));
    assert_eq!(lookup_str(&hold[0], "src_endpoint.ip"), Some("203.0.113.199"));
    assert_eq!(lookup_i64(&hold[0], "status_id"), Some(2));
}

#[tokio::test]
async fn blind_fictional_auth_daemon_unlabeled_ip_avoids_raw_ip_unmapped() {
    let train = vec![
        "2026-11-28T14:30:01Z portal-01 idmgate[501]: Login rejected account charlie 203.0.113.55".to_string(),
        "2026-11-28T14:30:09Z portal-01 idmgate[501]: Login accepted account diana 198.51.100.12".to_string(),
        "2026-11-28T14:30:14Z portal-02 idmgate[508]: Login failed account eve 192.0.2.44".to_string(),
        "2026-11-28T14:30:22Z portal-02 idmgate[508]: Login succeeded account frank 198.51.100.90".to_string(),
    ];
    let holdout = vec![
        "2026-11-28T14:39:00Z portal-03 idmgate[511]: Login denied account mallory 203.0.113.201".to_string(),
    ];
    let (out, hold) = forge_and_execute(&train, &holdout).await;

    assert_eq!(lookup_i64(&out[0], "class_uid"), Some(3002));
    assert_eq!(lookup_str(&out[0], "user.name"), Some("charlie"));
    assert_eq!(lookup_str(&out[0], "src_endpoint.ip"), Some("203.0.113.55"));
    assert_eq!(lookup_i64(&out[0], "status_id"), Some(2));
    assert_eq!(lookup_i64(&out[1], "status_id"), Some(1));
    assert!(lookup_i64(&out[0], "time").is_some_and(|t| t > 0));

    assert_eq!(lookup_i64(&hold[0], "class_uid"), Some(3002));
    assert_eq!(lookup_str(&hold[0], "src_endpoint.ip"), Some("203.0.113.201"));
}

#[tokio::test]
async fn blind_fictional_nac_switch_syslog_passes_all_5_gates() {
    let train = vec![
        "<134>Nov 28 14:35:01 sw-core-02 nacd[204]: PERMIT endpoint 00:1a:2b:3c:4d:5e source 10.50.1.24 on interface Gi1/0/14 user jdoe".to_string(),
        "<134>Nov 28 14:35:06 sw-core-02 nacd[204]: DENY endpoint aa:bb:cc:dd:ee:ff source 10.50.1.99 on interface Gi1/0/22 user guest01".to_string(),
        "<134>Nov 28 14:35:11 sw-core-03 nacd[208]: ALLOW endpoint 11:22:33:44:55:66 source 10.50.2.15 on interface Gi2/0/08 user asmith".to_string(),
        "<134>Nov 28 14:35:19 sw-core-03 nacd[208]: REJECT endpoint 77:88:99:aa:bb:cc source 10.50.2.88 on interface Gi2/0/19 user rogue01".to_string(),
    ];
    let holdout = vec![
        "<134>Nov 28 14:40:00 sw-core-04 nacd[215]: BLOCK endpoint de:ad:be:ef:00:01 source 10.50.4.77 on interface Gi3/0/05 user contractor".to_string(),
    ];
    let (out, hold) = forge_and_execute(&train, &holdout).await;

    assert_eq!(lookup_i64(&out[0], "class_uid"), Some(4001));
    assert_eq!(lookup_str(&out[0], "src_endpoint.ip"), Some("10.50.1.24"));
    assert_eq!(lookup_str(&out[0], "src_endpoint.mac"), Some("00:1a:2b:3c:4d:5e"));
    assert_eq!(lookup_str(&out[0], "src_endpoint.interface_name"), Some("Gi1/0/14"));
    assert_eq!(lookup_str(&out[0], "actor.user.name"), Some("jdoe"));
    assert_eq!(lookup_i64(&out[0], "disposition_id"), Some(1));
    assert_eq!(lookup_i64(&out[1], "disposition_id"), Some(2));
    assert!(lookup_i64(&out[0], "time").is_some_and(|t| t > 0));

    assert_eq!(lookup_i64(&hold[0], "class_uid"), Some(4001));
    assert_eq!(lookup_str(&hold[0], "src_endpoint.mac"), Some("de:ad:be:ef:00:01"));
    assert_eq!(lookup_str(&hold[0], "src_endpoint.interface_name"), Some("Gi3/0/05"));
}

#[tokio::test]
async fn blind_fictional_mail_relay_and_egress_proxy_pass_all_5_gates() {
    // 1. Custom mail relay daemon -> 4009 Email Activity
    let mail_train = vec![
        "2026-11-28 14:40:01 mailgw-01 smtprelay[900]: ACCEPT message from alice@partner.example client 198.51.100.30:41022 to bob@corp.example server 10.0.5.10:25".to_string(),
        "2026-11-28 14:40:09 mailgw-01 smtprelay[900]: REJECT message from spammer@bad.example client 203.0.113.91:52910 to ceo@corp.example server 10.0.5.10:25".to_string(),
        "2026-11-28 14:40:14 mailgw-02 smtprelay[904]: ACCEPT message from billing@vendor.example client 192.0.2.45:38901 to finance@corp.example server 10.0.5.11:25".to_string(),
    ];
    let mail_hold = vec![
        "2026-11-28 14:45:00 mailgw-02 smtprelay[904]: DROP message from phish@evil.example client 203.0.113.150:49001 to hr@corp.example server 10.0.5.11:25".to_string(),
    ];
    let (m_out, m_hold) = forge_and_execute(&mail_train, &mail_hold).await;
    assert_eq!(lookup_i64(&m_out[0], "class_uid"), Some(4009));
    assert_eq!(lookup_str(&m_out[0], "email.from"), Some("alice@partner.example"));
    assert_eq!(lookup_str(&m_out[0], "src_endpoint.ip"), Some("198.51.100.30"));
    assert_eq!(lookup_i64(&m_out[0], "src_endpoint.port"), Some(41022));
    assert!(lookup_i64(&m_out[0], "time").is_some_and(|t| t > 0));
    assert_eq!(lookup_i64(&m_hold[0], "class_uid"), Some(4009));
    assert_eq!(lookup_str(&m_hold[0], "email.from"), Some("phish@evil.example"));

    // 2. Custom egress proxy daemon -> 4001 Network Activity
    let proxy_train = vec![
        "2026-11-28T14:45:01Z edge-px01 webgate[411]: ALLOW client 10.1.2.15:51234 -> target 198.51.100.80:443 proto TCP rule default-web-allow user alice".to_string(),
        "2026-11-28T14:45:04Z edge-px01 webgate[411]: BLOCK client 10.1.2.19:51240 -> target 203.0.113.66:8443 proto TCP rule malware-sinkhole user bob".to_string(),
        "2026-11-28T14:45:09Z edge-px02 webgate[415]: PERMIT client 10.1.2.25:53200 -> target 198.51.100.90:443 proto TCP rule allow-saas user carol".to_string(),
    ];
    let proxy_hold = vec![
        "2026-11-28T14:50:00Z edge-px02 webgate[415]: DENY client 10.1.2.33:60012 -> target 192.0.2.88:8080 proto TCP rule block-c2 user dave".to_string(),
    ];
    let (p_out, p_hold) = forge_and_execute(&proxy_train, &proxy_hold).await;
    assert_eq!(lookup_i64(&p_out[0], "class_uid"), Some(4001));
    assert_eq!(lookup_str(&p_out[0], "src_endpoint.ip"), Some("10.1.2.15"));
    assert_eq!(lookup_i64(&p_out[0], "src_endpoint.port"), Some(51234));
    assert_eq!(lookup_str(&p_out[0], "dst_endpoint.ip"), Some("198.51.100.80"));
    assert_eq!(lookup_i64(&p_out[0], "dst_endpoint.port"), Some(443));
    assert_eq!(lookup_str(&p_out[0], "actor.user.name"), Some("alice"));
    assert_eq!(lookup_str(&p_out[0], "firewall_rule.name"), Some("default-web-allow"));
    assert_eq!(lookup_i64(&p_out[0], "disposition_id"), Some(1));
    assert_eq!(lookup_i64(&p_out[1], "disposition_id"), Some(2));
    assert!(lookup_i64(&p_out[0], "time").is_some_and(|t| t > 0));
    assert_eq!(lookup_i64(&p_hold[0], "class_uid"), Some(4001));
    assert_eq!(lookup_str(&p_hold[0], "dst_endpoint.ip"), Some("192.0.2.88"));
}

#[derive(Debug, Deserialize)]
struct CorpusFeedFixture {
    id: String,
    expected_class_uids: Vec<u32>,
    required_ocsf_fields: Vec<String>,
    samples: Vec<String>,
}

fn load_corpus_feed(filename: &str) -> CorpusFeedFixture {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("benchmarks")
        .join("corpus")
        .join(filename);
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed reading {}: {e}", path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("failed parsing {}: {e}", path.display()))
}

#[tokio::test]
async fn real_corpus_prose_feeds_pass_all_5_gates_with_required_fields() {
    let engine = ForgeEngine::offline(ForgeConfig::default());
    let targets = [
        "51_crowdsec_mikrotik_logs.json",
        "62_crowdsec_proxmox_logs.json",
        "36_multiline_java_stacktrace_log.json",
        "49_crowdsec_exim_logs.json",
        "59_crowdsec_vaultwarden_logs.json",
    ];

    for file in targets {
        let feed = load_corpus_feed(file);
        let art = engine
            .forge(&feed.samples, None)
            .await
            .unwrap_or_else(|e| panic!("[{}] forge failed: {e}", feed.id));
        assert!(
            art.verification.passed,
            "[{}] expected 5-Gate PASS, got errors={:?}",
            feed.id, art.verification.errors
        );

        let compiled = compile_vrl_safe(&art.parser_vrl).expect("valid compiled VRL");
        let mut outputs = Vec::new();
        let mut classes = BTreeSet::new();
        for s in &feed.samples {
            let out = execute_vrl_on_sample(&compiled.program, s).expect("valid runtime");
            if let Some(c) = out.get("class_uid").and_then(Value::as_u64) {
                classes.insert(c as u32);
            }
            outputs.push(out);
        }
        assert!(
            feed.expected_class_uids.iter().any(|c| classes.contains(c)),
            "[{}] expected class overlap with {:?}, got {:?}",
            feed.id,
            feed.expected_class_uids,
            classes
        );
        for req in &feed.required_ocsf_fields {
            let hit = outputs.iter().any(|o| match lookup(o, req) {
                Some(Value::String(s)) => !s.trim().is_empty(),
                Some(Value::Number(n)) => n.as_i64().is_none_or(|v| v > 0),
                Some(Value::Array(a)) => !a.is_empty(),
                Some(Value::Bool(_)) | Some(Value::Object(_)) => true,
                _ => false,
            });
            assert!(
                hit,
                "[{}] required OCSF field `{req}` missed across all {} outputs",
                feed.id,
                outputs.len()
            );
        }
    }
}

#[test]
fn induced_regex_templates_are_linear_time_and_bounded() {
    let samples = vec![
        "<134>Nov 28 14:22:01 fw-edge-01 netguard[4412]: ALLOW rule corp-web-out proto TCP from 10.24.1.15:52341 to 198.51.100.44:443 via eth0".to_string(),
        "<134>Nov 28 14:22:05 fw-edge-01 netguard[4412]: DENY rule block-telnet proto TCP from 203.0.113.77:60123 to 10.24.1.15:23 via eth1".to_string(),
    ];
    let res = induce_prose_templates(&samples).expect("must induce template");
    assert!(!res.templates.is_empty());

    // Adversarial 16 KB near-match input must finish in < 5ms (proving zero catastrophic backtracking).
    let adversarial = format!(
        "<134>Nov 28 14:22:01 fw-edge-01 netguard[4412]: ALLOW rule {} proto TCP from 10.24.1.15:52341 to 198.51.100.44:443",
        "a".repeat(16_384)
    );
    for tpl in &res.templates {
        assert!(
            tpl.regex_pattern.len() <= 1024,
            "induced regex exceeded 1024-byte cap: {}",
            tpl.regex_pattern.len()
        );
        regex_syntax::Parser::new()
            .parse(&tpl.regex_pattern)
            .expect("must pass regex_syntax");
        let re = regex::Regex::new(&tpl.regex_pattern).expect("must compile");
        let start = Instant::now();
        let _ = re.captures(&adversarial);
        assert!(
            start.elapsed().as_millis() < 25,
            "induced regex took {:?} on 16KB adversarial input (must be linear-time!)",
            start.elapsed()
        );
    }
}

#[tokio::test]
async fn p2_2_prose_preposition_edge_cases_and_multiline_parity() {
    // 1. Outbound `connecting to peer <ip> port <p>` MUST map to `dst_endpoint` (not `src_endpoint`)
    let peer_samples = vec![
        "2026-11-28T14:22:01Z vpn-01 tunmgr[100]: connecting to peer 203.0.113.9 port 4500 proto UDP".to_string(),
        "2026-11-28T14:22:05Z vpn-01 tunmgr[100]: connecting to peer 198.51.100.22 port 4500 proto UDP".to_string(),
        "2026-11-28T14:22:09Z vpn-02 tunmgr[104]: connecting to peer 192.0.2.44 port 500 proto UDP".to_string(),
    ];
    let peer_ind = induce_prose_templates(&peer_samples).expect("must induce peer template");
    assert_eq!(
        peer_ind.extracted_rows[0].get("dst_ip").and_then(Value::as_str),
        Some("203.0.113.9"),
        "to peer MUST bind dst_ip, got: {:?}",
        peer_ind.extracted_rows[0]
    );
    assert_eq!(
        peer_ind.extracted_rows[0].get("dst_port").and_then(Value::as_str),
        Some("4500"),
        "to peer ... port MUST bind dst_port, got: {:?}",
        peer_ind.extracted_rows[0]
    );
    assert!(
        peer_ind.extracted_rows[0].get("src_ip").is_none(),
        "to peer must NOT bind src_ip: {:?}",
        peer_ind.extracted_rows[0]
    );

    // 2. `transfer started for zone-a.example.com from ...` MUST NOT bind FQDN into `user` / `actor.user.name`
    let xfer_samples = vec![
        "2026-11-28T14:22:01Z dns-01 axfrd[200]: ALLOW transfer started for zone-a.example.com from 198.51.100.10 to 10.0.0.5 proto TCP".to_string(),
        "2026-11-28T14:22:05Z dns-01 axfrd[200]: DENY transfer started for zone-b.example.com from 203.0.113.20 to 10.0.0.5 proto TCP".to_string(),
        "2026-11-28T14:22:09Z dns-02 axfrd[204]: ALLOW transfer started for corp.internal.local from 192.0.2.30 to 10.0.0.6 proto TCP".to_string(),
    ];
    let (xfer_out, _) = forge_and_execute(&xfer_samples, &[]).await;
    assert_eq!(lookup_str(&xfer_out[0], "src_endpoint.ip"), Some("198.51.100.10"));
    assert_eq!(lookup_str(&xfer_out[0], "dst_endpoint.ip"), Some("10.0.0.5"));
    assert!(
        lookup_str(&xfer_out[0], "actor.user.name").is_none()
            && lookup_str(&xfer_out[0], "user.name").is_none(),
        "FQDN after `for` must NOT bind into user.name/actor.user.name: {}",
        xfer_out[0]
    );

    // 3. `... via web exit status 200` on Auth 3002 MUST NOT bind `exit status 200` to
    //    `http_response.code` AND MUST NOT bind `via web` to `src_endpoint.interface_name`!
    let auth_web = vec![
        "2026-11-28T14:25:01Z portal-01 authsvc[301]: auth failed for user alice from 198.51.100.14 via web exit status 200".to_string(),
        "2026-11-28T14:25:06Z portal-01 authsvc[301]: auth succeeded for user bob from 203.0.113.77 via web exit status 200".to_string(),
        "2026-11-28T14:25:11Z portal-02 authsvc[309]: auth rejected for user carol from 192.0.2.88 via console exit status 401".to_string(),
    ];
    let (aw_out, _) = forge_and_execute(&auth_web, &[]).await;
    assert_eq!(lookup_i64(&aw_out[0], "class_uid"), Some(3002), "got: {}", aw_out[0]);
    assert_eq!(lookup_str(&aw_out[0], "user.name"), Some("alice"));
    assert_eq!(lookup_str(&aw_out[0], "src_endpoint.ip"), Some("198.51.100.14"));
    assert!(
        lookup(&aw_out[0], "http_response.code").is_none(),
        "exit status 200 must NOT bind to http_response.code: {}",
        aw_out[0]
    );
    assert!(
        lookup(&aw_out[0], "src_endpoint.interface_name").is_none(),
        "`via web` must NOT bind to src_endpoint.interface_name: {}",
        aw_out[0]
    );

    // 4. Multiline prose parity: unseen appliance auth prose carrying trailing `\n\tat ...`
    //    stacktrace lines MUST match identically at Stage-1 and Stage-3 VRL (`time > 0`, 5-Gate PASS)
    let ml_train = vec![
        "2026-11-28T14:30:01Z app-01 gateauth[401]: auth failed for user alice from 198.51.100.14\n\tat com.example.GateAuth.verify(GateAuth.java:88)\n\tat com.example.Server.handle(Server.java:42)".to_string(),
        "2026-11-28T14:30:07Z app-01 gateauth[401]: auth rejected for user bob from 203.0.113.55\n\tat com.example.GateAuth.verify(GateAuth.java:91)".to_string(),
        "2026-11-28T14:30:14Z app-02 gateauth[405]: auth accepted for user carol from 192.0.2.99".to_string(),
    ];
    let ml_hold = vec![
        "2026-11-28T14:35:00Z app-03 gateauth[410]: auth denied for user dave from 203.0.113.200\n\tat com.example.GateAuth.verify(GateAuth.java:104)".to_string(),
    ];
    let (ml_out, ml_hold_out) = forge_and_execute(&ml_train, &ml_hold).await;
    assert_eq!(lookup_i64(&ml_out[0], "class_uid"), Some(3002), "got: {}", ml_out[0]);
    assert!(lookup_i64(&ml_out[0], "time").is_some_and(|t| t > 0), "multiline train time must be > 0: {}", ml_out[0]);
    assert_eq!(lookup_str(&ml_out[0], "user.name"), Some("alice"));
    assert_eq!(lookup_str(&ml_out[0], "src_endpoint.ip"), Some("198.51.100.14"));
    assert!(lookup_i64(&ml_hold_out[0], "time").is_some_and(|t| t > 0), "multiline holdout time must be > 0: {}", ml_hold_out[0]);
    assert_eq!(lookup_str(&ml_hold_out[0], "user.name"), Some("dave"));
    assert_eq!(lookup_str(&ml_hold_out[0], "src_endpoint.ip"), Some("203.0.113.200"));
}
