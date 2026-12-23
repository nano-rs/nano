// SPDX-License-Identifier: AGPL-3.0-or-later

//! Blind Offline Tests for General Security-Telemetry Key-Stemming, Abbreviation Expansion,
//! Value-Shape Disambiguation, and Zero False-Positive Guards.
//!
//! Tests 6+ completely fictional/unseen appliances using cryptic abbreviated vendor field names
//! (`x_acct_nm`, `src_adr`, `s_ipaddr`, `d_prt`, `usr_dom`, `proc_pth`, `evt_actn`, `cs_mthd`,
//! `cs_uri_qry`, `rslt_cd`, `hst_nm`, `dev_mac`, `fn_sha256`, `orig_ts`, etc.) across JSON & KV,
//! proving ALL 5 Gates pass offline with zero AI and zero false-positive bindings.

use ocsf_forge::cegis::{ForgeConfig, ForgeEngine};
use ocsf_forge::verifier::{compile_vrl_safe, execute_vrl_on_sample};
use serde_json::Value;

fn lookup<'a>(v: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = v;
    for seg in path.split('.') {
        cur = cur.get(seg)?;
    }
    Some(cur)
}

async fn forge_and_execute(samples: &[String], hint: &str) -> (ocsf_forge::ForgeArtifact, Vec<Value>) {
    let engine = ForgeEngine::offline(ForgeConfig::default());
    let artifact = engine
        .forge(samples, Some(hint))
        .await
        .unwrap_or_else(|e| panic!("[{hint}] forge failed: {e}"));
    assert!(
        artifact.verification.passed,
        "[{hint}] 5-Gate FAIL: errors={:?}\nwarnings={:?}\ncov={:.1}%\nvrl:\n{}",
        artifact.verification.errors,
        artifact.verification.warnings,
        artifact.verification.entity_coverage_score * 100.0,
        artifact.parser_vrl
    );
    let compiled = compile_vrl_safe(&artifact.parser_vrl)
        .unwrap_or_else(|e| panic!("[{hint}] VRL compile failed: {e}"));
    let mut outs = Vec::with_capacity(samples.len());
    for (idx, raw) in samples.iter().enumerate() {
        let out = execute_vrl_on_sample(&compiled.program, raw)
            .unwrap_or_else(|e| panic!("[{hint}] sample[{idx}] exec failed: {e}"));
        outs.push(out);
    }
    (artifact, outs)
}

#[tokio::test]
async fn blind_appliance_1_zephyr_sso_cryptic_json_auth_3002() {
    let samples = vec![
        r#"{"orig_ts":"2026-11-28T14:01:00Z","x_acct_nm":"alice","usr_dom":"CORP","src_adr":"198.51.100.14","s_prt":52144,"hst_nm":"sso-gw-01.corp.local","dev_mac":"00:1a:2b:3c:4d:5e","evt_actn":"login","rslt_cd":"AUTH_OK","x_sid":"sess-9901","fld_rsn":"mfa_verified","custom_sev":"info","app_ver":"198.51.100.77","x_prt_label":"https-pool"}"#.to_string(),
        r#"{"orig_ts":"2026-11-28T14:02:15Z","x_acct_nm":"bob","usr_dom":"CORP","src_adr":"203.0.113.55","s_prt":61002,"hst_nm":"sso-gw-01.corp.local","dev_mac":"00:1a:2b:3c:4d:5e","evt_actn":"login","rslt_cd":"AUTH_DENIED","x_sid":"sess-9902","fld_rsn":"bad_password","custom_sev":"warning","app_ver":"198.51.100.77","x_prt_label":"https-pool"}"#.to_string(),
        r#"{"orig_ts":"2026-11-28T14:03:40Z","x_acct_nm":"carol","usr_dom":"EXT","src_adr":"192.0.2.88","s_prt":49812,"hst_nm":"sso-gw-02.corp.local","dev_mac":"00:1a:2b:3c:4d:5f","evt_actn":"login","rslt_cd":"AUTH_OK","x_sid":"sess-9903","fld_rsn":"sso_assertion","custom_sev":"info","app_ver":"198.51.100.77","x_prt_label":"https-pool"}"#.to_string(),
    ];

    let (_art, outs) = forge_and_execute(&samples, "zephyr_sso_gateway").await;
    let o0 = &outs[0];
    assert_eq!(o0["class_uid"], 3002, "got: {o0}");
    assert!(o0["time"].as_i64().unwrap_or(0) > 0, "orig_ts must populate positive time: {o0}");
    assert_eq!(lookup(o0, "user.name"), Some(&Value::from("alice")), "got: {o0}");
    assert_eq!(lookup(o0, "user.domain"), Some(&Value::from("CORP")), "got: {o0}");
    assert_eq!(lookup(o0, "src_endpoint.ip"), Some(&Value::from("198.51.100.14")), "got: {o0}");
    assert_eq!(lookup(o0, "src_endpoint.port"), Some(&Value::from(52144)), "got: {o0}");
    assert_eq!(lookup(o0, "device.hostname"), Some(&Value::from("sso-gw-01.corp.local")), "got: {o0}");
    assert_eq!(lookup(o0, "device.mac"), Some(&Value::from("00:1a:2b:3c:4d:5e")), "got: {o0}");
    assert_eq!(lookup(o0, "status_code"), Some(&Value::from("AUTH_OK")), "got: {o0}");
    // Zero false-positive collision: `app_ver` (dotted-quad version) MUST NOT bind to any `.ip`!
    assert_ne!(lookup(o0, "device.ip"), Some(&Value::from("198.51.100.77")));
    assert_ne!(lookup(o0, "dst_endpoint.ip"), Some(&Value::from("198.51.100.77")));
}

#[tokio::test]
async fn blind_appliance_2_kestrel_l4_probe_cryptic_kv_network_4001() {
    let samples = vec![
        "orig_ts=2026-11-28T15:01:02Z s_ipaddr=10.42.1.15 s_prt=51422 d_adr=198.51.100.44 d_prt=443 prot=TCP in_intf=eth0 out_intf=eth1 cs_byt=1840 sc_byt=49210 cs_pkt=12 sc_pkt=38 evt_actn=allow fld_dur=142 dev_mac=aa:bb:cc:dd:ee:01".to_string(),
        "orig_ts=2026-11-28T15:01:08Z s_ipaddr=10.42.1.19 s_prt=53100 d_adr=203.0.113.99 d_prt=22 prot=TCP in_intf=eth0 out_intf=eth2 cs_byt=240 sc_byt=0 cs_pkt=3 sc_pkt=0 evt_actn=deny fld_dur=5 dev_mac=aa:bb:cc:dd:ee:01".to_string(),
        "orig_ts=2026-11-28T15:01:14Z s_ipaddr=10.42.2.8 s_prt=44910 d_adr=192.0.2.10 d_prt=53 prot=UDP in_intf=eth0 out_intf=eth1 cs_byt=96 sc_byt=256 cs_pkt=1 sc_pkt=1 evt_actn=allow fld_dur=12 dev_mac=aa:bb:cc:dd:ee:02".to_string(),
    ];

    let (_art, outs) = forge_and_execute(&samples, "kestrel_l4_probe").await;
    let o0 = &outs[0];
    let o1 = &outs[1];
    assert_eq!(o0["class_uid"], 4001, "got: {o0}");
    assert!(o0["time"].as_i64().unwrap_or(0) > 0, "got: {o0}");
    assert_eq!(lookup(o0, "src_endpoint.ip"), Some(&Value::from("10.42.1.15")), "got: {o0}");
    assert_eq!(lookup(o0, "src_endpoint.port"), Some(&Value::from(51422)), "got: {o0}");
    assert_eq!(lookup(o0, "dst_endpoint.ip"), Some(&Value::from("198.51.100.44")), "got: {o0}");
    assert_eq!(lookup(o0, "dst_endpoint.port"), Some(&Value::from(443)), "got: {o0}");
    assert_eq!(lookup(o0, "src_endpoint.interface_name"), Some(&Value::from("eth0")), "got: {o0}");
    assert_eq!(lookup(o0, "dst_endpoint.interface_name"), Some(&Value::from("eth1")), "got: {o0}");
    assert_eq!(lookup(o0, "traffic.bytes_out"), Some(&Value::from(1840)), "got: {o0}");
    assert_eq!(lookup(o0, "traffic.bytes_in"), Some(&Value::from(49210)), "got: {o0}");
    assert_eq!(lookup(o0, "traffic.packets_out"), Some(&Value::from(12)), "got: {o0}");
    assert_eq!(lookup(o0, "traffic.packets_in"), Some(&Value::from(38)), "got: {o0}");
    assert_eq!(lookup(o0, "duration"), Some(&Value::from(142)), "got: {o0}");
    assert_eq!(lookup(o0, "device.mac"), Some(&Value::from("aa:bb:cc:dd:ee:01")), "got: {o0}");
    assert_eq!(lookup(o0, "status_id"), Some(&Value::from(1)), "allow -> success: {o0}");
    assert_eq!(lookup(o1, "status_id"), Some(&Value::from(2)), "deny -> failure: {o1}");
}

#[tokio::test]
async fn blind_appliance_3_cobalt_edge_waf_cryptic_http_4002_with_nonstandard_verbs() {
    let samples = vec![
        r#"{"orig_ts":"2026-11-28T16:00:01Z","s_ipaddr":"198.51.100.21","d_ipaddr":"10.10.0.5","d_prt":443,"cs_mthd":"GET","cs_uri_stm":"/api/v2/items","cs_uri_qry":"limit=50&sort=asc","rslt_cd":200,"x_ua":"Mozilla/5.0","fld_ref":"https://portal.example.net/home","sc_byt":4096,"evt_dur":32,"x_acct_nm":"dana"}"#.to_string(),
        r#"{"orig_ts":"2026-11-28T16:00:05Z","s_ipaddr":"203.0.113.40","d_ipaddr":"10.10.0.5","d_prt":443,"cs_mthd":"POST","cs_uri_stm":"/api/v2/admin","cs_uri_qry":"force=true","rslt_cd":403,"x_ua":"curl/8.4.0","fld_ref":"https://portal.example.net/admin","sc_byt":512,"evt_dur":18,"x_acct_nm":"eve"}"#.to_string(),
        r#"{"orig_ts":"2026-11-28T16:00:09Z","s_ipaddr":"192.0.2.77","d_ipaddr":"10.10.0.5","d_prt":443,"cs_mthd":"PROPFIND","cs_uri_stm":"/webdav/shared","cs_uri_qry":"depth=1","rslt_cd":207,"x_ua":"WebDAV-Client/2.1","fld_ref":"https://portal.example.net/dav","sc_byt":2048,"evt_dur":45,"x_acct_nm":"frank"}"#.to_string(),
        r#"{"orig_ts":"2026-11-28T16:00:12Z","s_ipaddr":"192.0.2.88","d_ipaddr":"10.10.0.5","d_prt":443,"cs_mthd":"PRI","cs_uri_stm":"/*","cs_uri_qry":"h2=1","rslt_cd":400,"x_ua":"scanner/0.1","fld_ref":"https://portal.example.net/","sc_byt":128,"evt_dur":4,"x_acct_nm":"anon"}"#.to_string(),
    ];

    let (_art, outs) = forge_and_execute(&samples, "cobalt_edge_waf").await;
    assert_eq!(outs[0]["class_uid"], 4002, "got: {}", outs[0]);
    assert_eq!(outs[0]["activity_id"], 3, "GET -> 3: {}", outs[0]);
    assert_eq!(outs[1]["activity_id"], 6, "POST -> 6: {}", outs[1]);
    assert_eq!(outs[2]["activity_id"], 99, "PROPFIND -> 99 Other: {}", outs[2]);
    assert_eq!(outs[3]["activity_id"], 99, "PRI -> 99 Other: {}", outs[3]);
    assert_eq!(lookup(&outs[0], "http_request.http_method"), Some(&Value::from("GET")));
    assert_eq!(lookup(&outs[2], "http_request.http_method"), Some(&Value::from("PROPFIND")));
    assert_eq!(lookup(&outs[0], "http_request.url.path"), Some(&Value::from("/api/v2/items")));
    assert_eq!(lookup(&outs[0], "http_request.url.query_string"), Some(&Value::from("limit=50&sort=asc")));
    assert_eq!(lookup(&outs[0], "http_response.code"), Some(&Value::from(200)));
    assert_eq!(lookup(&outs[1], "http_response.code"), Some(&Value::from(403)));
    assert_eq!(lookup(&outs[0], "http_request.user_agent"), Some(&Value::from("Mozilla/5.0")));
    assert_eq!(lookup(&outs[0], "http_request.referrer"), Some(&Value::from("https://portal.example.net/home")));
    assert_eq!(lookup(&outs[0], "src_endpoint.ip"), Some(&Value::from("198.51.100.21")));
    assert_eq!(lookup(&outs[0], "dst_endpoint.ip"), Some(&Value::from("10.10.0.5")));
    assert_eq!(lookup(&outs[0], "dst_endpoint.port"), Some(&Value::from(443)));
    assert_eq!(lookup(&outs[0], "actor.user.name"), Some(&Value::from("dana")));
}

#[tokio::test]
async fn blind_appliance_4_obsidian_edr_cryptic_process_1007() {
    let samples = vec![
        r#"{"orig_ts":"2026-11-28T17:10:00Z","hst_nm":"eng-laptop-42.corp.local","dev_mac":"de:ad:be:ef:00:01","x_acct_nm":"grace","usr_dom":"CORP","proc_pth":"/usr/bin/curl","prc_cmd":"curl -sS https://updates.example.net/pkg.tar.gz","x_pid":4821,"par_proc_pth":"/bin/bash","ppid":4800,"fn_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","evt_sev":"medium"}"#.to_string(),
        r#"{"orig_ts":"2026-11-28T17:10:15Z","hst_nm":"eng-laptop-42.corp.local","dev_mac":"de:ad:be:ef:00:01","x_acct_nm":"grace","usr_dom":"CORP","proc_pth":"/usr/bin/python3","prc_cmd":"python3 -m http.server 8080","x_pid":4910,"par_proc_pth":"/bin/bash","ppid":4800,"fn_sha256":"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08","evt_sev":"high"}"#.to_string(),
    ];

    let (_art, outs) = forge_and_execute(&samples, "obsidian_edr_sensor").await;
    let o0 = &outs[0];
    assert_eq!(o0["class_uid"], 1007, "got: {o0}");
    assert!(o0["time"].as_i64().unwrap_or(0) > 0, "got: {o0}");
    assert_eq!(lookup(o0, "device.hostname"), Some(&Value::from("eng-laptop-42.corp.local")), "got: {o0}");
    assert_eq!(lookup(o0, "device.mac"), Some(&Value::from("de:ad:be:ef:00:01")), "got: {o0}");
    assert_eq!(lookup(o0, "actor.user.name"), Some(&Value::from("grace")), "got: {o0}");
    assert_eq!(lookup(o0, "actor.user.domain"), Some(&Value::from("CORP")), "got: {o0}");
    assert_eq!(lookup(o0, "process.file.path"), Some(&Value::from("/usr/bin/curl")), "got: {o0}");
    assert_eq!(lookup(o0, "process.name"), Some(&Value::from("curl")), "got: {o0}");
    assert_eq!(
        lookup(o0, "process.cmd_line"),
        Some(&Value::from("curl -sS https://updates.example.net/pkg.tar.gz")),
        "got: {o0}"
    );
    assert_eq!(lookup(o0, "process.pid"), Some(&Value::from(4821)), "got: {o0}");
    assert_eq!(lookup(o0, "process.parent_process.name"), Some(&Value::from("bash")), "got: {o0}");
    assert_eq!(lookup(o0, "process.parent_process.pid"), Some(&Value::from(4800)), "got: {o0}");
    let hashes = lookup(o0, "process.file.hashes")
        .and_then(Value::as_array)
        .expect("process.file.hashes array");
    assert_eq!(hashes[0]["value"], "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
}

#[tokio::test]
async fn blind_appliance_5_prism_dlp_cryptic_kv_file_1001() {
    let samples = vec![
        "orig_ts=2026-11-28T18:10:00Z hst_nm=wkstn-07.corp.local x_acct_nm=alice@corp.example.com fp=/srv/vault/q4_payroll.xlsx fn_sz=84920 fn_sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 evt_actn=modify rslt_cd=OK".to_string(),
        "orig_ts=2026-11-28T18:11:00Z hst_nm=wkstn-08.corp.local x_acct_nm=bob@corp.example.com fp=/srv/vault/board_deck.pdf fn_sz=192400 fn_sha256=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 evt_actn=delete rslt_cd=DENIED".to_string(),
    ];

    let (_art, outs) = forge_and_execute(&samples, "prism_dlp_agent").await;
    let o0 = &outs[0];
    assert_eq!(o0["class_uid"], 1001, "got: {o0}");
    assert!(o0["time"].as_i64().unwrap_or(0) > 0, "got: {o0}");
    assert_eq!(lookup(o0, "device.hostname"), Some(&Value::from("wkstn-07.corp.local")), "got: {o0}");
    assert_eq!(lookup(o0, "actor.user.email_addr"), Some(&Value::from("alice@corp.example.com")), "got: {o0}");
    assert_eq!(lookup(o0, "file.path"), Some(&Value::from("/srv/vault/q4_payroll.xlsx")), "got: {o0}");
    assert_eq!(lookup(o0, "file.size"), Some(&Value::from(84920)), "got: {o0}");
    let hashes = lookup(o0, "file.hashes")
        .and_then(Value::as_array)
        .expect("file.hashes array");
    assert_eq!(hashes[0]["value"], "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    assert_eq!(lookup(o0, "status_code"), Some(&Value::from("OK")), "got: {o0}");
}

#[tokio::test]
async fn blind_appliance_6_vortex_methodless_waf_and_embedded_json_ip() {
    let samples = vec![
        r#"{"orig_ts":"2026-11-28T19:00:01Z","logger":"http.waf","uri":"/login","rslt_cd":403,"details":"{\"client_ip\": \"203.0.113.77\", \"rule\": \"sqli-942100\"}","evt_msg":"Blocked SQL injection attempt"}"#.to_string(),
        r#"{"orig_ts":"2026-11-28T19:00:04Z","logger":"http.waf","uri":"/search","rslt_cd":403,"details":"{\"client_ip\": \"198.51.100.88\", \"rule\": \"xss-941100\"}","evt_msg":"Blocked XSS payload"}"#.to_string(),
    ];

    let (_art, outs) = forge_and_execute(&samples, "vortex_waf_alert").await;
    let o0 = &outs[0];
    assert_eq!(o0["class_uid"], 4002, "got: {o0}");
    assert_eq!(o0["activity_id"], 99, "method-less WAF log must emit 99 Other, not invent Get: {o0}");
    assert_eq!(lookup(o0, "src_endpoint.ip"), Some(&Value::from("203.0.113.77")), "got: {o0}");
    assert_eq!(lookup(o0, "http_response.code"), Some(&Value::from(403)), "got: {o0}");
}

#[tokio::test]
async fn adversarial_value_shape_guards_prevent_false_positive_bindings() {
    // Cryptic abbreviated keys whose VALUES violate target OCSF shapes must NEVER bind!
    let samples = vec![
        r#"{"orig_ts":"2026-11-28T20:00:01Z","src_adr":"10.0.0.5","d_adr":"198.51.100.10","d_prt":"not-a-port","s_prt":999999,"dev_mac":"not-a-mac","fn_sha256":"too-short-not-hex","hst_nm":"api.github.com","app_ver":"192.0.2.99","evt_actn":"allow"}"#.to_string(),
        r#"{"orig_ts":"2026-11-28T20:00:05Z","src_adr":"10.0.0.6","d_adr":"198.51.100.11","d_prt":"also-bad","s_prt":700000,"dev_mac":"zzzz-invalid","fn_sha256":"still-not-hex","hst_nm":"cdn.cloudflare.net","app_ver":"192.0.2.99","evt_actn":"deny"}"#.to_string(),
    ];

    let (_art, outs) = forge_and_execute(&samples, "adversarial_shape_check").await;
    let o0 = &outs[0];
    assert_eq!(o0["class_uid"], 4001, "got: {o0}");
    assert_eq!(lookup(o0, "src_endpoint.ip"), Some(&Value::from("10.0.0.5")), "got: {o0}");
    assert_eq!(lookup(o0, "dst_endpoint.ip"), Some(&Value::from("198.51.100.10")), "got: {o0}");
    assert!(lookup(o0, "dst_endpoint.port").is_none(), "non-numeric d_prt must not bind: {o0}");
    assert!(lookup(o0, "src_endpoint.port").is_none(), "out-of-range s_prt must not bind: {o0}");
    assert!(lookup(o0, "device.mac").is_none(), "invalid dev_mac must not bind: {o0}");
    assert!(lookup(o0, "file.hashes").is_none(), "invalid fn_sha256 must not bind: {o0}");
    assert!(
        lookup(o0, "device.hostname").is_none(),
        "diverse external FQDNs in hst_nm must not bind device.hostname (SEM001): {o0}"
    );
    assert_ne!(
        lookup(o0, "device.ip"),
        Some(&Value::from("192.0.2.99")),
        "version key app_ver must never bind to device.ip: {o0}"
    );
}

#[tokio::test]
async fn corpus_regression_previously_failing_feeds_pass_all_5_gates() {
    let corpus_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("benchmarks/corpus");
    let feeds = [
        "36_multiline_java_stacktrace_log.json",
        "45_crowdsec_caddy_coraza.json",
        "46_crowdsec_modsecurity.json",
        "49_crowdsec_exim_logs.json",
        "51_crowdsec_mikrotik_logs.json",
        "58_crowdsec_authelia_logs.json",
        "59_crowdsec_vaultwarden_logs.json",
        "62_crowdsec_proxmox_logs.json",
        "72_panther_aws_vpcflow.json",
        "76_panther_amazon_eks_audit.json",
        "81_panther_onelogin_events.json",
        "82_panther_duo_authentication.json",
        "83_panther_duo_administrator.json",
        "84_panther_gravitational_teleportaudit.json",
        "89_panther_gsuite_activityevent.json",
        "93_panther_docusign_connect.json",
        "110_tenzir_amazon_cloudwatch_vpcflow.json",
        "115_splunk_cisco_asa.json",
    ];
    for fname in feeds {
        let raw = std::fs::read_to_string(corpus_dir.join(fname))
            .unwrap_or_else(|e| panic!("read {fname}: {e}"));
        let parsed: Value = serde_json::from_str(&raw).unwrap_or_else(|e| panic!("json {fname}: {e}"));
        let id = parsed["id"].as_str().unwrap_or(fname);
        let samples: Vec<String> = parsed["samples"]
            .as_array()
            .expect("samples array")
            .iter()
            .filter_map(|v| v.as_str().map(ToOwned::to_owned))
            .collect();
        let (_art, outs) = forge_and_execute(&samples, id).await;
        assert!(
            outs.iter().any(|o| o["class_uid"].as_u64().unwrap_or(0) != 0),
            "[{id}] must emit at least one non-Base OCSF event"
        );
    }
}

#[tokio::test]
async fn corpus_regression_endlessh_tarpit_4001() {
    let corpus_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("benchmarks/corpus");
    let raw = std::fs::read_to_string(corpus_dir.join("67_crowdsec_endlessh_logs.json")).unwrap();
    let parsed: Value = serde_json::from_str(&raw).unwrap();
    let samples: Vec<String> = parsed["samples"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str().map(ToOwned::to_owned))
        .collect();
    let (_art, outs) = forge_and_execute(&samples, "crowdsec_endlessh_logs").await;
    assert_eq!(outs[0]["class_uid"], 4001, "got: {}", outs[0]);
    assert_eq!(outs[0]["activity_id"], 1, "ACCEPT must emit activity_id=1 Open: {}", outs[0]);
    assert_eq!(outs[0]["activity_name"], "Open", "got: {}", outs[0]);
    assert_eq!(lookup(&outs[0], "src_endpoint.ip"), Some(&Value::from("192.0.2.82")));
    assert_eq!(lookup(&outs[0], "src_endpoint.port"), Some(&Value::from(39590)));
    assert_eq!(
        lookup(&outs[1], "src_endpoint.ip"),
        Some(&Value::from("2001:db8:85a3:8d3:1319:8a2e:370:7348"))
    );
    // P2-5: CLOSE must emit activity_id=2 Close (not hardcoded Open)
    assert_eq!(outs[3]["class_uid"], 4001, "got: {}", outs[3]);
    assert_eq!(outs[3]["activity_id"], 2, "CLOSE must emit activity_id=2 Close: {}", outs[3]);
    assert_eq!(outs[3]["activity_name"], "Close", "got: {}", outs[3]);
    assert_eq!(lookup(&outs[3], "traffic.bytes"), Some(&Value::from(20)));
    // P2-5: Non-connection startup line (`BindFamily IPv4 Mapped IPv6`) must preserve its parsed
    // timestamp (`time > 0`, 2022-02-13T10:09:11.521Z = 1644746951521) and NOT leak bogus
    // `hostname: "BindFamily", appname: "IPv4"` into unmapped.
    assert_eq!(
        outs[2]["time"].as_i64(),
        Some(1_644_746_951_521),
        "startup line must preserve real timestamp, not time=0: {}",
        outs[2]
    );
    assert_eq!(
        lookup(&outs[2], "message").and_then(Value::as_str),
        Some("BindFamily IPv4 Mapped IPv6"),
        "got: {}",
        outs[2]
    );
    assert!(
        lookup(&outs[2], "unmapped.hostname").is_none()
            && lookup(&outs[2], "unmapped.appname").is_none(),
        "startup line must not leak bogus hostname/appname into unmapped: {}",
        outs[2]
    );
}

#[tokio::test]
async fn p1_2_iptables_syslog_preserves_wire_syslog_timestamp() {
    let samples = vec![
        "<134>Nov 28 14:22:00 fw01 kernel: IN=eth0 OUT=eth1 MAC=00:11:22:33:44:55:66:77:88:99:aa:bb:08:00 SRC=203.0.113.9 DST=10.0.0.5 LEN=60 TOS=0x00 PREC=0x00 TTL=52 ID=12345 DF PROTO=TCP SPT=51422 DPT=22 WINDOW=64240 RES=0x00 SYN URGP=0".to_string(),
        "<134>Nov 28 14:22:05 fw01 kernel: IN=eth0 OUT=eth1 MAC=00:11:22:33:44:55:66:77:88:99:aa:bb:08:00 SRC=198.51.100.14 DST=10.0.0.5 LEN=52 TOS=0x00 PREC=0x00 TTL=55 ID=12346 DF PROTO=TCP SPT=49812 DPT=443 WINDOW=64240 RES=0x00 SYN URGP=0".to_string(),
        "<134>Nov 28 14:22:12 fw01 kernel: IN=eth0 OUT=eth1 MAC=00:11:22:33:44:55:66:77:88:99:aa:bb:08:00 SRC=192.0.2.77 DST=10.0.0.8 LEN=76 TOS=0x00 PREC=0x00 TTL=49 ID=12347 DF PROTO=UDP SPT=53100 DPT=53 LEN=56".to_string(),
        "<134>Nov 28 14:22:19 fw01 kernel: IN=eth0 OUT=eth1 MAC=00:11:22:33:44:55:66:77:88:99:aa:bb:08:00 SRC=203.0.113.44 DST=10.0.0.5 LEN=60 TOS=0x00 PREC=0x00 TTL=51 ID=12348 DF PROTO=TCP SPT=60123 DPT=3389 WINDOW=64240 RES=0x00 SYN URGP=0".to_string(),
        "<134>Nov 28 14:22:25 fw01 kernel: IN=eth0 OUT=eth1 MAC=00:11:22:33:44:55:66:77:88:99:aa:bb:08:00 SRC=198.51.100.88 DST=10.0.0.9 LEN=60 TOS=0x00 PREC=0x00 TTL=53 ID=12349 DF PROTO=TCP SPT=44110 DPT=80 WINDOW=64240 RES=0x00 SYN URGP=0".to_string(),
    ];

    let (_art, outs) = forge_and_execute(&samples, "iptables_syslog_kv").await;
    assert_eq!(outs[0]["class_uid"], 4001, "got: {}", outs[0]);
    assert_eq!(lookup(&outs[0], "src_endpoint.ip"), Some(&Value::from("203.0.113.9")));
    assert_eq!(lookup(&outs[0], "dst_endpoint.ip"), Some(&Value::from("10.0.0.5")));
    assert_eq!(lookup(&outs[0], "dst_endpoint.port"), Some(&Value::from(22)));

    // Verify wire syslog timestamps (`14:22:00`, `14:22:05`, `14:22:12`, ...) were parsed rather
    // than collapsing to `now()`! Exact deltas between samples must be +5s, +7s, +7s, +6s.
    let t0 = outs[0]["time"].as_i64().expect("t0");
    let t1 = outs[1]["time"].as_i64().expect("t1");
    let t2 = outs[2]["time"].as_i64().expect("t2");
    assert_eq!(t1 - t0, 5_000, "Nov 28 14:22:05 - 14:22:00 must be exactly 5000ms (t0={t0}, t1={t1})");
    assert_eq!(t2 - t1, 7_000, "Nov 28 14:22:12 - 14:22:05 must be exactly 7000ms (t1={t1}, t2={t2})");
    // Modulo 86400s: 14:22:00 UTC = 14*3600 + 22*60 = 51720s = 51_720_000ms
    assert_eq!(t0.rem_euclid(86_400_000), 51_720_000, "t0 must equal 14:22:00 UTC (t0={t0})");
}

#[tokio::test]
async fn p1_3_tier_c_infra_ips_not_bound_and_embedded_dst_ip_directed() {
    // Repro A (C1): Non-endpoint infrastructure IPs (`gateway`, `nameserver`, `assigned`) MUST NOT
    // be blindly bound to `src_endpoint.ip`, `dst_endpoint.ip`, or `device.ip`.
    let infra_samples = vec![
        r#"{"timestamp":"2026-11-28T14:22:01Z","event":"login","user":"u0","src_ip":"198.51.100.10","gateway":"10.0.0.1","nameserver":"10.0.0.53","assigned":"10.8.0.2","status":"success"}"#.to_string(),
        r#"{"timestamp":"2026-11-28T14:22:05Z","event":"login","user":"u1","src_ip":"198.51.100.11","gateway":"10.0.0.1","nameserver":"10.0.0.53","assigned":"10.8.0.3","status":"success"}"#.to_string(),
        r#"{"timestamp":"2026-11-28T14:22:09Z","event":"login","user":"u2","src_ip":"198.51.100.12","gateway":"10.0.0.1","nameserver":"10.0.0.53","assigned":"10.8.0.4","status":"failure"}"#.to_string(),
    ];
    let (_art_a, outs_a) = forge_and_execute(&infra_samples, "vpn_pool_login").await;
    let oa = &outs_a[0];
    assert_eq!(lookup(oa, "src_endpoint.ip"), Some(&Value::from("198.51.100.10")), "got: {oa}");
    assert!(
        lookup(oa, "dst_endpoint.ip").is_none(),
        "gateway/nameserver/assigned must NOT bind to dst_endpoint.ip: {oa}"
    );
    assert!(
        lookup(oa, "device.ip").is_none(),
        "gateway/nameserver/assigned must NOT bind to device.ip: {oa}"
    );

    // Also verify when NO real endpoint IP exists at all (Fable's exact payload + backup_server/proxy_addr)
    // via direct binder check:
    let bare_infra = vec![
        r#"{"timestamp":"2026-11-28T14:22:01Z","event":"login","user":"u0","gateway":"10.0.0.1","nameserver":"10.0.0.53","assigned":"10.8.0.2","backup_server":"10.9.0.2","proxy_addr":"10.7.0.1"}"#.to_string(),
        r#"{"timestamp":"2026-11-28T14:22:05Z","event":"login","user":"u1","gateway":"10.0.0.1","nameserver":"10.0.0.53","assigned":"10.8.0.3","backup_server":"10.9.0.3","proxy_addr":"10.7.0.2"}"#.to_string(),
    ];
    let profile = ocsf_forge::profiler::profile_samples(&bare_infra);
    let ir = ocsf_forge::deterministic_synth::synthesize_ir_deterministic(&profile, None, None, &[])
        .expect("synthesize bare infra IR");
    let bound_ip_targets: Vec<&str> = ir
        .router
        .branches
        .iter()
        .flat_map(|b| b.bindings.iter())
        .filter(|b| b.target_path.ends_with(".ip"))
        .map(|b| b.target_path.as_str())
        .collect();
    assert!(
        bound_ip_targets.is_empty(),
        "infra keys gateway/nameserver/assigned/backup_server/proxy_addr must bind ZERO .ip targets, got: {bound_ip_targets:?}"
    );

    // Repro B1 (C2): Embedded `dst_ip=10.0.0.2` inside `msg` MUST bind `dst_endpoint.ip`, NEVER `src_endpoint.ip`!
    let emb_samples = vec![
        r#"{"timestamp":"2026-11-28T14:22:01Z","event":"vpn_login","user":"u0","msg":"vpn login to concentrator dst_ip=10.0.0.2 ok"}"#.to_string(),
        r#"{"timestamp":"2026-11-28T14:22:05Z","event":"vpn_login","user":"u1","msg":"vpn login to concentrator dst_ip=10.0.0.3 ok"}"#.to_string(),
        r#"{"timestamp":"2026-11-28T14:22:09Z","event":"vpn_login","user":"u2","msg":"vpn login to concentrator dst_ip=10.0.0.4 failed"}"#.to_string(),
    ];
    let (_art_b, outs_b) = forge_and_execute(&emb_samples, "vpn_embedded_dst_ip").await;
    let ob = &outs_b[0];
    assert_eq!(
        lookup(ob, "dst_endpoint.ip"),
        Some(&Value::from("10.0.0.2")),
        "embedded dst_ip= MUST bind to dst_endpoint.ip: {ob}"
    );
    assert!(
        lookup(ob, "src_endpoint.ip").is_none(),
        "embedded dst_ip= MUST NEVER bind to src_endpoint.ip: {ob}"
    );

    // Repro B2 (C2 hyphenated): `dst-ip=10.0.0.2` MUST bind `dst_endpoint.ip` and NEVER match bare `ip=` into `src_endpoint.ip`!
    let emb_hyphen = vec![
        r#"{"timestamp":"2026-11-28T14:22:01Z","event":"vpn_login","user":"u0","msg":"vpn login to concentrator dst-ip=10.0.0.2 ok"}"#.to_string(),
        r#"{"timestamp":"2026-11-28T14:22:05Z","event":"vpn_login","user":"u1","msg":"vpn login to concentrator dst-ip=10.0.0.3 ok"}"#.to_string(),
        r#"{"timestamp":"2026-11-28T14:22:09Z","event":"vpn_login","user":"u2","msg":"vpn login to concentrator dst-ip=10.0.0.4 failed"}"#.to_string(),
    ];
    let (_art_h, outs_h) = forge_and_execute(&emb_hyphen, "vpn_embedded_hyphen_dst_ip").await;
    let oh = &outs_h[0];
    assert_eq!(
        lookup(oh, "dst_endpoint.ip"),
        Some(&Value::from("10.0.0.2")),
        "embedded dst-ip= MUST bind to dst_endpoint.ip: {oh}"
    );
    assert!(
        lookup(oh, "src_endpoint.ip").is_none(),
        "embedded dst-ip= MUST NEVER match bare ip= into src_endpoint.ip: {oh}"
    );

    // Repro B3 (C2 space-separated destination ip + explicit src_ip):
    // `"session to destination ip=10.0.0.2 from src_ip=198.51.100.2"` MUST bind `dst_endpoint.ip=10.0.0.2`
    // AND `src_endpoint.ip=198.51.100.2` (never binding `destination ip=` into `src_endpoint.ip`!).
    let emb_both = vec![
        r#"{"timestamp":"2026-11-28T14:22:01Z","event":"vpn_login","user":"u0","msg":"session to destination ip=10.0.0.2 from src_ip=198.51.100.2"}"#.to_string(),
        r#"{"timestamp":"2026-11-28T14:22:05Z","event":"vpn_login","user":"u1","msg":"session to destination ip=10.0.0.3 from src_ip=198.51.100.3"}"#.to_string(),
        r#"{"timestamp":"2026-11-28T14:22:09Z","event":"vpn_login","user":"u2","msg":"session to destination ip=10.0.0.4 from src_ip=198.51.100.4"}"#.to_string(),
    ];
    let (_art_both, outs_both) = forge_and_execute(&emb_both, "vpn_embedded_dest_and_src").await;
    let oboth = &outs_both[0];
    assert_eq!(
        lookup(oboth, "src_endpoint.ip"),
        Some(&Value::from("198.51.100.2")),
        "embedded src_ip= MUST bind to src_endpoint.ip (not shadowed by destination ip=): {oboth}"
    );
    assert_eq!(
        lookup(oboth, "dst_endpoint.ip"),
        Some(&Value::from("10.0.0.2")),
        "embedded destination ip= MUST bind to dst_endpoint.ip: {oboth}"
    );
}

#[tokio::test]
async fn p1_4_constant_burst_timestamp_not_replaced_by_account_created_at() {
    // Fable's exact 3-sample burst in the same second with varying `account_created_at`, plus a
    // held-out event on 2026-11-29 with `account_created_at` in 2017.
    let train = vec![
        r#"{"timestamp":"2026-11-28T14:22:01Z","event":"login","user":"u0","src_ip":"198.51.100.10","account_created_at":"2019-03-15T08:00:00Z","status":"success"}"#.to_string(),
        r#"{"timestamp":"2026-11-28T14:22:01Z","event":"login","user":"u1","src_ip":"198.51.100.11","account_created_at":"2021-07-20T12:30:00Z","status":"success"}"#.to_string(),
        r#"{"timestamp":"2026-11-28T14:22:01Z","event":"login","user":"u2","src_ip":"198.51.100.12","account_created_at":"2020-01-05T09:15:00Z","status":"failure"}"#.to_string(),
    ];
    let holdout = r#"{"timestamp":"2026-11-29T09:00:00Z","event":"login","user":"u3","src_ip":"203.0.113.55","account_created_at":"2017-05-01T00:00:00Z","status":"success"}"#;

    let (art, outs) = forge_and_execute(&train, "bursty_login_created_at").await;
    // 2026-11-28T14:22:01Z = 1795875721000 ms
    let expected_train_ms = 1_795_875_721_000_i64;
    // 2026-11-29T09:00:00Z = 1795942800000 ms
    let expected_holdout_ms = 1_795_942_800_000_i64;

    assert_eq!(
        outs[0]["time"].as_i64(),
        Some(expected_train_ms),
        "must stamp real event `timestamp` (2026-11-28), NOT `account_created_at` (2019): {}",
        outs[0]
    );
    let compiled = compile_vrl_safe(&art.parser_vrl).expect("compile VRL");
    let out_hold = execute_vrl_on_sample(&compiled.program, holdout).expect("exec holdout");
    assert_eq!(
        out_hold["time"].as_i64(),
        Some(expected_holdout_ms),
        "holdout event from 2026-11-29 must NOT be stamped 2017 from account_created_at: {out_hold}"
    );

    // Fable Round 2 repro: 3 bursty samples sharing top-level `"timestamp":"2026-11-28T14:22:01Z"`
    // alongside nested `"data":{"time":"2018-0N-01T10:00:00Z"}` must NOT treat top-level `timestamp`
    // as an envelope wrapper or stamp a 2026-11-29 holdout event as 2016!
    let nested_train = vec![
        r#"{"timestamp":"2026-11-28T14:22:01Z","event":"login","user":"u0","src_ip":"198.51.100.10","data":{"time":"2018-01-01T10:00:00Z"},"status":"success"}"#.to_string(),
        r#"{"timestamp":"2026-11-28T14:22:01Z","event":"login","user":"u1","src_ip":"198.51.100.11","data":{"time":"2018-02-01T10:00:00Z"},"status":"success"}"#.to_string(),
        r#"{"timestamp":"2026-11-28T14:22:01Z","event":"login","user":"u2","src_ip":"198.51.100.12","data":{"time":"2018-03-01T10:00:00Z"},"status":"failure"}"#.to_string(),
    ];
    let nested_hold = r#"{"timestamp":"2026-11-29T09:00:00Z","event":"login","user":"u3","src_ip":"203.0.113.55","data":{"time":"2016-05-01T10:00:00Z"},"status":"success"}"#;
    let (n_art, n_outs) = forge_and_execute(&nested_train, "bursty_login_nested_data_time").await;
    assert_eq!(
        n_outs[0]["time"].as_i64(),
        Some(expected_train_ms),
        "must NOT replace top-level `timestamp` with nested `data.time` (2018): {}",
        n_outs[0]
    );
    let n_compiled = compile_vrl_safe(&n_art.parser_vrl).expect("compile nested VRL");
    let n_out_hold = execute_vrl_on_sample(&n_compiled.program, nested_hold).expect("exec nested holdout");
    assert_eq!(
        n_out_hold["time"].as_i64(),
        Some(expected_holdout_ms),
        "holdout event from 2026-11-29 must NOT be stamped 2016 from nested data.time: {n_out_hold}"
    );
}

#[tokio::test]
async fn p2_3_local_and_remote_ip_direction_consistent_across_binders() {
    let samples = vec![
        r#"{"timestamp":"2026-11-28T14:30:01Z","remote_ip":"203.0.113.44","remote_port":51900,"local_ip":"10.0.1.5","local_port":443,"proto":"TCP","action":"allow"}"#.to_string(),
        r#"{"timestamp":"2026-11-28T14:30:05Z","remote_ip":"198.51.100.88","remote_port":52110,"local_ip":"10.0.1.5","local_port":22,"proto":"TCP","action":"deny"}"#.to_string(),
        r#"{"timestamp":"2026-11-28T14:30:09Z","remote_ip":"192.0.2.77","remote_port":44812,"local_ip":"10.0.1.6","local_port":443,"proto":"TCP","action":"allow"}"#.to_string(),
    ];
    let (_art, outs) = forge_and_execute(&samples, "local_remote_consistency").await;
    let o0 = &outs[0];
    assert_eq!(lookup(o0, "src_endpoint.ip"), Some(&Value::from("203.0.113.44")), "remote_ip must map to src_endpoint.ip: {o0}");
    assert_eq!(lookup(o0, "dst_endpoint.ip"), Some(&Value::from("10.0.1.5")), "local_ip must map to dst_endpoint.ip: {o0}");
}

#[tokio::test]
async fn p2_4_numeric_ids_sid_not_bound_to_actor_session_uid() {
    let samples = vec![
        r#"{"timestamp":"2026-11-28T15:00:01Z","src_ip":"203.0.113.77","src_port":54100,"dst_ip":"10.0.0.8","dst_port":443,"proto":"TCP","action":"blocked","sid":2010935,"signature":"ET SCAN Potential SSH Scan"}"#.to_string(),
        r#"{"timestamp":"2026-11-28T15:00:05Z","src_ip":"198.51.100.44","src_port":60211,"dst_ip":"10.0.0.9","dst_port":80,"proto":"TCP","action":"allowed","sid":2024897,"signature":"ET POLICY Curl User-Agent Outbound"}"#.to_string(),
        r#"{"timestamp":"2026-11-28T15:00:09Z","src_ip":"192.0.2.15","src_port":48912,"dst_ip":"10.0.0.8","dst_port":22,"proto":"TCP","action":"blocked","sid":2001219,"signature":"ET SCAN Potential SSH Scan"}"#.to_string(),
    ];
    let (_art, outs) = forge_and_execute(&samples, "ids_numeric_sid").await;
    let o0 = &outs[0];
    assert!(
        lookup(o0, "actor.session.uid").is_none() && lookup(o0, "session.uid").is_none(),
        "numeric IDS rule `sid: 2010935` must NOT bind into actor.session.uid / session.uid: {o0}"
    );
}
