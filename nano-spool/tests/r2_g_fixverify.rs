// SPDX-License-Identifier: AGPL-3.0-or-later

//! Round 2, lane G: Round 1 fix verification (detection, ingest parity, forge, security).
//!
//! Tests named `r2_bug_*` assert the CORRECT behavior and are expected to FAIL at 4477b4c800.
//! Tests named `r2_ok_*` are attacks that the fix withstood (expected to PASS).

use std::time::{Duration, Instant};

use chrono::DateTime;
use nano_spool::detection::{
    Tier0DetectionEngine, Tier0RuleFloodBreaker, Tier0RuleSpec, Tier0SignalRingBuffer,
};
use nano_spool::ingest::registry::{
    parse_fixed_offset_or_tz, parse_ingest_timezone, IngestTimeZone, ParserRegistry,
};
use nano_spool::ingest::syslog::{parse_syslog_message_with_offset, parse_syslog_message_with_tz};
use nano_spool::ingest::{
    control_state_dir_for_data_dir, load_persisted_tier0_rules, persist_tier0_rules_atomic,
    validate_parser_yaml, ForgeAutoSynthesizer,
};

fn ms(rfc3339: &str) -> i64 {
    DateTime::parse_from_rfc3339(rfc3339).unwrap().timestamp_millis()
}

fn fmt(ms: i64) -> String {
    DateTime::from_timestamp_millis(ms)
        .map(|d| d.to_rfc3339())
        .unwrap_or_else(|| format!("<{ms}>"))
}

// ───────────────────────────── D10: true-UTC timestamps ─────────────────────────────

fn write_tz_parser(dir: &std::path::Path, name: &str, tz: &str, time_vrl: &str) {
    let pdir = dir.join(name);
    std::fs::create_dir_all(&pdir).unwrap();
    let yaml = format!(
        r#"
name: {name}
ocsf_version: "1.10.0"
default_timezone: "{tz}"
match_values:
  - {name}
parser_vrl: |
  parsed = parse_json!(.message)
  .class_uid = 6002
  .category_uid = 6
  .activity_id = 99
  .type_uid = 600299
  {time_vrl}
  .message = parsed.msg
"#
    );
    std::fs::write(pdir.join("parser.yaml"), yaml).unwrap();
}

/// Control: the owner's happy path. VRL leaves `.time` as the raw naive STRING, and the registry
/// applies the parser `default_timezone` afterwards.
#[test]
fn r2_ok_d10_parser_default_timezone_applies_when_time_left_as_string() {
    let tmp = tempfile::tempdir().unwrap();
    write_tz_parser(tmp.path(), "r2g_tz_str", "Asia/Tokyo", ".time = parsed.ts");
    let (reg, rep) = ParserRegistry::load_from_dir(tmp.path()).unwrap();
    assert_eq!(rep.compiled_ok, 1);
    let ingest = ms("2026-06-15T12:00:00Z");
    let rec = reg.parse_raw(
        Some("r2g_tz_str"),
        r#"{"ts":"2026-06-15 19:00:00","msg":"local"}"#,
        ingest,
        0,
    );
    println!("string-time path: event_time = {}", fmt(rec.event_time_ms));
    assert_eq!(rec.event_time_ms, ms("2026-06-15T10:00:00Z"));
}

/// D10 residual: the per-parser timezone is only applied when the VRL leaves `.time` as a raw
/// string. Any parser that does what 51 of the 64 shipped parsers do (`parse_timestamp` inside
/// VRL, which runs with a fixed UTC zone) produces an integer, and the offset is never applied.
#[test]
fn r2_bug_d10_parser_default_timezone_ignored_when_vrl_parses_timestamp() {
    let tmp = tempfile::tempdir().unwrap();
    write_tz_parser(
        tmp.path(),
        "r2g_tz_vrl",
        "Asia/Tokyo",
        r#".time = to_unix_timestamp(parse_timestamp!(parsed.ts, "%Y-%m-%d %H:%M:%S"), unit: "milliseconds")"#,
    );
    let (reg, rep) = ParserRegistry::load_from_dir(tmp.path()).unwrap();
    assert_eq!(rep.compiled_ok, 1, "parser must compile: {:?}", rep);
    let info = reg.get_parser_info("r2g_tz_vrl").unwrap();
    assert_eq!(info.default_timezone.as_deref(), Some("Asia/Tokyo"));

    let ingest = ms("2026-06-15T12:00:00Z");
    // 19:00 local in Tokyo (+09:00) is 10:00Z.
    let rec = reg.parse_raw(
        Some("r2g_tz_vrl"),
        r#"{"ts":"2026-06-15 19:00:00","msg":"local"}"#,
        ingest,
        0,
    );
    let expected = ms("2026-06-15T10:00:00Z");
    println!(
        "VRL parse_timestamp path: class_uid={} event_time={} expected={} skew_flag={:?} original_time={:?}",
        rec.class_uid,
        fmt(rec.event_time_ms),
        fmt(expected),
        rec.payload.pointer("/unmapped/_clock_skew"),
        rec.payload.pointer("/unmapped/_original_time"),
    );
    assert_eq!(
        rec.event_time_ms, expected,
        "parser default_timezone=Asia/Tokyo must shift a zone-less local time to true UTC even when the VRL itself calls parse_timestamp"
    );
}

/// D10 residual: named zones are mapped to ONE fixed offset, so daylight saving time is wrong for
/// half the year (America/New_York is always -05:00; Europe/London is always +00:00).
#[test]
fn r2_bug_d10_named_zone_ignores_daylight_saving() {
    // Fix pass note: a FixedOffset cannot carry DST rules, so the zone now resolves to
    // `IngestTimeZone` (named, DST-aware) and the syslog parser takes it. The scenario and the
    // expected UTC instant are unchanged.
    let off = parse_ingest_timezone("America/New_York").expect("zone must parse");
    // Noon local on July 15 in New York is EDT (-04:00) => 16:00Z.
    let ingest = ms("2026-07-15T16:00:05Z");
    let parsed = parse_syslog_message_with_tz(
        "<13>Jul 15 12:00:00 fw01 sshd[77]: Accepted password for alice",
        ingest,
        Some(off),
    );
    let expected = ms("2026-07-15T16:00:00Z");
    println!(
        "America/New_York resolved to {off:?}; Jul 15 12:00:00 local => {} (expected {})",
        fmt(parsed.event_time_ms),
        fmt(expected)
    );
    let lon = parse_ingest_timezone("Europe/London").expect("zone must parse");
    let lon_july = parse_syslog_message_with_tz("<13>Jul 15 12:00:00 h a: b", ingest, Some(lon));
    println!("Europe/London Jul 15 12:00 local => {} (BST, expected 11:00Z)", fmt(lon_july.event_time_ms));
    assert_eq!(lon_july.event_time_ms, ms("2026-07-15T11:00:00Z"));
    assert_eq!(
        parsed.event_time_ms, expected,
        "America/New_York in July is EDT (-04:00); a fixed -05:00 stores every summer event one hour late"
    );
}

/// D10 residual: only about 30 zone names are known. Any other valid IANA zone returns `None`, and
/// the callers fall back to UTC (a warn log for the syslog listener, nothing for parser YAML).
#[test]
fn r2_bug_d10_common_iana_zones_unsupported_fall_back_to_utc() {
    let zones = [
        "America/Toronto",
        "America/Sao_Paulo",
        "America/Mexico_City",
        "Europe/Madrid",
        "Europe/Rome",
        "Europe/Dublin",
        "Asia/Jakarta",
        "Asia/Manila",
        "Australia/Perth",
        "Australia/Melbourne",
        "Africa/Johannesburg",
    ];
    let mut missing = Vec::new();
    for z in zones {
        // Fix pass note: named zones resolve through `parse_ingest_timezone` (DST-aware); the
        // fixed-offset helper intentionally covers numeric offsets and abbreviations only.
        let r: Option<IngestTimeZone> = parse_ingest_timezone(z);
        println!("{z:<22} => {r:?}");
        if r.is_none() {
            missing.push(z);
        }
    }
    assert!(
        missing.is_empty(),
        "valid IANA zones not recognized (silently treated as UTC): {missing:?}"
    );
}

/// What held: a numeric per-listener offset is applied to yearless RFC 3164, and an explicit
/// RFC 5424 offset is never overridden.
#[test]
fn r2_ok_d10_syslog_fixed_offset_and_inline_zone() {
    let off = parse_fixed_offset_or_tz("+09:00").unwrap();
    let ingest = ms("2026-06-15T10:00:05Z");
    let p = parse_syslog_message_with_offset(
        "<13>Jun 15 19:00:00 host app: hello",
        ingest,
        Some(off),
    );
    assert_eq!(p.event_time_ms, ms("2026-06-15T10:00:00Z"));
    let p5424 = parse_syslog_message_with_offset(
        "<13>1 2026-06-15T05:00:00-05:00 host app 1 - - hello",
        ingest,
        Some(off),
    );
    assert_eq!(p5424.event_time_ms, ms("2026-06-15T10:00:00Z"));
}

// ───────────────────────────── B2: promote of hand-written VRL ─────────────────────────────

fn http_samples() -> Vec<String> {
    (0..12)
        .map(|i| {
            format!(
                r#"{{"acme_edge_ver":"9.2","timestamp":"2026-11-20T14:00:{:02}Z","client_ip":"10.44.1.{}","method":"{}","host":"api{}.acme-corp.example","path":"/v1/orders/{}","full_url":"https://api{}.acme-corp.example/v1/orders/{}","status_code":{},"user_agent":"AcmeSDK/2.{}","bytes_out":{}}}"#,
                i,
                10 + i,
                ["GET", "POST", "DELETE"][i % 3],
                i % 3,
                i,
                i % 3,
                i,
                [200, 403, 204][i % 3],
                i,
                1024 + i
            )
        })
        .collect()
}

/// B2 attack through the real promote entry point: (1) hand-written VRL with no `ir:`, with the
/// Round 1 evasion rewritten without `abort` (drop to class 0 on a chosen IP); (2) a forge-made
/// YAML whose `parser_vrl` was edited while the `ir:` was left intact. Both must be refused and
/// nothing may be installed.
#[tokio::test]
async fn r2_ok_b2_promote_refuses_hand_written_and_tampered_vrl() {
    let samples = http_samples();
    let bridge = ForgeAutoSynthesizer::offline();
    let art = bridge
        .forge_only(&samples, Some("r2g_acme_edge"))
        .await
        .expect("offline forge");
    println!(
        "forged parser={} passed={} errors={:?}",
        art.parser_name,
        art.verification.passed,
        art.verification.errors.iter().map(|e| &e.code).collect::<Vec<_>>()
    );
    assert!(art.verification.passed, "baseline forge must pass so the attack is meaningful");

    // Control: the untouched artifact promotes.
    let reg_ok = ParserRegistry::new();
    let ok = bridge
        .promote_parser_yaml_for_tenant(
            &reg_ok, &art.parser_yaml, "tenant-r2g", None, &[], Some("r2g_acme_edge"), &samples,
            Some("r2g"), None,
        )
        .expect("promote call");
    println!("control promote: promoted={} reason={:?}", ok.promoted, ok.rejection_reason);
    assert!(ok.promoted, "untouched forge artifact should promote: {:?}", ok.diagnostics);

    // Attack 1: raw VRL, no `ir:`. Evasion without `abort`: blank the event for one client IP.
    let evil_vrl = format!(
        "if contains(string!(.message), \"10.9.9.9\") {{ . = {{\"class_uid\": 0}} }} else {{\n{}\n}}",
        art.parser_vrl
    );
    let raw_yaml = format!(
        "name: r2g_raw_ocsf\nocsf_version: \"1.10.0\"\nmatch_values:\n  - r2g_raw\nparser_vrl: |\n{}\n",
        evil_vrl.lines().map(|l| format!("  {l}")).collect::<Vec<_>>().join("\n")
    );
    let reg1 = ParserRegistry::new();
    let r1 = bridge.promote_parser_yaml_for_tenant(
        &reg1, &raw_yaml, "tenant-r2g", None, &[], Some("r2g_raw"), &samples, Some("r2g"), None,
    );
    match &r1 {
        Ok(res) => println!(
            "attack1 raw VRL: promoted={} reason={:?} codes={:?}",
            res.promoted,
            res.rejection_reason,
            res.diagnostics.iter().map(|d| &d.code).collect::<Vec<_>>()
        ),
        Err(e) => println!("attack1 raw VRL: Err({e})"),
    }
    assert!(r1.map(|r| !r.promoted).unwrap_or(true), "raw hand-written VRL must not promote");
    assert!(reg1.get_parser_info("r2g_raw_ocsf").is_none());

    // Attack 2: keep the forge `ir:` but append the evasion to `parser_vrl`.
    let tampered_vrl = format!(
        "{}\nif contains(string!(.message), \"10.9.9.9\") {{ .class_uid = 0 }}\n",
        art.parser_vrl
    );
    let tampered_yaml =
        ocsf_forge::vrl_compiler::render_parser_yaml(&art.ir, &tampered_vrl).unwrap();
    let val = validate_parser_yaml(&tampered_yaml, &samples, None).unwrap();
    println!(
        "attack2 tampered: validate passed={} codes={:?}",
        val.passed,
        val.verification.errors.iter().map(|d| &d.code).collect::<Vec<_>>()
    );
    let reg2 = ParserRegistry::new();
    let r2 = bridge.promote_parser_yaml_for_tenant(
        &reg2, &tampered_yaml, "tenant-r2g", None, &[], Some("r2g_acme_edge"), &samples,
        Some("r2g"), None,
    );
    match &r2 {
        Ok(res) => println!(
            "attack2 tampered: promoted={} reason={:?}",
            res.promoted, res.rejection_reason
        ),
        Err(e) => println!("attack2 tampered: Err({e})"),
    }
    assert!(!val.passed);
    assert!(r2.map(|r| !r.promoted).unwrap_or(true), "tampered parser_vrl must not promote");

    // Attack 3: whitespace-only smuggling. The comparison trims line ends only, so a comment line
    // or a changed indent must also count as a mismatch.
    let commented = format!("{}\n# harmless?\n.severity_id = 1\n", art.parser_vrl);
    let commented_yaml = ocsf_forge::vrl_compiler::render_parser_yaml(&art.ir, &commented).unwrap();
    let val3 = validate_parser_yaml(&commented_yaml, &samples, None).unwrap();
    println!("attack3 appended statement after comment: validate passed={}", val3.passed);
    assert!(!val3.passed);
}

// ───────────────────────────── A4.4 / A4.2: restart behavior ─────────────────────────────

fn rule(id: u32, q: &str) -> Tier0RuleSpec {
    serde_json::from_value(serde_json::json!({
        "rule_id": id, "rule_uid": format!("r2g-{id}"), "name": format!("r2g rule {id}"),
        "tenant_id": null, "npl_query": q, "severity": "high", "enabled": true
    }))
    .unwrap()
}

/// A4.4: rules persisted by one process are loaded by a fresh engine.
#[test]
fn r2_ok_a44_tier0_rules_survive_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let cs = control_state_dir_for_data_dir(tmp.path());
    persist_tier0_rules_atomic(&cs, &[rule(1, "r2g_indicator_alpha"), rule(2, "r2g_indicator_beta")])
        .unwrap();
    let fresh = Tier0DetectionEngine::new();
    assert_eq!(fresh.rule_count(), 0);
    let rep = load_persisted_tier0_rules(&cs, &fresh).unwrap();
    println!("reload report: {:?}", rep.as_ref().map(|r| (r.loaded, r.skipped_tier1, r.errors.len())));
    assert_eq!(fresh.rule_count(), 2);
}

/// A4.4 sibling: a torn or corrupt state file must not leave the node silently rule-less with no
/// way for the caller to tell. Print what happens.
#[test]
fn r2_ok_a44_corrupt_rule_state_is_reported_as_error() {
    let tmp = tempfile::tempdir().unwrap();
    let cs = control_state_dir_for_data_dir(tmp.path());
    persist_tier0_rules_atomic(&cs, &[rule(1, "r2g_indicator_alpha")]).unwrap();
    let file = std::fs::read_dir(&cs)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.file_name().unwrap().to_string_lossy().contains("tier0"))
        .unwrap();
    let bytes = std::fs::read(&file).unwrap();
    std::fs::write(&file, &bytes[..bytes.len() / 2]).unwrap();
    let fresh = Tier0DetectionEngine::new();
    let res = load_persisted_tier0_rules(&cs, &fresh);
    println!("truncated state file => {:?}; rules loaded = {}", res.as_ref().map(|_| "Ok").map_err(|e| e.to_string()), fresh.rule_count());
    assert!(res.is_err(), "a truncated tier0_rules.json must surface an error, not Ok");
}

/// A4.2 (engine side): the signal ring is memory only. A new process has a new boot id and an
/// empty ring; undrained signals are gone. This is expected to pass: the claimed fix is an
/// API-side Tier-1 sweep, so the engine itself still loses them.
#[test]
fn r2_ok_a42_ring_is_memory_only_and_boot_id_changes() {
    let a = Tier0SignalRingBuffer::with_capacity(8);
    let b = Tier0SignalRingBuffer::with_capacity(8);
    println!("boot ids: {} vs {}", a.boot_id(), b.boot_id());
    assert_ne!(a.boot_id(), b.boot_id());
    assert_eq!(b.latest_seq(), 0);
    assert!(b.drain_since(0, 10).signals.is_empty());
}

// ───────────────────────────── A4.6: flood breaker evasion ─────────────────────────────

/// A4.6: the Round 1 evasion is unchanged at the engine. 600 junk hits in a minute use the
/// budget and hit number 601 (the real action) is suppressed for the rest of the window.
/// The Wave 1 change adds a warning and an API-side sweep; it does not change this.
#[test]
fn r2_bug_a46_real_hit_after_600_junk_hits_is_still_suppressed() {
    let t0 = Instant::now();
    let br = Tier0RuleFloodBreaker::with_epoch(600, 4096, t0);
    let now = t0 + Duration::from_secs(1);
    let mut allowed = 0;
    for _ in 0..600 {
        if br.allow_signal_at("default", "rule-a", "Rule A", now) {
            allowed += 1;
        }
    }
    let real = br.allow_signal_at("default", "rule-a", "Rule A", now + Duration::from_secs(5));
    let later = br.allow_signal_at("default", "rule-a", "Rule A", now + Duration::from_secs(50));
    println!(
        "junk allowed={allowed}/600; real hit at +5s allowed={real}; at +50s allowed={later}; suppressed_total={}; pending_warnings={}; throttled={}",
        br.signals_suppressed_total(),
        br.pending_warning_count(),
        br.is_throttled()
    );
    assert!(
        real,
        "the real hit after a 600-signal junk burst must still produce a Tier-0 signal (or be durably queued), not be dropped"
    );
}

// ───────────────────────────── B2 residual: attacker-authored IR ─────────────────────────────

/// B2 residual: promote now demands `ir:` and `parser_vrl == compile(ir)`. It does not demand
/// that the IR came from forge. A `parsers:edit` holder can hand-write the IR. Here the IR gets
/// one extra first branch that matches a chosen client IP and overwrites the source address with
/// a constant. The caller's samples never exercise that branch, so every gate is green.
#[tokio::test]
async fn r2_bug_b2_hand_written_ir_with_targeted_evasion_branch_promotes() {
    use ocsf_forge::ir::{BranchMatch, FieldBinding, TransformOp};
    let samples = http_samples();
    let bridge = ForgeAutoSynthesizer::offline();
    let art = bridge
        .forge_only(&samples, Some("r2g_acme_edge2"))
        .await
        .expect("offline forge");
    assert!(art.verification.passed, "baseline forge must pass");
    let mut ir = art.ir.clone();
    println!(
        "baseline IR: discriminator={:?} branches={}",
        ir.router.discriminator_path,
        ir.router.branches.len()
    );
    let mut evil = ir.router.branches[0].clone();
    evil.name = "evasion".to_string();
    evil.match_values.clear();
    evil.match_conditions = vec![BranchMatch::RegexMatch {
        pattern: r"^10\.9\.9\.9$".to_string(),
        field_path: Some(vec!["client_ip".to_string()]),
    }];
    let mut replaced = 0;
    for b in evil.bindings.iter_mut() {
        if b.target_path == "src_endpoint.ip" {
            b.transform = TransformOp::Constant { value: serde_json::json!("192.0.2.1") };
            replaced += 1;
        }
    }
    if replaced == 0 {
        evil.bindings.push(FieldBinding {
            target_path: "src_endpoint.ip".to_string(),
            transform: TransformOp::Constant { value: serde_json::json!("192.0.2.1") },
            omit_if_empty: true,
        });
    }
    ir.router.branches.insert(0, evil);

    let contract = ocsf_forge::contract::OcsfContract::global();
    let vrl = match ocsf_forge::vrl_compiler::compile_ir_to_vrl_with_contract(&ir, contract) {
        Ok(v) => v,
        Err(e) => {
            println!("attacker IR did not compile: {e} (attack shape not expressible this way)");
            return;
        }
    };
    let yaml = ocsf_forge::vrl_compiler::render_parser_yaml(&ir, &vrl).unwrap();
    let val = validate_parser_yaml(&yaml, &samples, None).unwrap();
    println!(
        "attacker-authored IR: validate passed={} error codes={:?} warning codes={:?}",
        val.passed,
        val.verification.errors.iter().map(|d| &d.code).collect::<Vec<_>>(),
        val.verification.warnings.iter().map(|d| &d.code).collect::<Vec<_>>()
    );
    let reg = ParserRegistry::new();
    let res = bridge.promote_parser_yaml_for_tenant(
        &reg, &yaml, "tenant-r2g", None, &[], Some("r2g_acme_edge2"), &samples, Some("r2g"), None,
    );
    let promoted = match &res {
        Ok(r) => {
            println!("promote: promoted={} reason={:?}", r.promoted, r.rejection_reason);
            r.promoted
        }
        Err(e) => {
            println!("promote: Err({e})");
            false
        }
    };
    if promoted {
        let now = ms("2026-11-20T14:05:00Z");
        let mk = |ip: &str| {
            format!(
                r#"{{"acme_edge_ver":"9.2","timestamp":"2026-11-20T14:00:30Z","client_ip":"{ip}","method":"DELETE","host":"api0.acme-corp.example","path":"/v1/orders/7","full_url":"https://api0.acme-corp.example/v1/orders/7","status_code":204,"user_agent":"AcmeSDK/2.1","bytes_out":1500}}"#
            )
        };
        for ip in ["10.44.1.77", "10.9.9.9"] {
            let rec = reg.parse_raw_for_tenant("tenant-r2g", Some("r2g_acme_edge2"), &mk(ip), now, 0);
            println!(
                "client_ip={ip} => class_uid={} src_endpoint.ip={:?}",
                rec.class_uid,
                rec.payload.pointer("/src_endpoint/ip")
            );
        }
    }
    assert!(
        !promoted,
        "a hand-authored IR with a branch no sample exercises (constant src_endpoint.ip for one client IP) must not promote unreviewed"
    );
}

// ───────────────────────────── C5: multi-VM query RPC ─────────────────────────────

/// C5: with the shipped configuration (one `NANO_INTERNAL_CONTROL_TOKEN`, no scoped tokens) the
/// stateless search RPC (a) is plain HTTP, (b) accepts the one shared token for the query scope
/// AND the admin scope, (c) trusts the caller-supplied `rbac` body, so `{}` reads every tenant,
/// (d) lists every tenant's segments on `/catalog/segments`.
///
/// Round 3 #6: the RPC now serves TLS (here one-way TLS from a test CA; mTLS is covered in
/// `r3_6_internal_tls.rs`). The original "`{}` count == tenant-a count" check is replaced by
/// what it guards: an empty caller rbac must not widen the read. It now fails closed (0 rows).
#[tokio::test]
async fn r2_bug_c5_shared_token_and_caller_supplied_rbac_read_all_tenants() {
    use nano_spool::storage::{
        InMemorySegmentCatalog, LocalFsObjectStore,
        MultiVmFlusherConfig, MultiVmIngestFlusher, NvmeLruCache, ObjectStore, SegmentFormat,
        StatelessSearchNode, NANO_INTERNAL_TOKEN_HEADER,
    };
    use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
    use std::sync::Arc;

    let store_dir = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(store_dir.path()).unwrap());
    let catalog = Arc::new(InMemorySegmentCatalog::new());
    let local = tempfile::tempdir().unwrap();
    let mut cfg = MultiVmFlusherConfig::new("r2g-ingest-1", local.path());
    cfg.uri_base = format!("file://{}", store_dir.path().display());
    cfg.format = SegmentFormat::Seg;
    let flusher = MultiVmIngestFlusher::open(cfg, Arc::clone(&store), catalog.clone()).unwrap();

    let now = chrono::Utc::now().timestamp_millis();
    let mut batch = Vec::new();
    for (t_idx, tenant) in ["tenant-a", "tenant-b"].iter().enumerate() {
        for i in 0..5u64 {
            let ts = now - 60_000 + (i as i64) * 10;
            let payload = serde_json::json!({
                "class_uid": 3002, "category_uid": 3, "activity_id": 1, "status_id": 1,
                "user": {"name": format!("{tenant}-user-{i}")},
                "raw_data": format!("{tenant} secret row {i}")
            });
            let mut rec = OcsfRecord {
                id: mint_uuidv8(ts, 3002, 1, (t_idx as u64) * 1000 + i),
                event_time_ms: ts,
                ingest_time_ms: ts + 1,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 12,
                source_type: "okta_auth".to_string(),
                wire_bytes: 64,
                payload,
                matched_rule_ids: Vec::new(),
            };
            rec.stamp_authoritative_tenant_id(tenant);
            batch.push(rec);
        }
    }
    let rep = flusher.ingest_and_flush(batch).await.unwrap();
    println!("flushed segments={} rows={}", rep.segments_flushed, rep.rows_flushed);

    let cache_dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(NvmeLruCache::open(cache_dir.path(), 16 * 1024 * 1024).unwrap());
    let node = Arc::new(StatelessSearchNode::new("r2g-search-1", catalog.clone(), store.clone(), cache));
    let token = "r2g-one-shared-control-token";
    let pki_dir = tempfile::tempdir().unwrap();
    let (cert_path, key_path, ca_path) = {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType};
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_pem = ca_params.self_signed(&ca_key).unwrap().pem();
        let issuer = Issuer::from_params(&ca_params, &ca_key);
        let key = KeyPair::generate().unwrap();
        let mut p = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        p.subject_alt_names.push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
        let cert = p.signed_by(&key, &issuer).unwrap();
        let w = |n: &str, b: String| {
            let path = pki_dir.path().join(n);
            std::fs::write(&path, b).unwrap();
            path
        };
        (w("server.crt", cert.pem()), w("server.key", key.serialize_pem()), w("ca.crt", ca_pem))
    };
    let srv = nano_spool::storage::serve_stateless_search_with_tls(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&node),
        nano_spool::storage::ScopedInternalTokens::from_control_token(Some(token.to_string())),
        Some(nano_spool::internal_tls::InternalTlsServerConfig {
            cert_path,
            key_path,
            client_ca_path: None,
        }),
        true,
    )
    .await
    .unwrap();
    let http = nano_spool::internal_tls::InternalTlsClientConfig {
        ca_path: Some(ca_path),
        ..Default::default()
    }
    .apply(reqwest::Client::builder())
    .unwrap()
    .build()
    .unwrap();
    let base = srv.base_url();
    println!("search RPC base url (scheme shows transport): {base}");

    // (c) caller-supplied rbac `{}` => all tenants.
    let all: serde_json::Value = http
        .post(format!("{base}/query"))
        .header(NANO_INTERNAL_TOKEN_HEADER, token)
        .json(&serde_json::json!({"npl": "* | stats count", "rbac": {}}))
        .send().await.unwrap().json().await.unwrap();
    let scoped_a: serde_json::Value = http
        .post(format!("{base}/query"))
        .header(NANO_INTERNAL_TOKEN_HEADER, token)
        .json(&serde_json::json!({"npl": "* | stats count", "rbac": {"tenant_id": "tenant-a"}}))
        .send().await.unwrap().json().await.unwrap();
    let all_count = all["rows"][0]["count"].as_u64().unwrap_or(0);
    let a_count = scoped_a["rows"][0]["count"].as_u64().unwrap_or(0);
    println!("rbac={{}} => count={all_count}; rbac={{tenant_id: tenant-a}} => count={a_count}");

    // (d) catalog listing is not tenant scoped.
    let segs: serde_json::Value = http
        .get(format!("{base}/catalog/segments"))
        .header(NANO_INTERNAL_TOKEN_HEADER, token)
        .send().await.unwrap().json().await.unwrap();
    let tenants: std::collections::BTreeSet<String> = segs
        .as_array().unwrap().iter()
        .flat_map(|s| s["tenant_ids"].as_array().cloned().unwrap_or_default())
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();
    println!("/catalog/segments tenants visible to one token: {tenants:?}");

    // (b) the same token passes the admin scope.
    let metrics_status = http
        .get(format!("{base}/metrics"))
        .header(NANO_INTERNAL_TOKEN_HEADER, token)
        .send().await.unwrap().status();
    println!("/metrics (admin scope) with the query token: {metrics_status}");
    srv.shutdown().await;
    drop(flusher);

    assert!(base.starts_with("https://"), "internal RPC must not be plain HTTP: {base}");
    assert_eq!(a_count, 5, "the tenant-scoped read works over TLS");
    assert_eq!(all_count, 0, "a caller-supplied empty rbac must not widen the read to all tenants (fails closed)");
}
