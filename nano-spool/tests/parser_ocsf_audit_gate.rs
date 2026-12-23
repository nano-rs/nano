// SPDX-License-Identifier: AGPL-3.0-or-later

//! Permanent CI regression gate for all 64 bundled OCSF 1.10.0 VRL parsers,
//! structural fingerprinting, registry disambiguation/timezone/epoch normalization,
//! `PROVENANCE_PROMOTIONS` alignment, and unmapped-key collision linting.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, OnceLock};

use chrono::{DateTime, Datelike, Duration, TimeZone, Utc};
use nano_spool::ingest::{
    classify_raw, repair_rfc3164_year_rollover, resolve_default_parsers_dir, ParserRegistry,
    DEFAULT_PARSERS_DIR,
};
use nano_spool::query::compat::CompatAdapter;
use nano_spool::types::OcsfVersion;
use serde_json::{json, Value};

fn shared_registry() -> &'static Arc<ParserRegistry> {
    static REG: OnceLock<Arc<ParserRegistry>> = OnceLock::new();
    REG.get_or_init(|| {
        let (reg, report) = ParserRegistry::load_from_dir(DEFAULT_PARSERS_DIR)
            .expect("load all bundled OCSF parsers");
        assert!(
            report.failures.is_empty(),
            "bundled OCSF parsers failed to compile: {:?}",
            report.failures
        );
        assert_eq!(
            report.compiled_ok, 64,
            "expected all 64 bundled OCSF parsers to compile cleanly"
        );
        Arc::new(reg)
    })
}

fn ts_ms(rfc3339: &str) -> i64 {
    DateTime::parse_from_rfc3339(rfc3339)
        .expect("valid RFC3339")
        .timestamp_millis()
}

fn lookup_dot_path<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = root;
    for seg in path.split('.') {
        cur = match cur {
            Value::Object(map) => map.get(seg)?,
            Value::Array(arr) => {
                let idx: usize = seg.parse().ok()?;
                arr.get(idx)?
            }
            _ => return None,
        };
    }
    Some(cur)
}

fn json_matches_yaml_expect(actual: &Value, expected: &serde_yaml::Value) -> bool {
    match (actual, expected) {
        (Value::Null, serde_yaml::Value::Null) => true,
        (Value::Bool(a), serde_yaml::Value::Bool(b)) => a == b,
        (Value::Number(a), serde_yaml::Value::Number(b)) => {
            if let (Some(ai), Some(bi)) = (a.as_i64(), b.as_i64()) {
                ai == bi
            } else if let (Some(au), Some(bu)) = (a.as_u64(), b.as_u64()) {
                au == bu
            } else if let (Some(af), Some(bf)) = (a.as_f64(), b.as_f64()) {
                (af - bf).abs() < 1e-6
            } else {
                false
            }
        }
        (Value::String(a), serde_yaml::Value::String(b)) => a == b,
        (Value::Array(a), serde_yaml::Value::Sequence(b)) => {
            a.len() == b.len()
                && a.iter()
                    .zip(b.iter())
                    .all(|(x, y)| json_matches_yaml_expect(x, y))
        }
        (Value::Object(a), serde_yaml::Value::Mapping(b)) => b.iter().all(|(k, v)| {
            k.as_str()
                .and_then(|ks| a.get(ks))
                .is_some_and(|av| json_matches_yaml_expect(av, v))
        }),
        _ => false,
    }
}

fn is_intentional_malformed_sample(raw: &str) -> bool {
    let t = raw.trim();
    t.len() < 16
        || t.eq_ignore_ascii_case("not json")
        || t.eq_ignore_ascii_case("not json at all")
        || t.contains("not valid json")
        || t.contains("this is not an nginx log")
        || t.contains("this line has no PRI header")
        || t.starts_with("{\"unterminated\"")
        || t.starts_with("<broken")
        || t.starts_with("garbage")
        || t.starts_with("unparseable")
}

/// Compile and execute EVERY golden sample across all 64 bundled OCSF parsers, verifying:
/// 1. 64/64 compile with 0 errors.
/// 2. Every `expect:` assertion passes.
/// 3. Every event stamps `metadata.version == "1.10.0"`.
/// 4. Every non-malformed sample produces a sane epoch timestamp (> 2000-01-01), preventing
///    catastrophic 1970-01-01 unit-scaling regressions like Cloudflare unix-sec / 1e6.
#[test]
fn all_64_bundled_parsers_compile_golden_samples_and_valid_timestamps() {
    let reg = shared_registry();
    let parsers_dir = resolve_default_parsers_dir();
    let ingest_now_ms = Utc
        .with_ymd_and_hms(2026, 8, 18, 15, 0, 0)
        .unwrap()
        .timestamp_millis();
    let min_valid_ts_ms = Utc
        .with_ymd_and_hms(2000, 1, 1, 0, 0, 0)
        .unwrap()
        .timestamp_millis();

    let mut parser_dirs: Vec<String> = std::fs::read_dir(&parsers_dir)
        .expect("read parsers dir")
        .filter_map(|e| e.ok())
        .filter(|e| e.path().join("parser.yaml").is_file())
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    parser_dirs.sort();
    assert_eq!(parser_dirs.len(), 64, "expected 64 parser directories");

    let mut total_samples = 0usize;
    let mut expect_failures: Vec<String> = Vec::new();
    let mut ts_failures: Vec<String> = Vec::new();
    let mut version_failures: Vec<String> = Vec::new();

    for dir_name in &parser_dirs {
        let yaml_path = parsers_dir.join(dir_name).join("parser.yaml");
        let content = std::fs::read_to_string(&yaml_path)
            .unwrap_or_else(|e| panic!("read {}: {e}", yaml_path.display()));
        let doc: serde_yaml::Value = serde_yaml::from_str(&content)
            .unwrap_or_else(|e| panic!("yaml parse {}: {e}", yaml_path.display()));
        let parser_name = doc
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or(dir_name.as_str());
        let samples = doc
            .get("samples")
            .and_then(|v| v.as_sequence())
            .cloned()
            .unwrap_or_default();
        assert!(
            !samples.is_empty(),
            "parser {dir_name} must declare at least 1 golden sample"
        );

        for (idx, sample) in samples.iter().enumerate() {
            let Some(raw) = sample.get("raw").and_then(|v| v.as_str()) else {
                continue;
            };
            total_samples += 1;
            let rec = reg.parse_raw(Some(parser_name), raw, ingest_now_ms, 0);

            if rec.payload.pointer("/metadata/version").and_then(|v| v.as_str()) != Some("1.10.0") {
                version_failures.push(format!(
                    "{dir_name}[{idx}]: metadata.version={:?}",
                    rec.payload.pointer("/metadata/version")
                ));
            }

            if !is_intentional_malformed_sample(raw) && rec.class_uid != 0 {
                if rec.event_time_ms < min_valid_ts_ms {
                    ts_failures.push(format!(
                        "{dir_name}[{idx}] (class={}): event_time_ms={} (< 2000-01-01)",
                        rec.class_uid, rec.event_time_ms
                    ));
                }
            }

            if let Some(expect_map) = sample.get("expect").and_then(|v| v.as_mapping()) {
                for (k, expected_val) in expect_map {
                    let Some(path) = k.as_str() else {
                        continue;
                    };
                    match lookup_dot_path(&rec.payload, path) {
                        Some(actual) if json_matches_yaml_expect(actual, expected_val) => {}
                        actual => {
                            expect_failures.push(format!(
                                "{dir_name}[{idx}] expect `{path}` == {:?}, got {:?}",
                                expected_val, actual
                            ));
                        }
                    }
                }
            }
        }
    }

    assert!(
        total_samples >= 450,
        "expected >= 450 golden samples across 64 parsers, ran {total_samples}"
    );
    assert!(
        version_failures.is_empty(),
        "OCSF 1.10.0 version stamp failures:\n{}",
        version_failures.join("\n")
    );
    assert!(
        ts_failures.is_empty(),
        "Invalid / 1970-era timestamps across bundled parsers:\n{}",
        ts_failures.join("\n")
    );
    assert!(
        expect_failures.is_empty(),
        "Golden sample `expect:` assertion failures:\n{}",
        expect_failures.join("\n")
    );
}

/// Lint every `unmapped.<key>` emitted by all 64 bundled parsers against
/// `CompatAdapter::is_bare_unmapped_fallback_eligible(key)` (which is parity-tested against
/// `OcsfProfile::bare_unmapped_collides`).
///
/// Any colliding key cannot be searched bare (without the `unmapped.` prefix) because it is
/// shadowed by a promoted OCSF column or alias. This ratchet freezes the exact pre-existing
/// baseline and FAILS CI if any parser introduces a NEW colliding `unmapped.*` key.
#[test]
fn bundled_parsers_unmapped_collision_lint_ratchet() {
    let reg = shared_registry();
    let parsers_dir = resolve_default_parsers_dir();
    let ingest_now_ms = Utc
        .with_ymd_and_hms(2026, 8, 18, 15, 0, 0)
        .unwrap()
        .timestamp_millis();

    let mut observed_collisions: BTreeSet<(String, String)> = BTreeSet::new();
    let mut parser_dirs: Vec<String> = std::fs::read_dir(&parsers_dir)
        .expect("read parsers dir")
        .filter_map(|e| e.ok())
        .filter(|e| e.path().join("parser.yaml").is_file())
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    parser_dirs.sort();

    for dir_name in &parser_dirs {
        let yaml_path = parsers_dir.join(dir_name).join("parser.yaml");
        let content = std::fs::read_to_string(&yaml_path).expect("read parser.yaml");
        let doc: serde_yaml::Value = serde_yaml::from_str(&content).expect("parse parser.yaml");
        let parser_name = doc
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or(dir_name.as_str());
        let samples = doc
            .get("samples")
            .and_then(|v| v.as_sequence())
            .cloned()
            .unwrap_or_default();

        for sample in &samples {
            let Some(raw) = sample.get("raw").and_then(|v| v.as_str()) else {
                continue;
            };
            let rec = reg.parse_raw(Some(parser_name), raw, ingest_now_ms, 0);
            if let Some(unm) = rec.payload.get("unmapped").and_then(|v| v.as_object()) {
                for key in unm.keys() {
                    // Skip synthetic clock-skew metadata injected by registry.rs for aged samples.
                    if matches!(key.as_str(), "_clock_skew" | "_original_time") {
                        continue;
                    }
                    if !CompatAdapter::is_bare_unmapped_fallback_eligible(key) {
                        observed_collisions.insert((dir_name.clone(), key.clone()));
                    }
                }
            }
        }
    }

    // Verify specific Workstream 4 collision eliminations:
    assert!(
        !observed_collisions.contains(&("cyberark".to_string(), "risk_score".to_string())),
        "cyberark must emit numeric root `risk_score`, not colliding `unmapped.risk_score`"
    );

    // Pre-existing baseline across the 64 bundled parsers (frozen so zero NEW colliding
    // `unmapped.*` keys can ever be introduced without explicit review).
    let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (p, k) in &observed_collisions {
        grouped.entry(p.clone()).or_default().push(k.clone());
    }
    eprintln!(
        "[unmapped-collision-lint] observed {} colliding (parser, unmapped_key) pairs across {} parsers: {:?}",
        observed_collisions.len(),
        grouped.len(),
        grouped
    );

    // Freeze baseline allowlist (populated and tightened to exact measured set).
    let baseline: BTreeSet<(&str, &str)> = BASELINE_COLLIDING_UNMAPPED_KEYS
        .iter()
        .copied()
        .collect();
    let new_collisions: Vec<String> = observed_collisions
        .iter()
        .filter(|(p, k)| !baseline.contains(&(p.as_str(), k.as_str())))
        .map(|(p, k)| format!("{p}: unmapped.{k}"))
        .collect();
    assert!(
        new_collisions.is_empty(),
        "NEW colliding `unmapped.*` keys detected (rename or promote to OCSF):\n{}",
        new_collisions.join("\n")
    );
}

/// Pre-existing colliding `unmapped.*` keys across the 64 bundled parsers (excluding synthetic
/// registry-injected `_clock_skew` / `_original_time`).
/// Do NOT add new entries here; fix the parser to use a non-colliding key or an OCSF attribute.
const BASELINE_COLLIDING_UNMAPPED_KEYS: &[(&str, &str)] = &[
    ("aws_guardduty", "protocol"),
    ("azure_firewall", "policy"),
    ("azure_firewall", "resource_id"),
    ("carbon_black", "remediation"),
    ("cyberark", "application"),
    ("defender_edr", "category"),
    ("defender_edr", "protocol"),
    ("f5_waf", "session_id"),
    ("fortinet", "cve"),
    ("fortinet", "session_id"),
    ("fortinet", "tunnel_type"),
    ("gcp_audit", "change_type"),
    ("google_workspace", "application"),
    ("json_generic", "@timestamp"),
    ("json_generic", "action"),
    ("json_generic", "attempt"),
    ("json_generic", "dest_ip"),
    ("json_generic", "dest_port"),
    ("json_generic", "hostname"),
    ("json_generic", "http_method"),
    ("json_generic", "message"),
    ("json_generic", "method"),
    ("json_generic", "pid"),
    ("json_generic", "process_name"),
    ("json_generic", "protocol"),
    ("json_generic", "referer"),
    ("json_generic", "response_code"),
    ("json_generic", "service"),
    ("json_generic", "severity"),
    ("json_generic", "src_ip"),
    ("json_generic", "src_port"),
    ("json_generic", "status_code"),
    ("json_generic", "time"),
    ("json_generic", "timestamp"),
    ("json_generic", "trace"),
    ("json_generic", "uri"),
    ("json_generic", "url"),
    ("json_generic", "user"),
    ("json_generic", "user_agent"),
    ("json_generic", "username"),
    ("juniper_srx", "session_id"),
    ("limacharlie", "cloud_region"),
    ("limacharlie", "cloud_service"),
    ("limacharlie", "logon_type"),
    ("limacharlie", "session_id"),
    ("limacharlie", "target_user"),
    ("linux_auditd", "pid"),
    ("linux_auditd", "session_id"),
    ("linux_journald", "hostname"),
    ("microsoft_365", "user_type"),
    ("nano-platform-api", "service_name"),
    ("nano_operational", "service_name"),
    ("nano_operational", "trace_id"),
    ("netskope", "action"),
    ("netskope", "activity"),
    ("netskope", "device"),
    ("nginx", "pid"),
    ("onepassword", "app_name"),
    ("palo_alto", "session_id"),
    ("proofpoint", "classification"),
    ("qualys", "evidence"),
    ("qualys", "protocol"),
    ("rapid7_insightvm", "protocol"),
    ("rapid7_insightvm", "service"),
    ("rapid7_insightvm", "status"),
    ("sentinelone", "classification"),
    ("sophos", "app_name"),
    ("sophos", "classification"),
    ("sophos", "dst_ip"),
    ("sophos", "log_type"),
    ("sophos", "priority"),
    ("sophos", "src_ip"),
    ("sophos", "url"),
    ("suricata", "file_name"),
    ("syslog", "command_line"),
    ("syslog", "service_name"),
    ("sysmon_xml", "session"),
    ("sysmon_xml", "signature"),
    ("sysmon_xml", "target_user"),
    ("windows_event_text", "access_mask"),
    ("windows_event_text", "logon_process"),
    ("windows_sysmon", "signature"),
    ("zeek", "file_name"),
    ("zscaler_zia", "category"),
];

/// Exhaustive regression tests covering every Workstream 4 OCSF parser fix, fingerprinter
/// enhancement, registry timezone/epoch/disambiguation fix, and `PROVENANCE_PROMOTIONS` alignment.
#[test]
fn workstream4_all_ocsf_parser_fixes_regression_gate() {
    let reg = shared_registry();
    let ingest_now = ts_ms("2026-08-18T15:00:00Z");

    // -------------------------------------------------------------------------
    // 1. Cloudflare: HTTP EdgeStartTimestamp (unix sec/ms/us/ns/RFC3339) + DNS Timestamp
    // -------------------------------------------------------------------------
    {
        // HTTP unix seconds (previously divided by 1e6 -> 1970-01-01!)
        let cf_http_sec = json!({
            "EdgeStartTimestamp": 1787048760i64,
            "ClientIP": "198.51.100.10",
            "ClientRequestHost": "app.example.com",
            "ClientRequestMethod": "GET",
            "ClientRequestURI": "/api/health",
            "EdgeResponseStatus": 200,
            "RayID": "cf-sec-01"
        })
        .to_string();
        let rec = reg.parse_raw(Some("cloudflare"), &cf_http_sec, ingest_now, 0);
        assert_eq!(rec.class_uid, 4002);
        assert_eq!(rec.event_time_ms, 1_787_048_760_000, "unix seconds must scale to ms");

        // HTTP unix nanoseconds
        let cf_http_ns = json!({
            "EdgeStartTimestamp": 1_787_048_760_123_000_000i64,
            "ClientIP": "198.51.100.10",
            "ClientRequestHost": "app.example.com",
            "ClientRequestMethod": "POST",
            "ClientRequestURI": "/api/login",
            "EdgeResponseStatus": 200,
            "RayID": "cf-ns-01"
        })
        .to_string();
        let rec_ns = reg.parse_raw(Some("cloudflare"), &cf_http_ns, ingest_now, 0);
        assert_eq!(rec_ns.event_time_ms, 1_787_048_760_123);

        // HTTP unix milliseconds
        let cf_http_ms = json!({
            "EdgeStartTimestamp": 1_787_048_760_555i64,
            "ClientIP": "198.51.100.10",
            "ClientRequestHost": "app.example.com",
            "ClientRequestMethod": "GET",
            "ClientRequestURI": "/ms",
            "EdgeResponseStatus": 200,
            "RayID": "cf-ms-01"
        })
        .to_string();
        let rec_ms = reg.parse_raw(Some("cloudflare"), &cf_http_ms, ingest_now, 0);
        assert_eq!(rec_ms.event_time_ms, 1_787_048_760_555);

        // HTTP RFC3339
        let cf_http_rfc = json!({
            "EdgeStartTimestamp": "2026-08-18T10:26:00Z",
            "ClientIP": "198.51.100.10",
            "ClientRequestHost": "app.example.com",
            "ClientRequestMethod": "GET",
            "ClientRequestURI": "/rfc",
            "EdgeResponseStatus": 200,
            "RayID": "cf-rfc-01"
        })
        .to_string();
        let rec_rfc = reg.parse_raw(Some("cloudflare"), &cf_http_rfc, ingest_now, 0);
        assert_eq!(rec_rfc.event_time_ms, ts_ms("2026-08-18T10:26:00Z"));

        // DNS integer unixnano & RFC3339
        let cf_dns_ns = json!({
            "Timestamp": 1_787_048_760_000_000_000i64,
            "QueryName": "c2.example.org",
            "QueryType": 1,
            "ResponseCode": 0,
            "SourceIP": "198.51.100.20"
        })
        .to_string();
        let rec_dns = reg.parse_raw(Some("cloudflare"), &cf_dns_ns, ingest_now, 0);
        assert_eq!(rec_dns.class_uid, 4003);
        assert_eq!(rec_dns.event_time_ms, 1_787_048_760_000);

        let cf_dns_rfc = json!({
            "Timestamp": "2026-08-18T10:26:00Z",
            "QueryName": "c2.example.org",
            "QueryType": 1,
            "ResponseCode": 0,
            "SourceIP": "198.51.100.20"
        })
        .to_string();
        let rec_dns_rfc = reg.parse_raw(Some("cloudflare"), &cf_dns_rfc, ingest_now, 0);
        assert_eq!(rec_dns_rfc.class_uid, 4003);
        assert_eq!(rec_dns_rfc.event_time_ms, ts_ms("2026-08-18T10:26:00Z"));

        // BotScore -> risk_score truthfulness: absent/null/0/empty must NEVER fabricate risk_score=100;
        // only computed Cloudflare BotScore 1..=99 sets risk_score = 100 - BotScore, while raw
        // 0..=99 is preserved in unmapped.bot_score.
        assert!(
            rec.payload.get("risk_score").is_none(),
            "absent BotScore must not fabricate risk_score, got {:?}",
            rec.payload.get("risk_score")
        );
        assert!(
            rec.payload.pointer("/unmapped/bot_score").is_none(),
            "absent BotScore must not emit unmapped.bot_score"
        );
        for (bot_score, exp_risk, exp_unmapped) in [
            (json!(null), None, None),
            (json!(0), None, Some(0i64)),
            (json!(1), Some(99i64), Some(1i64)),
            (json!(34), Some(66i64), Some(34i64)),
            (json!(99), Some(1i64), Some(99i64)),
            (json!("34"), Some(66i64), Some(34i64)),
            (json!("0"), None, Some(0i64)),
            (json!(""), None, None),
            (json!(100), None, None),
        ] {
            let ev = json!({
                "EdgeStartTimestamp": 1787048760i64,
                "ClientIP": "203.0.113.88",
                "ClientRequestHost": "shop.example.com",
                "ClientRequestMethod": "GET",
                "ClientRequestURI": "/bot-check",
                "EdgeResponseStatus": 200,
                "RayID": "cf-bot-01",
                "BotScore": bot_score,
            })
            .to_string();
            let parsed = reg.parse_raw(Some("cloudflare"), &ev, ingest_now, 0);
            assert_eq!(parsed.class_uid, 4002);
            assert_eq!(
                parsed.payload.get("risk_score").and_then(Value::as_i64),
                exp_risk,
                "unexpected risk_score for BotScore={bot_score}"
            );
            assert_eq!(
                parsed.payload.pointer("/unmapped/bot_score").and_then(Value::as_i64),
                exp_unmapped,
                "unexpected unmapped.bot_score for BotScore={bot_score}"
            );
        }
    }

    // -------------------------------------------------------------------------
    // 2. windows_event_xml: syslog-wrapped XML, EID 4657 scalar reg_value.data,
    //    EID 4768/4769/4776 failure status + ticket_encryption_type, EID 4688 parent_process
    // -------------------------------------------------------------------------
    {
        // Syslog-wrapped XML disambiguation + parse (no source_hint!)
        let syslog_xml = r#"<14>Aug 18 12:00:00 DC01.corp.local MSWinEventLog <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4688</EventID><Level>0</Level><TimeCreated SystemTime='2026-08-18T12:00:00.000Z'/><EventRecordID>5512</EventRecordID><Channel>Security</Channel><Computer>DC01.corp.local</Computer></System><EventData><Data Name='SubjectUserName'>alice</Data><Data Name='SubjectDomainName'>CORP</Data><Data Name='NewProcessId'>0x1a2c</Data><Data Name='NewProcessName'>C:\Windows\System32\whoami.exe</Data><Data Name='ProcessId'>0x0800</Data><Data Name='ParentProcessName'>C:\Windows\System32\cmd.exe</Data><Data Name='CommandLine'>whoami /all</Data></EventData></Event>"#;
        let rec = reg.parse_raw(None, syslog_xml, ingest_now, 0);
        assert_eq!(rec.source_type, "windows_event");
        assert_eq!(rec.class_uid, 1007);
        assert_eq!(rec.payload.pointer("/process/pid").and_then(Value::as_i64), Some(0x1a2c));
        assert_eq!(
            rec.payload.pointer("/process/parent_process/name").and_then(Value::as_str),
            Some("cmd.exe")
        );
        assert_eq!(
            rec.payload.pointer("/actor/process/name").and_then(Value::as_str),
            Some("cmd.exe")
        );

        // EID 4657: scalar string reg_value.data, key-only reg_value.path
        let xml_4657 = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4657</EventID><Level>0</Level><TimeCreated SystemTime='2026-08-18T12:01:00.000Z'/><EventRecordID>5513</EventRecordID><Channel>Security</Channel><Computer>WKS01.corp.local</Computer></System><EventData><Data Name='SubjectUserName'>bob</Data><Data Name='ObjectName'>\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run</Data><Data Name='ObjectValueName'>Updater</Data><Data Name='OperationType'>%%1905</Data><Data Name='NewValue'>C:\Temp\evil.exe</Data><Data Name='ProcessId'>0x400</Data><Data Name='ProcessName'>C:\Windows\System32\reg.exe</Data></EventData></Event>"#;
        let rec = reg.parse_raw(Some("windows_event_xml"), xml_4657, ingest_now, 0);
        assert_eq!(rec.class_uid, 201002);
        assert_eq!(
            rec.payload.pointer("/reg_value/data"),
            Some(&json!("C:\\Temp\\evil.exe")),
            "4657 reg_value.data must be scalar string, not wrapper object"
        );
        assert_eq!(
            rec.payload.pointer("/reg_value/path").and_then(Value::as_str),
            Some("\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run")
        );
        assert_eq!(
            rec.payload.pointer("/reg_value/name").and_then(Value::as_str),
            Some("Updater")
        );

        // EID 4769 failure (Status != 0x0) + ticket_encryption_type
        let xml_4769_fail = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4769</EventID><Level>0</Level><TimeCreated SystemTime='2026-08-18T12:02:00.000Z'/><EventRecordID>5514</EventRecordID><Channel>Security</Channel><Computer>DC01.corp.local</Computer></System><EventData><Data Name='TargetUserName'>jdoe@CORP.LOCAL</Data><Data Name='ServiceName'>MSSQLSvc/sql01.corp.local</Data><Data Name='TicketEncryptionType'>0x17</Data><Data Name='Status'>0x7</Data><Data Name='IpAddress'>::ffff:10.0.0.55</Data><Data Name='IpPort'>54122</Data></EventData></Event>"#;
        let rec = reg.parse_raw(Some("windows_event_xml"), xml_4769_fail, ingest_now, 0);
        assert_eq!(rec.class_uid, 3002);
        assert_eq!(rec.payload.pointer("/status_id").and_then(Value::as_i64), Some(2));
        assert_eq!(rec.payload.pointer("/status_code").and_then(Value::as_str), Some("0x7"));
        assert_eq!(
            rec.payload.pointer("/unmapped/ticket_encryption_type").and_then(Value::as_str),
            Some("0x17")
        );
        assert_eq!(
            rec.payload.pointer("/src_endpoint/ip").and_then(Value::as_str),
            Some("10.0.0.55")
        );

        // EID 4776 non-zero ErrorCode -> status_id=2
        let xml_4776_fail = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4776</EventID><Level>0</Level><TimeCreated SystemTime='2026-08-18T12:02:05.000Z'/><EventRecordID>5515</EventRecordID><Channel>Security</Channel><Computer>DC01.corp.local</Computer></System><EventData><Data Name='TargetUserName'>carol</Data><Data Name='Workstation'>WKS99</Data><Data Name='Status'>0xc000006a</Data></EventData></Event>"#;
        let rec_4776 = reg.parse_raw(Some("windows_event_xml"), xml_4776_fail, ingest_now, 0);
        assert_eq!(rec_4776.class_uid, 3002);
        assert_eq!(rec_4776.payload.pointer("/status_id").and_then(Value::as_i64), Some(2));
    }

    // -------------------------------------------------------------------------
    // 3. windows_event (JSON): int PIDs, ::ffff: strip, NXLog/Winlogbeat routing, EID parity
    // -------------------------------------------------------------------------
    {
        // NXLog JSON with EventID (auto-fingerprinted!) + integer PID
        let nxlog_4688 = json!({
            "EventID": 4688,
            "Hostname": "SRV-01.corp.local",
            "EventTime": "2026-08-18T12:03:00Z",
            "Channel": "Security",
            "EventData": {
                "SubjectUserName": "svc_deploy",
                "NewProcessName": "C:\\Windows\\System32\\powershell.exe",
                "ParentProcessName": "C:\\Windows\\System32\\services.exe",
                "NewProcessId": 4321,
                "ProcessId": 700,
                "CommandLine": "powershell.exe -enc AAAA"
            }
        })
        .to_string();
        assert_eq!(classify_raw(&nxlog_4688).expect("nxlog classified").source_type, "windows_event");
        let rec = reg.parse_raw(None, &nxlog_4688, ingest_now, 0);
        assert_eq!(rec.class_uid, 1007);
        assert_eq!(rec.payload.pointer("/process/pid").and_then(Value::as_i64), Some(4321));
        assert_eq!(rec.payload.pointer("/process/parent_process/pid").and_then(Value::as_i64), Some(700));
        assert_eq!(
            rec.payload.pointer("/process/parent_process/name").and_then(Value::as_str),
            Some("services.exe")
        );

        // Winlogbeat JSON (auto-fingerprinted!) with EID 4769 + ::ffff: IP + ticket_encryption_type
        let wlb_4769 = json!({
            "@timestamp": "2026-08-18T12:04:00.000Z",
            "host": { "name": "dc02.corp.local" },
            "winlog": {
                "event_id": 4769,
                "channel": "Security",
                "provider_name": "Microsoft-Windows-Security-Auditing",
                "event_data": {
                    "TargetUserName": "admin",
                    "ServiceName": "krbtgt",
                    "TicketEncryptionType": "0x17",
                    "Status": "0x18",
                    "IpAddress": "::ffff:192.168.10.22",
                    "IpPort": 51000
                }
            }
        })
        .to_string();
        assert_eq!(classify_raw(&wlb_4769).expect("wlb classified").source_type, "windows_event");
        let rec = reg.parse_raw(None, &wlb_4769, ingest_now, 0);
        assert_eq!(rec.class_uid, 3002);
        assert_eq!(rec.payload.pointer("/status_id").and_then(Value::as_i64), Some(2));
        assert_eq!(
            rec.payload.pointer("/src_endpoint/ip").and_then(Value::as_str),
            Some("192.168.10.22")
        );
        assert_eq!(
            rec.payload.pointer("/unmapped/ticket_encryption_type").and_then(Value::as_str),
            Some("0x17")
        );

        // EID parity checks on windows_event JSON
        let eid_expectations: &[(u64, u32, Value)] = &[
            (4720, 3007, json!({"TargetUserName": "newuser", "SubjectUserName": "admin"})),
            (4732, 3006, json!({"TargetUserName": "Administrators", "MemberName": "CN=Bob", "SubjectUserName": "admin"})),
            (4697, 201004, json!({"ServiceName": "EvilSvc", "ServiceFileName": "C:\\Temp\\svc.exe", "SubjectUserName": "admin"})),
            (7045, 201004, json!({"ServiceName": "PersistSvc", "ImagePath": "C:\\Temp\\p.exe"})),
            (4698, 1006, json!({"TaskName": "\\EvilTask", "TaskContent": "<Task/>", "SubjectUserName": "admin"})),
            (4657, 201002, json!({"ObjectName": "\\REGISTRY\\MACHINE\\Run", "ObjectValueName": "k", "NewValue": "v", "OperationType": "%%1905", "ProcessId": 999})),
            (1102, 1008, json!({"SubjectUserName": "intruder"})),
            (4104, 1009, json!({"ScriptBlockText": "Invoke-Mimikatz", "ScriptBlockId": "sb-1", "Path": "C:\\a.ps1"})),
            (4663, 1001, json!({"ObjectName": "C:\\Secrets\\passwords.txt", "ProcessId": 123, "ProcessName": "notepad.exe"})),
            (4768, 3002, json!({"TargetUserName": "alice", "Status": "0x0", "TicketEncryptionType": "0x12"})),
            (4771, 3002, json!({"TargetUserName": "alice", "Status": "0x18"})),
            (4776, 3002, json!({"TargetUserName": "alice", "Status": "0xc000006a", "Workstation": "WKS1"})),
        ];
        for (eid, expected_class, ed) in eid_expectations {
            let raw = json!({
                "event_id": eid,
                "computer": "DC01.corp.local",
                "timestamp": "2026-08-18T12:05:00Z",
                "event_data": ed
            })
            .to_string();
            let r = reg.parse_raw(Some("windows_event"), &raw, ingest_now, 0);
            assert_eq!(
                r.class_uid, *expected_class,
                "windows_event EID {eid} expected class {expected_class}, got {}",
                r.class_uid
            );
        }
    }

    // -------------------------------------------------------------------------
    // 4. windows_sysmon & sysmon_xml: all 5 hashes, ;-split DNS answers, parent_process
    // -------------------------------------------------------------------------
    {
        let sysmon_e1 = json!({
            "event_id": 1,
            "computer": "WKS-10",
            "timestamp": "2026-08-18T12:06:00Z",
            "event_data": {
                "Image": "C:\\Tools\\loader.exe",
                "CommandLine": "loader.exe -x",
                "ProcessId": "4444",
                "ParentImage": "C:\\Windows\\System32\\cmd.exe",
                "ParentCommandLine": "cmd.exe /c loader.exe",
                "ParentProcessId": "1111",
                "User": "CORP\\alice",
                "Hashes": "MD5=0123456789abcdef0123456789abcdef,SHA1=0123456789abcdef0123456789abcdef01234567,SHA256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,SHA512=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb,IMPHASH=cccccccccccccccccccccccccccccccc"
            }
        })
        .to_string();
        let rec = reg.parse_raw(Some("windows_sysmon"), &sysmon_e1, ingest_now, 0);
        assert_eq!(rec.class_uid, 1007);
        let hashes = rec
            .payload
            .pointer("/process/file/hashes")
            .and_then(Value::as_array)
            .expect("process.file.hashes array");
        let alg_ids: Vec<i64> = hashes
            .iter()
            .filter_map(|h| h.get("algorithm_id").and_then(Value::as_i64))
            .collect();
        assert_eq!(alg_ids, vec![1, 2, 3, 4, 99], "all 5 hash algorithms must be parsed");
        assert_eq!(
            rec.payload.pointer("/process/parent_process/name").and_then(Value::as_str),
            Some("cmd.exe")
        );
        assert_eq!(
            rec.payload.pointer("/actor/process/name").and_then(Value::as_str),
            Some("cmd.exe")
        );

        let sysmon_e22 = json!({
            "event_id": 22,
            "computer": "WKS-10",
            "timestamp": "2026-08-18T12:06:05Z",
            "event_data": {
                "Image": "C:\\Windows\\System32\\curl.exe",
                "ProcessId": "4445",
                "QueryName": "c2.evil.test",
                "QueryStatus": "0",
                "QueryResults": "type:  5 edge.evil.test;::ffff:198.51.100.77;type: 1 203.0.113.9;"
            }
        })
        .to_string();
        let rec_dns = reg.parse_raw(Some("windows_sysmon"), &sysmon_e22, ingest_now, 0);
        assert_eq!(rec_dns.class_uid, 4003);
        let answers = rec_dns
            .payload
            .pointer("/answers")
            .and_then(Value::as_array)
            .expect("answers array");
        assert_eq!(answers.len(), 3, "QueryResults must split on `;` into 3 answers: {answers:?}");
        assert_eq!(answers[0].get("type").and_then(Value::as_str), Some("CNAME"));
        assert_eq!(answers[0].get("rdata").and_then(Value::as_str), Some("edge.evil.test"));
        assert_eq!(answers[1].get("rdata").and_then(Value::as_str), Some("198.51.100.77"));
        assert_eq!(answers[2].get("type").and_then(Value::as_str), Some("A"));
        assert_eq!(answers[2].get("rdata").and_then(Value::as_str), Some("203.0.113.9"));

        // Syslog-wrapped sysmon_xml EID 1 + EID 22
        let sysmon_xml_1 = r#"<14>Aug 18 12:06:10 WKS-11 <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>1</EventID><Level>4</Level><TimeCreated SystemTime='2026-08-18T12:06:10.000Z'/><Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>WKS-11</Computer></System><EventData><Data Name='Image'>C:\a.exe</Data><Data Name='ProcessId'>100</Data><Data Name='ParentImage'>C:\p.exe</Data><Data Name='ParentProcessId'>50</Data><Data Name='User'>CORP\u</Data><Data Name='Hashes'>MD5=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,SHA256=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb,IMPHASH=cccccccccccccccccccccccccccccccc</Data></EventData></Event>"#;
        let rec_sxml = reg.parse_raw(None, sysmon_xml_1, ingest_now, 0);
        assert_eq!(rec_sxml.source_type, "windows_sysmon");
        assert_eq!(rec_sxml.class_uid, 1007);
        assert_eq!(
            rec_sxml.payload.pointer("/process/parent_process/name").and_then(Value::as_str),
            Some("p.exe")
        );
        assert_eq!(
            rec_sxml.payload.pointer("/process/file/hashes").and_then(Value::as_array).map(Vec::len),
            Some(3)
        );
    }

    // -------------------------------------------------------------------------
    // 5. All other class_uid=1007 parsers populate process.parent_process alongside actor.process
    // -------------------------------------------------------------------------
    {
        // sentinelone v2.1 threatInfo (auto-fingerprinted + parsed)
        let s1_v21 = json!({
            "threatInfo": {
                "threatId": "thr-21",
                "threatName": "Trojan.Generic",
                "classification": "Malware",
                "confidenceLevel": "malicious",
                "filePath": "C:\\Users\\bob\\evil.exe",
                "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "originatorProcess": "powershell.exe",
                "processUser": "CORP\\bob",
                "createdAt": "2026-08-18T12:07:00Z",
                "mitigationStatus": "mitigated"
            },
            "agentRealtimeInfo": {
                "agentComputerName": "LAPTOP-S1",
                "agentId": "ag-21",
                "agentOsType": "windows"
            },
            "agentDetectionInfo": {
                "externalIp": "198.51.100.80"
            }
        })
        .to_string();
        assert_eq!(classify_raw(&s1_v21).expect("s1 v2.1 classified").source_type, "sentinelone");
        let rec_s1_21 = reg.parse_raw(None, &s1_v21, ingest_now, 0);
        assert_eq!(rec_s1_21.class_uid, 2004);
        assert_eq!(
            rec_s1_21.payload.pointer("/device/hostname").and_then(Value::as_str),
            Some("laptop-s1")
        );

        // Verify process.parent_process on 1007 Launch across ALL EDR/Sysmon/Auditd/Windows parsers
        let launch_cases: &[(&str, String)] = &[
            (
                "sysmon_linux_xml",
                r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Linux-Sysmon'/><EventID>1</EventID><Level>4</Level><TimeCreated SystemTime='2026-08-18T12:07:01Z'/><Channel>Linux-Sysmon/Operational</Channel><Computer>lin-01</Computer></System><EventData><Data Name='Image'>/usr/bin/curl</Data><Data Name='ProcessId'>900</Data><Data Name='ParentImage'>/bin/bash</Data><Data Name='ParentProcessId'>400</Data><Data Name='User'>root</Data></EventData></Event>"#.to_string(),
            ),
            (
                "crowdstrike_falcon",
                json!({
                    "event_simpleName": "ProcessRollup2",
                    "timestamp": "1787054821000",
                    "ComputerName": "CS-HOST-1",
                    "ImageFileName": "\\Device\\HarddiskVolume3\\Windows\\System32\\cmd.exe",
                    "CommandLine": "cmd.exe /c dir",
                    "TargetProcessId_decimal": 5000,
                    "ParentBaseFileName": "explorer.exe",
                    "ParentProcessId_decimal": 1200,
                    "UserName": "alice"
                })
                .to_string(),
            ),
            (
                "sentinelone",
                json!({
                    "EventType": "Process Creation",
                    "createdAt": "2026-08-18T12:07:02Z",
                    "agentName": "S1-HOST-1",
                    "ProcessName": "whoami.exe",
                    "ProcessImagePath": "C:\\Windows\\System32\\whoami.exe",
                    "ProcessId": "3333",
                    "ParentProcessName": "cmd.exe",
                    "ParentProcessImagePath": "C:\\Windows\\System32\\cmd.exe",
                    "ParentProcessId": "2222"
                })
                .to_string(),
            ),
            (
                "defender_edr",
                json!({
                    "ActionType": "ProcessCreated",
                    "Timestamp": "2026-08-18T12:07:03Z",
                    "DeviceName": "mde-host-1",
                    "FileName": "powershell.exe",
                    "FolderPath": "C:\\Windows\\System32\\powershell.exe",
                    "ProcessId": 6000,
                    "InitiatingProcessFileName": "winword.exe",
                    "InitiatingProcessId": 1500
                })
                .to_string(),
            ),
            (
                "carbon_black",
                json!({
                    "type": "endpoint.event.procstart",
                    "device_timestamp": "2026-08-18T12:07:04Z",
                    "device_name": "cb-host-1",
                    "process_name": "python3",
                    "process_pid": 7000,
                    "parent_name": "sshd",
                    "parent_pid": 1600
                })
                .to_string(),
            ),
            (
                "limacharlie",
                json!({
                    "routing": { "event_type": "NEW_PROCESS", "hostname": "lc-host-1", "event_time": 1787054825000i64 },
                    "event": {
                        "FILE_PATH": "/usr/bin/id",
                        "PROCESS_ID": 8000,
                        "PARENT": { "FILE_PATH": "/bin/sh", "PROCESS_ID": 1700 }
                    }
                })
                .to_string(),
            ),
            (
                "linux_auditd",
                r#"type=SYSCALL msg=audit(1787054826.000:101): arch=c000003e syscall=59 success=yes exit=0 ppid=1800 pid=9000 auid=1000 uid=0 comm="id" exe="/usr/bin/id""#.to_string(),
            ),
        ];
        for (src, raw) in launch_cases {
            let r = reg.parse_raw(Some(src), raw, ingest_now, 0);
            assert_eq!(r.class_uid, 1007, "{src} expected class 1007");
            assert!(
                r.payload.pointer("/process/parent_process").is_some(),
                "{src} must populate process.parent_process on 1007 Launch: {}",
                r.payload
            );
        }
    }

    // -------------------------------------------------------------------------
    // 6. aws_cloudtrail: AssumedRole/Root/FederatedUser fallback, CRUD activity_id, MFA, errorCode
    // -------------------------------------------------------------------------
    {
        let ct_assumed = json!({
            "eventVersion": "1.08",
            "eventTime": "2026-08-18T12:08:00Z",
            "eventSource": "iam.amazonaws.com",
            "eventName": "DeleteAccessKey",
            "awsRegion": "us-east-1",
            "sourceIPAddress": "198.51.100.33",
            "recipientAccountId": "123456789012",
            "errorCode": "AccessDenied",
            "errorMessage": "User is not authorized",
            "userIdentity": {
                "type": "AssumedRole",
                "arn": "arn:aws:sts::123456789012:assumed-role/SecOpsRole/alice",
                "principalId": "AROA12345:alice",
                "sessionContext": {
                    "sessionIssuer": { "userName": "SecOpsRole" },
                    "attributes": { "mfaAuthenticated": "true" }
                }
            }
        })
        .to_string();
        let rec = reg.parse_raw(Some("aws_cloudtrail"), &ct_assumed, ingest_now, 0);
        assert_eq!(rec.class_uid, 6003);
        assert_eq!(rec.payload.pointer("/activity_id").and_then(Value::as_i64), Some(4), "Delete* -> activity_id=4");
        assert_eq!(rec.payload.pointer("/actor/user/name").and_then(Value::as_str), Some("SecOpsRole"));
        assert_eq!(rec.payload.pointer("/unmapped/mfa_authenticated").and_then(Value::as_bool), Some(true));
        assert_eq!(rec.payload.pointer("/status_code").and_then(Value::as_str), Some("AccessDenied"));

        let ct_root = json!({
            "eventVersion": "1.08",
            "eventTime": "2026-08-18T12:08:01Z",
            "eventSource": "s3.amazonaws.com",
            "eventName": "CreateBucket",
            "awsRegion": "us-west-2",
            "sourceIPAddress": "198.51.100.34",
            "userIdentity": { "type": "Root", "arn": "arn:aws:iam::123456789012:root" }
        })
        .to_string();
        let rec_root = reg.parse_raw(Some("aws_cloudtrail"), &ct_root, ingest_now, 0);
        assert_eq!(rec_root.payload.pointer("/activity_id").and_then(Value::as_i64), Some(1));
        assert_eq!(rec_root.payload.pointer("/actor/user/name").and_then(Value::as_str), Some("root"));
    }

    // -------------------------------------------------------------------------
    // 7. azure_activity: Event Hub Diagnostic Settings + ARM REST
    // -------------------------------------------------------------------------
    {
        let az_eh = json!({
            "time": "2026-08-18T12:09:00.000Z",
            "resourceId": "/SUBSCRIPTIONS/11111111-2222-3333-4444-555555555555/RESOURCEGROUPS/PROD-RG/PROVIDERS/MICROSOFT.COMPUTE/VIRTUALMACHINES/VM-01",
            "operationName": "Microsoft.Compute/virtualMachines/write",
            "category": "Administrative",
            "resultType": "Success",
            "callerIpAddress": "203.0.113.55",
            "identity": {
                "claims": {
                    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "admin@contoso.com",
                    "http://schemas.microsoft.com/identity/claims/tenantid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
                }
            }
        })
        .to_string();
        assert_eq!(classify_raw(&az_eh).expect("az eh classified").source_type, "azure_activity");
        let rec = reg.parse_raw(None, &az_eh, ingest_now, 0);
        assert_eq!(rec.class_uid, 6003);
        assert_eq!(rec.event_time_ms, ts_ms("2026-08-18T12:09:00Z"));
        assert_eq!(
            rec.payload.pointer("/actor/user/name").and_then(Value::as_str),
            Some("admin@contoso.com")
        );
        assert_eq!(
            rec.payload.pointer("/src_endpoint/ip").and_then(Value::as_str),
            Some("203.0.113.55")
        );
        assert_eq!(
            rec.payload.pointer("/cloud/account/uid").and_then(Value::as_str),
            Some("11111111-2222-3333-4444-555555555555")
        );
    }

    // -------------------------------------------------------------------------
    // 8. syslog: sshd-session, invalid user, PAM logoff, failed sudo, UFW/netfilter,
    //    PRI-less fingerprinting, and Dec 31 / Jan 1 yearless rollover across 5 parsers
    // -------------------------------------------------------------------------
    {
        let sshd_98 = "<38>Aug 18 12:10:00 bastion sshd-session[912]: Invalid user scanner from 203.0.113.99 port 51234";
        let rec = reg.parse_raw(Some("syslog"), sshd_98, ingest_now, 0);
        assert_eq!(rec.class_uid, 3002);
        assert_eq!(rec.payload.pointer("/status_id").and_then(Value::as_i64), Some(2));
        assert_eq!(rec.payload.pointer("/user/name").and_then(Value::as_str), Some("scanner"));

        let sshd_logoff = "<38>Aug 18 12:10:05 bastion sshd-session[912]: pam_unix(sshd:session): session closed for user alice";
        let rec_lo = reg.parse_raw(Some("syslog"), sshd_logoff, ingest_now, 0);
        assert_eq!(rec_lo.class_uid, 3002);
        assert_eq!(rec_lo.payload.pointer("/activity_id").and_then(Value::as_i64), Some(2));
        assert_eq!(rec_lo.payload.pointer("/user/name").and_then(Value::as_str), Some("alice"));

        let sudo_fail = "<85>Aug 18 12:10:10 web01 sudo[412]: bob : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/su";
        let rec_sf = reg.parse_raw(Some("syslog"), sudo_fail, ingest_now, 0);
        assert_eq!(rec_sf.class_uid, 3002);
        assert_eq!(rec_sf.payload.pointer("/status_id").and_then(Value::as_i64), Some(2));
        assert_eq!(rec_sf.payload.pointer("/is_alert").and_then(Value::as_bool), Some(true));

        let ufw = "<4>Aug 18 12:10:15 fw01 kernel: [12345.67] [UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.66 DST=10.0.0.5 PROTO=TCP SPT=51000 DPT=22";
        let rec_ufw = reg.parse_raw(Some("syslog"), ufw, ingest_now, 0);
        assert_eq!(rec_ufw.class_uid, 4001);
        assert_eq!(rec_ufw.payload.pointer("/action_id").and_then(Value::as_i64), Some(2));
        assert_eq!(rec_ufw.payload.pointer("/src_endpoint/ip").and_then(Value::as_str), Some("198.51.100.66"));
        assert_eq!(rec_ufw.payload.pointer("/dst_endpoint/port").and_then(Value::as_i64), Some(22));

        // PRI-less RFC3164 and ISO-8601 fingerprinting
        let priless_3164 = "Aug 18 12:10:20 web01 sshd-session[421]: Accepted publickey for ops from 10.1.2.3 port 51000 ssh2";
        assert_eq!(classify_raw(priless_3164).expect("priless 3164 classified").source_type, "syslog");
        let rec_pl = reg.parse_raw(None, priless_3164, ingest_now, 0);
        assert_eq!(rec_pl.class_uid, 3002);

        let priless_iso = "2026-08-18T12:10:25Z web01 sshd[422]: Accepted password for dave from 10.1.2.4 port 51001 ssh2";
        assert_eq!(classify_raw(priless_iso).expect("priless iso classified").source_type, "syslog");
        let rec_iso = reg.parse_raw(None, priless_iso, ingest_now, 0);
        assert_eq!(rec_iso.class_uid, 3002);
        assert_eq!(rec_iso.event_time_ms, ts_ms("2026-08-18T12:10:25Z"));

        // Yearless RFC3164 rollover check (injected-clock unit check + direct VRL execution
        // WITHOUT registry clock-skew masking so HEAD's unfixed parsers would FAIL).
        let jan1_ingest = ts_ms("2026-01-01T00:05:00Z");
        let dec31_wrong_yr = ts_ms("2026-12-31T23:59:58Z");
        let repaired_dec31 = repair_rfc3164_year_rollover(
            "<38>Dec 31 23:59:58 host1 sshd[10]: Accepted publickey for alice from 10.0.0.1 port 50000 ssh2",
            dec31_wrong_yr,
            jan1_ingest,
        );
        assert_eq!(repaired_dec31, ts_ms("2025-12-31T23:59:58Z"));
        let dec31_ingest = ts_ms("2025-12-31T23:59:58Z");
        let jan1_wrong_yr = ts_ms("2025-01-01T00:00:05Z");
        let repaired_jan1 = repair_rfc3164_year_rollover(
            "<38>Jan  1 00:00:05 host1 sshd[10]: Accepted publickey for alice from 10.0.0.1 port 50000 ssh2",
            jan1_wrong_yr,
            dec31_ingest,
        );
        assert_eq!(repaired_jan1, ts_ms("2026-01-01T00:00:05Z"));

        // Construct a yearless RFC3164 date 60 days ahead of Utc::now():
        // Unfixed VRL parsers stamp it with cur_y (+60d in the future); our fixed VRL parsers
        // MUST roll it back by 1 year (exact year == cur_y - 1) and produce NO `_clock_skew`.
        let now_utc = Utc::now();
        let now_ms = now_utc.timestamp_millis();
        let future_60d = now_utc + Duration::days(60);
        let rfc3164_future = future_60d.format("%b %e %H:%M:%S").to_string();
        let expected_rollover_year = future_60d.year() - 1;
        let parsers_dir = resolve_default_parsers_dir();
        let rollover_cases: &[(&str, String)] = &[
            ("syslog", format!("<38>{rfc3164_future} host1 sshd[10]: Accepted publickey for alice from 10.0.0.1 port 50000 ssh2")),
            ("cisco_asa", format!("<166>{rfc3164_future} asa1 : %ASA-6-302013: Built outbound TCP connection 1 for outside:1.2.3.4/443 (1.2.3.4/443) to inside:10.0.0.5/51000 (10.0.0.5/51000)")),
            ("f5_waf", format!("<134>{rfc3164_future} bigip1 asm: attack_type=\"XSS\",ip_client=\"198.51.100.1\",dest_ip=\"10.0.0.2\",dest_port=\"443\",method=\"GET\",uri=\"/\",response_code=\"403\",request_status=\"blocked\"")),
            ("routeros", format!("<134>{rfc3164_future} mikrotik1 firewall,info forward: in:ether1 out:bridge, proto TCP (SYN), 198.51.100.5:50000->10.0.0.10:443, len 60")),
            ("infoblox_dhcp", format!("<134>{rfc3164_future} ib1 dhcpd[123]: DHCPACK on 10.0.0.50 to aa:bb:cc:dd:ee:ff via eth0")),
        ];
        for (src, line) in rollover_cases {
            // 1. Direct VRL execution (no registry repair_rfc3164_year_rollover mask):
            let yaml_str = std::fs::read_to_string(parsers_dir.join(src).join("parser.yaml")).unwrap();
            let doc: serde_yaml::Value = serde_yaml::from_str(&yaml_str).unwrap();
            let vrl_src = doc.get("parser_vrl").and_then(|v| v.as_str()).unwrap();
            let fns = vrl::stdlib::all();
            let compiled = vrl::compiler::compile(vrl_src, &fns)
                .unwrap_or_else(|e| panic!("compile {src} VRL: {e:?}"));
            let mut target = vrl::compiler::TargetValue {
                value: vrl::value::Value::Object(std::collections::BTreeMap::from([(
                    "message".into(),
                    vrl::value::Value::from(line.as_str()),
                )])),
                metadata: vrl::value::Value::Object(Default::default()),
                secrets: vrl::value::Secrets::new(),
            };
            let mut state = vrl::compiler::state::RuntimeState::default();
            let tz = vrl::compiler::TimeZone::Named(chrono_tz::Tz::UTC);
            let mut ctx = vrl::compiler::Context::new(&mut target, &mut state, &tz);
            compiled.program.resolve(&mut ctx).expect("run VRL");
            let raw_time_ms = match target.value.as_object().and_then(|o| o.get("time")) {
                Some(vrl::value::Value::Integer(ms)) => *ms,
                other => panic!("{src} VRL did not emit integer .time: {other:?}"),
            };
            let raw_year = DateTime::<Utc>::from_timestamp_millis(raw_time_ms)
                .expect("valid vrl time")
                .year();
            assert_eq!(
                raw_year, expected_rollover_year,
                "{src} raw VRL failed rollover (got year {raw_year}, expected {expected_rollover_year})"
            );

            // 2. End-to-end through ParserRegistry: exact year and NO `_clock_skew`!
            let r = reg.parse_raw(Some(src), line, now_ms, 0);
            let reg_year = DateTime::<Utc>::from_timestamp_millis(r.event_time_ms)
                .expect("valid reg time")
                .year();
            assert_eq!(reg_year, expected_rollover_year, "{src} registry year mismatch");
            assert!(
                r.payload.pointer("/unmapped/_clock_skew").is_none(),
                "{src} must not trigger _clock_skew after rollover fix"
            );
        }
    }

    // -------------------------------------------------------------------------
    // 9. cisco_asa: %FTD-/%PIX- + hyphenated/dotted interface names
    // -------------------------------------------------------------------------
    {
        let ftd_line = "<164>Aug 18 2026 12:11:00 ftd-01 : %FTD-4-106023: Deny tcp src outside.100:198.51.100.44/54321 dst dmz-web:10.20.30.40/443 by access-group \"outside_in\" [0x0, 0x0]";
        let rec = reg.parse_raw(Some("cisco_asa"), ftd_line, ingest_now, 0);
        assert_eq!(rec.class_uid, 4001);
        assert_eq!(rec.payload.pointer("/src_endpoint/ip").and_then(Value::as_str), Some("198.51.100.44"));
        assert_eq!(rec.payload.pointer("/dst_endpoint/ip").and_then(Value::as_str), Some("10.20.30.40"));
        assert_eq!(rec.payload.pointer("/dst_endpoint/port").and_then(Value::as_i64), Some(443));
    }

    // -------------------------------------------------------------------------
    // 10. cyberark: syslog-wrapped CEF + numeric root risk_score
    // -------------------------------------------------------------------------
    {
        let ca_line = "<134>Aug 18 12:12:00 vault01 CyberArk: CEF:0|CyberArk|PTA|12.6|1|Suspected credentials theft|8|suser=alice src=10.1.1.5 dhost=dc01.corp.local cn1Label=RiskScore cn1=92";
        let rec = reg.parse_raw(Some("cyberark"), ca_line, ingest_now, 0);
        assert_ne!(rec.class_uid, 0, "syslog-wrapped CyberArk CEF must parse cleanly");
        assert_eq!(rec.payload.pointer("/risk_score").and_then(Value::as_i64), Some(92));
        assert!(
            rec.payload.pointer("/unmapped/risk_score").is_none(),
            "cyberark must not emit colliding unmapped.risk_score"
        );
    }

    // -------------------------------------------------------------------------
    // 11. fortinet: rsyslog prefix, remip/ui fallback, tz, hash alg_id, ISO-2 country
    // -------------------------------------------------------------------------
    {
        let fg_line = r#"<189>Aug 18 12:13:00 fg-edge-01 date=2026-08-18 time=07:13:00 tz="-0500" devname="FG-EDGE" devid="FGT60F001" logid="0100032001" type="event" subtype="system" level="information" action="login" status="success" user="netadmin" ui="https(198.51.100.71)" dstcountry="United States" srccountry="US" checksum="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855""#;
        let rec = reg.parse_raw(Some("fortinet"), fg_line, ingest_now, 0);
        assert_eq!(rec.class_uid, 3002);
        assert_eq!(rec.event_time_ms, ts_ms("2026-08-18T12:13:00Z"), "tz=-0500 must shift 07:13 -> 12:13Z");
        assert_eq!(
            rec.payload.pointer("/src_endpoint/ip").and_then(Value::as_str),
            Some("198.51.100.71"),
            "ui fallback must populate src_endpoint.ip"
        );
        assert_eq!(
            rec.payload.pointer("/src_endpoint/location/country").and_then(Value::as_str),
            Some("US")
        );
        assert!(
            rec.payload.pointer("/dst_endpoint/location/country").is_none(),
            "non-ISO country name 'United States' must be omitted for GeoIP"
        );
    }

    // -------------------------------------------------------------------------
    // 12. palo_alto & sophos: ISO-2/ISO-3 country validation, sophos tz/hash/Admin->3002
    // -------------------------------------------------------------------------
    {
        let pa_csv = "1,2026/08/18 12:14:00,001801001,TRAFFIC,end,2561,2026/08/18 12:14:00,10.0.0.10,198.51.100.20,0.0.0.0,0.0.0.0,Allow-Out,alice,,ssl,vsys1,trust,untrust,eth1/1,eth1/2,Log,2026/08/18 12:14:00,100,1,51000,443,0,0,0x0,tcp,allow,1024,512,512,10,2026/08/18 12:13:59,1,any,0,1,0x0,10.0.0.0-10.255.255.255,USA,0,5,5,tcp-fin,0,0,0,0,,pa-fw1,from-policy";
        let rec_pa = reg.parse_raw(Some("palo_alto"), pa_csv, ingest_now, 0);
        assert_eq!(rec_pa.class_uid, 4001);
        assert!(
            rec_pa.payload.pointer("/src_endpoint/location/country").is_none(),
            "IP range in src country must be omitted"
        );
        assert_eq!(
            rec_pa.payload.pointer("/dst_endpoint/location/country").and_then(Value::as_str),
            Some("US"),
            "ISO-3 USA must normalize to ISO-2 US"
        );

        let sophos_admin = r#"device_name="SFW" date=2026-08-18 time=08:15:00 timezone="EDT" log_type="Event" log_component="Admin" log_subtype="Authentication" status="Successful" user_name="secadmin" src_ip="198.51.100.91" src_country_code="CAN" dst_country_code="R1" message="Admin logged in""#;
        let rec_so = reg.parse_raw(Some("sophos"), sophos_admin, ingest_now, 0);
        assert_eq!(rec_so.class_uid, 3002);
        assert_eq!(rec_so.event_time_ms, ts_ms("2026-08-18T12:15:00Z"));
        assert_eq!(
            rec_so.payload.pointer("/src_endpoint/location/country").and_then(Value::as_str),
            Some("CA")
        );
        assert!(
            rec_so.payload.pointer("/dst_endpoint/location/country").is_none(),
            "Sophos R1 reserved code must be omitted for GeoIP"
        );
        // Also verify SFOS v19+ `timestamp=` + `timezone=` form
        let sophos_v19 = r#"device_name="SFW" timestamp="2026-08-18T08:15:00" timezone="-0400" log_type="Event" log_component="Admin" log_subtype="Authentication" status="Successful" user_name="secadmin" src_ip="198.51.100.91""#;
        let rec_so_v19 = reg.parse_raw(Some("sophos"), sophos_v19, ingest_now, 0);
        assert_eq!(rec_so_v19.class_uid, 3002);
        assert_eq!(rec_so_v19.event_time_ms, ts_ms("2026-08-18T12:15:00Z"));
    }

    // -------------------------------------------------------------------------
    // 13. linux_auditd: EXECVE hex decode + argc>10 + quoted hex preserved, PROCTITLE, msg id=
    // -------------------------------------------------------------------------
    {
        // a1 is unquoted hex ("hello world"), a2 is quoted hex ("deadbeef" -> must NOT decode!)
        let execve_line = r#"type=EXECVE msg=audit(1787055300.000:200): argc=12 a0="/usr/bin/echo" a1=68656C6C6F20776F726C64 a2="deadbeef" a3="3" a4="4" a5="5" a6="6" a7="7" a8="8" a9="9" a10="ten" a11="eleven""#;
        let rec_ex = reg.parse_raw(Some("linux_auditd"), execve_line, ingest_now, 0);
        assert_eq!(rec_ex.class_uid, 1007);
        let cmd = rec_ex.payload.pointer("/process/cmd_line").and_then(Value::as_str).unwrap_or("");
        assert!(cmd.contains("hello world"), "unquoted hex arg must decode: {cmd}");
        assert!(cmd.contains("deadbeef"), "quoted hex arg must stay literal: {cmd}");
        assert!(cmd.contains("eleven"), "argc=12 must include a11: {cmd}");

        // PROCTITLE accompanies audited syscalls in general (not solely execve): must be
        // activity_id=99 ("Other") while preserving the hex-decoded command line.
        let proctitle_line = "type=PROCTITLE msg=audit(1787055301.000:201): proctitle=2F62696E2F7368002D63006964";
        let rec_pt = reg.parse_raw(Some("linux_auditd"), proctitle_line, ingest_now, 0);
        assert_eq!(rec_pt.class_uid, 1007);
        assert_eq!(rec_pt.payload.pointer("/activity_id").and_then(Value::as_i64), Some(99));
        assert_eq!(rec_pt.payload.pointer("/process/cmd_line").and_then(Value::as_str), Some("/bin/sh -c id"));
        assert_eq!(rec_pt.payload.pointer("/process/name").and_then(Value::as_str), Some("sh"));

        // ADD_USER with id=1042 inside msg='...'
        let add_user = r#"type=ADD_USER msg=audit(1787055302.000:202): pid=500 uid=0 auid=1000 msg='op=adding user id=1042 exe="/usr/sbin/useradd" hostname=? addr=? terminal=pts/0 res=success'"#;
        let rec_au = reg.parse_raw(Some("linux_auditd"), add_user, ingest_now, 0);
        assert_eq!(rec_au.class_uid, 3007);
        assert_eq!(rec_au.payload.pointer("/user/uid").and_then(Value::as_str), Some("1042"));
    }

    // -------------------------------------------------------------------------
    // 14. zeek: files tx_hosts/rx_hosts + hashes, dhcp client_addr/server_addr,
    //     array resp_mime_types/sources, ssl tls.*, kerberos client split, ms duration, ISO ts
    // -------------------------------------------------------------------------
    {
        let zeek_files = json!({
            "_path": "files",
            "ts": "2026-08-18T12:16:00.000Z",
            "fuid": "FFile01",
            "tx_hosts": ["10.0.0.10"],
            "rx_hosts": ["198.51.100.25"],
            "filename": "payload.exe",
            "md5": "0123456789abcdef0123456789abcdef",
            "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        })
        .to_string();
        let rec_zf = reg.parse_raw(Some("zeek"), &zeek_files, ingest_now, 0);
        assert_eq!(rec_zf.class_uid, 4001);
        assert_eq!(rec_zf.event_time_ms, ts_ms("2026-08-18T12:16:00Z"));
        assert_eq!(rec_zf.payload.pointer("/src_endpoint/ip").and_then(Value::as_str), Some("10.0.0.10"));
        assert_eq!(rec_zf.payload.pointer("/dst_endpoint/ip").and_then(Value::as_str), Some("198.51.100.25"));
        assert_eq!(
            rec_zf.payload.pointer("/unmapped/file_hashes").and_then(Value::as_array).map(Vec::len),
            Some(2)
        );

        let zeek_dhcp = json!({
            "_path": "dhcp",
            "ts": 1787055361.0,
            "client_addr": "10.0.0.77",
            "server_addr": "10.0.0.1",
            "mac": "aa:bb:cc:dd:ee:ff",
            "assigned_addr": "10.0.0.77",
            "lease_time": 3600.0
        })
        .to_string();
        let rec_zd = reg.parse_raw(Some("zeek"), &zeek_dhcp, ingest_now, 0);
        assert_eq!(rec_zd.class_uid, 4004);
        assert_eq!(rec_zd.payload.pointer("/src_endpoint/ip").and_then(Value::as_str), Some("10.0.0.77"));
        assert_eq!(rec_zd.payload.pointer("/dst_endpoint/ip").and_then(Value::as_str), Some("10.0.0.1"));

        let zeek_ssl = json!({
            "_path": "ssl",
            "ts": 1787055362.0,
            "id.orig_h": "10.0.0.10",
            "id.orig_p": 51000,
            "id.resp_h": "198.51.100.88",
            "id.resp_p": 443,
            "version": "TLSv13",
            "cipher": "TLS_AES_256_GCM_SHA384",
            "server_name": "api.example.com",
            "ja3": "7719000102030405060708090a0b0c0d",
            "certificate.subject": "CN=api.example.com",
            "certificate.issuer": "CN=Let's Encrypt"
        })
        .to_string();
        let rec_zs = reg.parse_raw(Some("zeek"), &zeek_ssl, ingest_now, 0);
        assert_eq!(rec_zs.class_uid, 4001);
        assert_eq!(rec_zs.payload.pointer("/tls/version").and_then(Value::as_str), Some("TLSv13"));
        assert_eq!(rec_zs.payload.pointer("/tls/sni").and_then(Value::as_str), Some("api.example.com"));
        assert_eq!(rec_zs.payload.pointer("/tls/ja3_hash/algorithm_id").and_then(Value::as_i64), Some(1));

        let zeek_krb = json!({
            "_path": "kerberos",
            "ts": 1787055363.0,
            "id.orig_h": "10.0.0.10",
            "id.resp_h": "10.0.0.2",
            "client": "alice/CORP.LOCAL",
            "service": "krbtgt/CORP.LOCAL",
            "success": true
        })
        .to_string();
        let rec_zk = reg.parse_raw(Some("zeek"), &zeek_krb, ingest_now, 0);
        assert_eq!(rec_zk.class_uid, 3002);
        assert_eq!(rec_zk.payload.pointer("/user/name").and_then(Value::as_str), Some("alice"));
        assert_eq!(rec_zk.payload.pointer("/user/domain").and_then(Value::as_str), Some("CORP.LOCAL"));

        let zeek_conn = json!({
            "_path": "conn",
            "ts": 1787055364.0,
            "id.orig_h": "10.0.0.10",
            "id.orig_p": 50000,
            "id.resp_h": "198.51.100.1",
            "id.resp_p": 443,
            "proto": "tcp",
            "duration": 2.5
        })
        .to_string();
        let rec_zc = reg.parse_raw(Some("zeek"), &zeek_conn, ingest_now, 0);
        assert_eq!(rec_zc.payload.pointer("/duration").and_then(Value::as_i64), Some(2500));
    }

    // -------------------------------------------------------------------------
    // 15. nginx, microsoft_365, github_audit, duo, aws_waf, gcp_audit
    // -------------------------------------------------------------------------
    {
        // nginx JSON with time_iso8601, http_host, request_method + request_uri (auto-fingerprinted!)
        let nginx_json = json!({
            "time_iso8601": "2026-08-18T12:17:00+00:00",
            "remote_addr": "198.51.100.12",
            "http_host": "portal.example.com",
            "request_method": "POST",
            "request_uri": "/api/v2/auth",
            "status": 200,
            "body_bytes_sent": 512,
            "http_user_agent": "curl/8.5"
        })
        .to_string();
        assert_eq!(classify_raw(&nginx_json).expect("nginx json classified").source_type, "nginx");
        let rec_ng = reg.parse_raw(None, &nginx_json, ingest_now, 0);
        assert_eq!(rec_ng.class_uid, 4002);
        assert_eq!(rec_ng.event_time_ms, ts_ms("2026-08-18T12:17:00Z"));
        assert_eq!(rec_ng.payload.pointer("/http_request/http_method").and_then(Value::as_str), Some("POST"));
        assert_eq!(rec_ng.payload.pointer("/http_request/url/hostname").and_then(Value::as_str), Some("portal.example.com"));

        // microsoft_365: fractional naive CreationTime + Target[1] member user on 3006
        let m365 = json!({
            "CreationTime": "2026-08-18T12:18:00.123456",
            "Operation": "Add member to group.",
            "Workload": "AzureActiveDirectory",
            "UserId": "admin@contoso.com",
            "ClientIP": "198.51.100.15",
            "ResultStatus": "Success",
            "Target": [
                { "ID": "grp-1", "Type": 4 },
                { "ID": "newmember@contoso.com", "Type": 5 }
            ],
            "ObjectId": "SecurityAdmins"
        })
        .to_string();
        let rec_m3 = reg.parse_raw(Some("microsoft_365"), &m365, ingest_now, 0);
        assert_eq!(rec_m3.class_uid, 3006);
        assert_eq!(rec_m3.event_time_ms, ts_ms("2026-08-18T12:18:00.123Z"));
        assert_eq!(rec_m3.payload.pointer("/user/name").and_then(Value::as_str), Some("newmember@contoso.com"));

        // github_audit: personal_access_token.*, org.sso_response, RFC3339 @timestamp
        let gh_pat = json!({
            "@timestamp": "2026-08-18T12:19:00Z",
            "action": "personal_access_token.access_granted",
            "actor": "octocat",
            "org": "acme"
        })
        .to_string();
        let rec_gh1 = reg.parse_raw(Some("github_audit"), &gh_pat, ingest_now, 0);
        assert_eq!(rec_gh1.class_uid, 3007);
        assert_eq!(rec_gh1.event_time_ms, ts_ms("2026-08-18T12:19:00Z"));

        let gh_sso = json!({
            "@timestamp": 1787055541i64,
            "action": "org.sso_response",
            "actor": "octocat",
            "org": "acme"
        })
        .to_string();
        let rec_gh2 = reg.parse_raw(Some("github_audit"), &gh_sso, ingest_now, 0);
        assert_eq!(rec_gh2.class_uid, 3002);
        assert_eq!(rec_gh2.event_time_ms, 1_787_055_541_000);

        // duo: stringified JSON description for admin_login IP & factor
        let duo_admin = json!({
            "timestamp": 1787055600,
            "action": "admin_login",
            "username": "duo_admin",
            "description": "{\"ip_address\": \"198.51.100.77\", \"factor\": \"duo_push\", \"device\": \"iPhone\"}"
        })
        .to_string();
        let rec_duo = reg.parse_raw(Some("duo"), &duo_admin, ingest_now, 0);
        assert_eq!(rec_duo.class_uid, 3002);
        assert_eq!(rec_duo.payload.pointer("/src_endpoint/ip").and_then(Value::as_str), Some("198.51.100.77"));
        assert_eq!(rec_duo.payload.pointer("/unmapped/factor").and_then(Value::as_str), Some("duo_push"));
        assert_eq!(rec_duo.payload.pointer("/is_mfa").and_then(Value::as_bool), Some(true));

        // aws_waf: webaclId ARN region & account + structured unmapped.terminating_rule_match_details
        let waf = json!({
            "timestamp": 1787055660000i64,
            "webaclId": "arn:aws:wafv2:eu-central-1:999888777666:regional/webacl/prod-acl/abc-123",
            "action": "BLOCK",
            "terminatingRuleId": "AWS-AWSManagedRulesSQLiRuleSet",
            "terminatingRuleMatchDetails": [{"conditionType": "SQL_INJECTION", "location": "QUERY_STRING"}],
            "httpRequest": {
                "clientIp": "198.51.100.50",
                "httpMethod": "GET",
                "uri": "/search",
                "headers": [{"name": "Host", "value": "shop.example.com"}]
            }
        })
        .to_string();
        let rec_waf = reg.parse_raw(Some("aws_waf"), &waf, ingest_now, 0);
        assert_eq!(rec_waf.class_uid, 4002);
        assert_eq!(rec_waf.payload.pointer("/cloud/region").and_then(Value::as_str), Some("eu-central-1"));
        assert_eq!(rec_waf.payload.pointer("/cloud/account/uid").and_then(Value::as_str), Some("999888777666"));
        assert!(
            rec_waf.payload.pointer("/unmapped/terminating_rule_match_details").is_some_and(Value::is_array),
            "aws_waf must emit structured terminating_rule_match_details array"
        );

        // gcp_audit: labels.zone fallback -> cloud.region + metadata.policyDelta
        let gcp = json!({
            "timestamp": "2026-08-18T12:22:00Z",
            "insertId": "gcp-pd-01",
            "resource": { "type": "gce_instance", "labels": { "project_id": "proj-1", "zone": "europe-west1-b" } },
            "protoPayload": {
                "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
                "serviceName": "cloudresourcemanager.googleapis.com",
                "methodName": "SetIamPolicy",
                "authenticationInfo": { "principalEmail": "ops@example.com" },
                "metadata": {
                    "policyDelta": {
                        "bindingDeltas": [{ "action": "ADD", "role": "roles/owner", "member": "user:eve@example.com" }]
                    }
                }
            }
        })
        .to_string();
        let rec_gcp = reg.parse_raw(Some("gcp_audit"), &gcp, ingest_now, 0);
        assert_eq!(rec_gcp.payload.pointer("/cloud/region").and_then(Value::as_str), Some("europe-west1-b"));
        assert!(
            rec_gcp.payload.pointer("/unmapped/iam_binding_deltas").is_some(),
            "gcp_audit must read metadata.policyDelta"
        );
    }

    // -------------------------------------------------------------------------
    // 16. PROVENANCE_PROMOTIONS alignment against bundled okta / duo / windows_event*
    // -------------------------------------------------------------------------
    {
        let auth_res = CompatAdapter::resolve_field("auth_factor.name", OcsfVersion::V1_10, 3002, None);
        assert!(
            auth_res.physical_paths().contains(&"unmapped.factor"),
            "auth_factor.name must include bundled okta/duo path `unmapped.factor`: {:?}",
            auth_res.physical_paths()
        );
        let kerb_res = CompatAdapter::resolve_field(
            "kerberos.ticket_encryption_type",
            OcsfVersion::V1_10,
            3002,
            None,
        );
        assert!(
            kerb_res.physical_paths().contains(&"unmapped.ticket_encryption_type"),
            "kerberos.ticket_encryption_type must include bundled windows_event* path: {:?}",
            kerb_res.physical_paths()
        );

        // End-to-end extraction on REAL bundled parser outputs:
        let duo_raw = json!({
            "timestamp": 1787055600,
            "action": "admin_login",
            "username": "duo_admin",
            "description": "{\"ip_address\": \"198.51.100.77\", \"factor\": \"duo_push\"}"
        })
        .to_string();
        let duo_rec = reg.parse_raw(Some("duo"), &duo_raw, ingest_now, 0);
        assert_eq!(
            CompatAdapter::extract_value_from_json(
                &duo_rec.payload,
                "auth_factor.name",
                OcsfVersion::V1_10,
                duo_rec.class_uid,
                Some(&duo_rec.source_type),
            ),
            "duo_push"
        );

        let win_4769 = json!({
            "event_id": 4769,
            "computer": "DC01",
            "timestamp": "2026-08-18T12:25:00Z",
            "event_data": {
                "TargetUserName": "alice",
                "ServiceName": "krbtgt",
                "TicketEncryptionType": "0x17",
                "Status": "0x0"
            }
        })
        .to_string();
        let win_rec = reg.parse_raw(Some("windows_event"), &win_4769, ingest_now, 0);
        assert_eq!(
            CompatAdapter::extract_value_from_json(
                &win_rec.payload,
                "kerberos.ticket_encryption_type",
                OcsfVersion::V1_10,
                win_rec.class_uid,
                Some(&win_rec.source_type),
            ),
            "0x17"
        );
    }

    // -------------------------------------------------------------------------
    // 17. registry.rs: half/quarter-hour fixed offsets (+05:30, +05:45, +09:30)
    // -------------------------------------------------------------------------
    {
        let tmp = tempfile::tempdir().unwrap();
        let pdir = tmp.path().join("half_hour_src");
        std::fs::create_dir_all(&pdir).unwrap();
        std::fs::write(
            pdir.join("parser.yaml"),
            r#"
name: half_hour_src
ocsf_version: "1.10.0"
match_values: [half_hour_src]
parser_vrl: |
  p = parse_json!(.message)
  .class_uid = 6002
  .category_uid = 6
  .activity_id = 99
  .type_uid = 600299
  .time = to_unix_timestamp(parse_timestamp!(p.ts, "%Y-%m-%d %H:%M:%S"), unit: "milliseconds")
"#,
        )
        .unwrap();
        let (tz_reg, rep) = ParserRegistry::load_from_dir(tmp.path()).unwrap();
        assert_eq!(rep.compiled_ok, 1);

        let raw = r#"{"ts":"2026-08-18 12:00:00"}"#;
        tz_reg
            .set_source_timezones(&HashMap::from([("half_hour_src".to_string(), "+05:30".to_string())]))
            .unwrap();
        assert_eq!(
            tz_reg.parse_raw(Some("half_hour_src"), raw, ingest_now, 0).event_time_ms,
            ts_ms("2026-08-18T06:30:00Z"),
            "+05:30 must shift naive 12:00 to 06:30Z"
        );
        tz_reg
            .set_source_timezones(&HashMap::from([("half_hour_src".to_string(), "+05:45".to_string())]))
            .unwrap();
        assert_eq!(
            tz_reg.parse_raw(Some("half_hour_src"), raw, ingest_now, 0).event_time_ms,
            ts_ms("2026-08-18T06:15:00Z"),
            "+05:45 must shift naive 12:00 to 06:15Z"
        );
        tz_reg
            .set_source_timezones(&HashMap::from([("half_hour_src".to_string(), "+09:30".to_string())]))
            .unwrap();
        assert_eq!(
            tz_reg.parse_raw(Some("half_hour_src"), raw, ingest_now, 0).event_time_ms,
            ts_ms("2026-08-18T02:30:00Z"),
            "+09:30 must shift naive 12:00 to 02:30Z"
        );
    }

    // -------------------------------------------------------------------------
    // 18. Adversarial & negative regression checks (Fable 5.2 P1 #1-#6 & P2 #7-#18)
    // -------------------------------------------------------------------------
    {
        // P1 #1: Attacker-controlled SSH username containing `<EventID` must NEVER hijack syslog -> windows_event
        let ssh_inject = "<38>Aug 18 12:20:00 bastion sshd[912]: Failed password for invalid user <EventID from 203.0.113.9 port 51234 ssh2";
        assert_eq!(classify_raw(ssh_inject).expect("ssh classified").source_type, "syslog");
        let rec_inj = reg.parse_raw(None, ssh_inject, ingest_now, 0);
        assert_eq!(rec_inj.class_uid, 3002);
        assert_eq!(rec_inj.payload.pointer("/status_id").and_then(Value::as_i64), Some(2));
        assert_eq!(rec_inj.payload.pointer("/src_endpoint/ip").and_then(Value::as_str), Some("203.0.113.9"));

        let ssh_full_xml_inject = "<38>Aug 18 12:20:01 bastion sshd[913]: Failed password for invalid user <Event><System><EventID>1</EventID></System></Event> from 203.0.113.10 port 51235 ssh2";
        assert_eq!(classify_raw(ssh_full_xml_inject).expect("ssh xml inject stays syslog").source_type, "syslog");

        // P1 #2: CyberArk without cn1 or with non-risk cn1Label (Request Id) must NEVER invent risk_score
        let ca_no_cn1 = "CEF:0|CyberArk|Vault|12.6|295|Retrieve password|5|suser=alice src=10.1.1.5 fname=Root\\\\prod";
        let rec_ca0 = reg.parse_raw(Some("cyberark"), ca_no_cn1, ingest_now, 0);
        assert!(rec_ca0.payload.pointer("/risk_score").is_none(), "missing cn1 must not invent risk_score=0");
        assert!(rec_ca0.payload.pointer("/metadata/profiles").is_none());

        let ca_req_id = "CEF:0|CyberArk|Vault|12.6|295|Retrieve password|5|suser=alice src=10.1.1.5 cn1Label=Request Id cn1=48213";
        let rec_ca_req = reg.parse_raw(Some("cyberark"), ca_req_id, ingest_now, 0);
        assert!(rec_ca_req.payload.pointer("/risk_score").is_none(), "Request Id cn1=48213 must not become risk_score");
        assert_eq!(rec_ca_req.payload.pointer("/unmapped/cef_cn1").and_then(Value::as_str), Some("48213"));

        // P1 #3: SSH `Disconnected from invalid/authenticating user ... [preauth]` must be Logon Failure, NOT Logoff Success
        let ssh_preauth = "<38>Aug 18 12:20:02 bastion sshd[914]: Disconnected from invalid user admin 203.0.113.11 port 51236 [preauth]";
        let rec_pa = reg.parse_raw(Some("syslog"), ssh_preauth, ingest_now, 0);
        assert_eq!(rec_pa.class_uid, 3002);
        assert_eq!(rec_pa.payload.pointer("/activity_id").and_then(Value::as_i64), Some(1));
        assert_eq!(rec_pa.payload.pointer("/status_id").and_then(Value::as_i64), Some(2));
        assert_eq!(rec_pa.payload.pointer("/is_alert").and_then(Value::as_bool), Some(true));

        let ssh_auth_disc = "<38>Aug 18 12:20:03 bastion sshd[915]: Disconnected from authenticating user root 203.0.113.12 port 51237 [preauth]";
        let rec_ad = reg.parse_raw(Some("syslog"), ssh_auth_disc, ingest_now, 0);
        assert_eq!(rec_ad.payload.pointer("/activity_id").and_then(Value::as_i64), Some(1));
        assert_eq!(rec_ad.payload.pointer("/status_id").and_then(Value::as_i64), Some(2));

        // P1 #5: NXLog RDP EID 21/22 and Winlogbeat Security 4688 mentioning Sysmon64 must stay windows_event (NOT Sysmon!)
        let nxlog_rdp_22 = json!({
            "EventID": 22,
            "Channel": "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
            "ProviderName": "Microsoft-Windows-TerminalServices-LocalSessionManager",
            "Hostname": "SRV-RDP-01",
            "EventTime": "2026-08-18 12:20:04"
        })
        .to_string();
        assert_eq!(classify_raw(&nxlog_rdp_22).expect("rdp classified").source_type, "windows_event");
        let rec_rdp = reg.parse_raw(None, &nxlog_rdp_22, ingest_now, 0);
        assert_eq!(rec_rdp.class_uid, 0, "unknown Windows EID 22 in windows_event must be Base Event (not DNS or Auth)");
        assert_eq!(rec_rdp.event_time_ms, ts_ms("2026-08-18T12:20:04Z"), "NXLog space-separated timestamp must parse");

        let wlb_sysmon_cmd = json!({
            "@timestamp": "2026-08-18T12:20:05Z",
            "host": { "name": "WKS-01" },
            "winlog": {
                "event_id": 4688,
                "channel": "Security",
                "provider_name": "Microsoft-Windows-Security-Auditing",
                "event_data": {
                    "SubjectUserName": "attacker",
                    "NewProcessName": "C:\\Windows\\System32\\sc.exe",
                    "CommandLine": "sc.exe stop Sysmon64",
                    "NewProcessId": "0x500"
                }
            }
        })
        .to_string();
        assert_eq!(classify_raw(&wlb_sysmon_cmd).expect("wlb security classified").source_type, "windows_event");
        let rec_wlb_sc = reg.parse_raw(None, &wlb_sysmon_cmd, ingest_now, 0);
        assert_eq!(rec_wlb_sc.class_uid, 1007);
        assert_eq!(rec_wlb_sc.payload.pointer("/process/name").and_then(Value::as_str), Some("sc.exe"));

        // P1 #6: Azure Key Vault / App Gateway WAF / Entra RiskyUsers must NOT be hijacked into azure_activity
        let az_kv = json!({
            "time": "2026-08-18T12:20:06Z",
            "resourceId": "/SUBSCRIPTIONS/1111/RESOURCEGROUPS/RG/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/V1",
            "operationName": "SecretGet",
            "category": "AuditEvent",
            "callerIpAddress": "198.51.100.5"
        })
        .to_string();
        assert!(
            classify_raw(&az_kv).is_none_or(|c| c.source_type != "azure_activity"),
            "Key Vault AuditEvent must not be misrouted to azure_activity"
        );
        let az_waf = json!({
            "time": "2026-08-18T12:20:07Z",
            "resourceId": "/SUBSCRIPTIONS/1111/RESOURCEGROUPS/RG/PROVIDERS/MICROSOFT.NETWORK/APPLICATIONGATEWAYS/GW1",
            "operationName": "ApplicationGatewayFirewall",
            "category": "ApplicationGatewayFirewallLog"
        })
        .to_string();
        assert!(
            classify_raw(&az_waf).is_none_or(|c| c.source_type != "azure_activity"),
            "App Gateway WAF log must not be misrouted to azure_activity"
        );

        // P2 #7: Unknown Windows Event ID (System 7036) in windows_event JSON -> Base Event (class 0), NOT Auth 3002
        let win_7036 = json!({
            "event_id": 7036,
            "channel": "System",
            "computer": "SRV-01",
            "timestamp": "2026-08-18T12:20:08Z",
            "event_data": { "param1": "Windows Update", "param2": "running" }
        })
        .to_string();
        let rec_7036 = reg.parse_raw(Some("windows_event"), &win_7036, ingest_now, 0);
        assert_eq!(rec_7036.class_uid, 0);

        // P2 #8: Kernel netfilter ICMP error must NOT let embedded `[SRC=... DST=8.8.8.8]` overwrite outer DST/PROTO
        let icmp_nf = "<4>Aug 18 12:20:09 fw01 kernel: [UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.1 DST=10.0.0.5 PROTO=ICMP TYPE=3 CODE=3 [SRC=10.0.0.5 DST=8.8.8.8 PROTO=UDP SPT=51234 DPT=53]";
        let rec_icmp = reg.parse_raw(Some("syslog"), icmp_nf, ingest_now, 0);
        assert_eq!(rec_icmp.class_uid, 4001);
        assert_eq!(rec_icmp.payload.pointer("/src_endpoint/ip").and_then(Value::as_str), Some("198.51.100.1"));
        assert_eq!(rec_icmp.payload.pointer("/dst_endpoint/ip").and_then(Value::as_str), Some("10.0.0.5"));
        assert!(rec_icmp.payload.pointer("/dst_endpoint/port").is_none(), "embedded UDP port 53 must not leak onto outer ICMP");
        assert_eq!(rec_icmp.payload.pointer("/connection_info/protocol_name").and_then(Value::as_str), Some("icmp"));

        // P2 #9: Sophos "Login security settings were changed by admin from CLI" must NOT become Logon with ip="c"
        let sophos_cfg = r#"device_name="SFW" date=2026-08-18 time=12:20:10 timezone="UTC" log_type="Event" log_component="Admin" log_subtype="System" status="Successful" user_name="admin" message="Login security settings were changed by admin from CLI""#;
        let rec_scfg = reg.parse_raw(Some("sophos"), sophos_cfg, ingest_now, 0);
        assert_eq!(rec_scfg.class_uid, 0, "Sophos admin settings change must not become Auth 3002");

        // P2 #10 & #11: Zeek SSL `subject`/`issuer` fallback + 3-part Kerberos principal split on last `/`
        let zeek_ssl_short = json!({
            "_path": "ssl",
            "ts": 1787055611.0,
            "id.orig_h": "10.0.0.10",
            "id.resp_h": "198.51.100.88",
            "version": "TLSv13",
            "subject": "CN=short.example.com",
            "issuer": "CN=ShortCA"
        })
        .to_string();
        let rec_zss = reg.parse_raw(Some("zeek"), &zeek_ssl_short, ingest_now, 0);
        assert_eq!(rec_zss.payload.pointer("/tls/certificate/subject").and_then(Value::as_str), Some("CN=short.example.com"));
        assert_eq!(rec_zss.payload.pointer("/tls/certificate/issuer").and_then(Value::as_str), Some("CN=ShortCA"));

        let zeek_krb3 = json!({
            "_path": "kerberos",
            "ts": 1787055612.0,
            "id.orig_h": "10.0.0.10",
            "id.resp_h": "10.0.0.2",
            "client": "host/dc01.corp.local/CORP.LOCAL",
            "service": "krbtgt/CORP.LOCAL",
            "success": true
        })
        .to_string();
        let rec_zk3 = reg.parse_raw(Some("zeek"), &zeek_krb3, ingest_now, 0);
        assert_eq!(rec_zk3.payload.pointer("/user/name").and_then(Value::as_str), Some("host/dc01.corp.local"));
        assert_eq!(rec_zk3.payload.pointer("/user/domain").and_then(Value::as_str), Some("CORP.LOCAL"));

        // P2 #10b: SentinelOne v2.1 threatInfo.fileSize
        let s1_size = json!({
            "threatInfo": {
                "threatId": "thr-size",
                "threatName": "bad.exe",
                "filePath": "C:\\bad.exe",
                "fileSize": 98765,
                "createdAt": "2026-08-18T12:20:13Z"
            },
            "agentRealtimeInfo": { "agentComputerName": "S1-SIZE" }
        })
        .to_string();
        let rec_s1s = reg.parse_raw(Some("sentinelone"), &s1_size, ingest_now, 0);
        assert_eq!(rec_s1s.payload.pointer("/evidences/0/file/size").and_then(Value::as_i64), Some(98765));

        // P2 #12: M365 group member prefers Type 5 UPN even when it appears after Target[1]
        let m365_t5 = json!({
            "CreationTime": "2026-08-18T12:20:14",
            "Operation": "Add member to group.",
            "Workload": "AzureActiveDirectory",
            "UserId": "admin@contoso.com",
            "ObjectId": "Admins",
            "Target": [
                { "ID": "Admins", "Type": 4 },
                { "ID": "aaa-guid-1111", "Type": 2 },
                { "ID": "new@contoso.com", "Type": 5 }
            ]
        })
        .to_string();
        let rec_m3_t5 = reg.parse_raw(Some("microsoft_365"), &m365_t5, ingest_now, 0);
        assert_eq!(rec_m3_t5.payload.pointer("/user/name").and_then(Value::as_str), Some("new@contoso.com"));

        // P2 #13: GitHub PAT access_revoked (activity_id=19) & request_denied (status_id=2) & float @timestamp
        let gh_rev = json!({
            "@timestamp": 1787055615.5,
            "action": "personal_access_token.access_revoked",
            "actor": "admin"
        })
        .to_string();
        let rec_ghr = reg.parse_raw(Some("github_audit"), &gh_rev, ingest_now, 0);
        assert_eq!(rec_ghr.class_uid, 3007);
        assert_eq!(rec_ghr.payload.pointer("/activity_id").and_then(Value::as_i64), Some(19));
        assert_eq!(rec_ghr.event_time_ms, 1_787_055_615_500);

        let gh_den = json!({
            "@timestamp": "not-a-date",
            "created_at": 1787055616000i64,
            "action": "personal_access_token.request_denied",
            "actor": "admin"
        })
        .to_string();
        let rec_ghd = reg.parse_raw(Some("github_audit"), &gh_den, ingest_now, 0);
        assert_eq!(rec_ghd.payload.pointer("/status_id").and_then(Value::as_i64), Some(2));
        assert_eq!(rec_ghd.event_time_ms, 1_787_055_616_000);

        // P2 #14: CloudTrail StartQuery with readOnly=true -> Read (2), StopLogging -> Update (3)
        let ct_ro = json!({
            "eventVersion": "1.08",
            "eventTime": "2026-08-18T12:20:17Z",
            "eventSource": "logs.amazonaws.com",
            "eventName": "StartQuery",
            "awsRegion": "us-east-1",
            "sourceIPAddress": "198.51.100.1",
            "readOnly": true,
            "userIdentity": { "type": "IAMUser", "userName": "analyst" }
        })
        .to_string();
        let rec_ctro = reg.parse_raw(Some("aws_cloudtrail"), &ct_ro, ingest_now, 0);
        assert_eq!(rec_ctro.payload.pointer("/activity_id").and_then(Value::as_i64), Some(2));

        let ct_stop = json!({
            "eventVersion": "1.08",
            "eventTime": "2026-08-18T12:20:18Z",
            "eventSource": "cloudtrail.amazonaws.com",
            "eventName": "StopLogging",
            "awsRegion": "us-east-1",
            "sourceIPAddress": "198.51.100.1",
            "readOnly": false,
            "userIdentity": { "type": "IAMUser", "userName": "attacker" }
        })
        .to_string();
        let rec_ctstop = reg.parse_raw(Some("aws_cloudtrail"), &ct_stop, ingest_now, 0);
        assert_eq!(rec_ctstop.payload.pointer("/activity_id").and_then(Value::as_i64), Some(3));

        // P2 #15: Successful Azure Activity call must NOT populate api.response.error
        let az_ok = json!({
            "time": "2026-08-18T12:20:19Z",
            "resourceId": "/SUBSCRIPTIONS/1111/RESOURCEGROUPS/RG/PROVIDERS/MICROSOFT.COMPUTE/VIRTUALMACHINES/VM1",
            "operationName": "Microsoft.Compute/virtualMachines/write",
            "category": "Administrative",
            "resultType": "Success",
            "resultSignature": "Succeeded.Created"
        })
        .to_string();
        let rec_azok = reg.parse_raw(Some("azure_activity"), &az_ok, ingest_now, 0);
        assert!(rec_azok.payload.pointer("/api/response/error").is_none());
        assert_eq!(rec_azok.payload.pointer("/api/response/message").and_then(Value::as_str), Some("Succeeded.Created"));

        // P2 #16: Fortinet non-ISO country name preserved in unmapped.dst_country_raw
        let fg_ru = r#"date=2026-08-18 time=12:20:20 tz="+0000" devname="FG1" devid="FG1" logid="0000000013" type="traffic" subtype="forward" action="accept" srcip="10.0.0.5" dstip="198.51.100.9" dstcountry="Russian Federation""#;
        let rec_fgru = reg.parse_raw(Some("fortinet"), fg_ru, ingest_now, 0);
        assert!(rec_fgru.payload.pointer("/dst_endpoint/location/country").is_none());
        assert_eq!(rec_fgru.payload.pointer("/unmapped/dst_country_raw").and_then(Value::as_str), Some("Russian Federation"));

        // P2 #17: Sysmon EID 7 ImageLoad DLL hash must NOT land on acting process (chrome.exe)
        let sysmon_e7 = json!({
            "event_id": 7,
            "computer": "WKS-10",
            "timestamp": "2026-08-18T12:20:21Z",
            "event_data": {
                "Image": "C:\\Program Files\\Google\\Chrome\\chrome.exe",
                "ProcessId": "2000",
                "ImageLoaded": "C:\\Temp\\evil.dll",
                "Hashes": "SHA256=deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
            }
        })
        .to_string();
        let rec_e7 = reg.parse_raw(Some("windows_sysmon"), &sysmon_e7, ingest_now, 0);
        assert!(
            rec_e7.payload.pointer("/actor/process/file/hashes").is_none(),
            "EID 7 DLL hash must not be attributed to acting process chrome.exe"
        );
        assert!(
            rec_e7.payload.pointer("/module/file/hashes/0/value").is_some(),
            "EID 7 DLL hash must stay on module.file.hashes"
        );

        // P2 #18: Naive ISO-8601 syslog (no timezone suffix) parses as 3002 with timestamp
        let naive_iso = "2026-08-18T12:20:22 web01 sshd[423]: Accepted password for eve from 10.1.2.5 port 51002 ssh2";
        assert_eq!(classify_raw(naive_iso).expect("naive iso classified").source_type, "syslog");
        let rec_niso = reg.parse_raw(None, naive_iso, ingest_now, 0);
        assert_eq!(rec_niso.class_uid, 3002);
        assert_eq!(rec_niso.event_time_ms, ts_ms("2026-08-18T12:20:22Z"));
    }

    // -------------------------------------------------------------------------
    // 19. Fable Round 2 Adversarial & Regression Checks (P1 #1, P2 #2–#6, P3s)
    // -------------------------------------------------------------------------
    {
        // R2 P1 #1: Linear-time XML tag scanning — 1 MiB repeated `<EventXY` payloads must
        // NEVER trigger quadratic stalls in `classify_raw` (strictly < 500 ms even in debug).
        let big_bare = "<EventXY".repeat(128 * 1024); // 1 MiB
        let big_decl = format!("<?xml version=\"1.0\"?>{}", "<EventXY".repeat(128 * 1024));
        let big_syslog = format!("<38>Aug 18 12:00:00 h {}", "<EventXY".repeat(128 * 1024));
        let t0 = std::time::Instant::now();
        assert!(classify_raw(&big_bare).is_none());
        assert!(classify_raw(&big_decl).is_none());
        let _ = classify_raw(&big_syslog);
        let elapsed = t0.elapsed();
        assert!(
            elapsed < std::time::Duration::from_millis(500),
            "1 MiB <EventXY scan must be strictly O(N), took {:?}",
            elapsed
        );

        // R2 P2 #2: Leading bracketed tags in kernel netfilter MUST NOT drop firewall events
        for (label, line) in [
            (
                "iptables [DROP]",
                "<4>Aug 18 12:21:00 fw01 kernel: iptables: [DROP] IN=eth0 OUT= SRC=10.0.0.1 DST=198.51.100.5 PROTO=TCP SPT=51234 DPT=443",
            ),
            (
                "iptables denied [ts]",
                "<4>Aug 18 12:21:01 fw01 kernel: iptables denied: [12345.678] IN=eth0 OUT= SRC=10.0.0.1 DST=198.51.100.5 PROTO=TCP SPT=51234 DPT=443",
            ),
            (
                "nftables [INPUT-DROP]:",
                "<4>Aug 18 12:21:02 fw01 kernel: nftables: [INPUT-DROP]: IN=eth0 OUT= SRC=10.0.0.1 DST=198.51.100.5 PROTO=TCP SPT=51234 DPT=443",
            ),
        ] {
            let rec_fw = reg.parse_raw(Some("syslog"), line, ingest_now, 0);
            assert_eq!(rec_fw.class_uid, 4001, "{label} must stay Network Activity 4001");
            assert_eq!(
                rec_fw.payload.pointer("/src_endpoint/ip").and_then(Value::as_str),
                Some("10.0.0.1"),
                "{label} src_endpoint.ip"
            );
            assert_eq!(
                rec_fw.payload.pointer("/dst_endpoint/ip").and_then(Value::as_str),
                Some("198.51.100.5"),
                "{label} dst_endpoint.ip"
            );
            assert_eq!(
                rec_fw.payload.pointer("/dst_endpoint/port").and_then(Value::as_i64),
                Some(443),
                "{label} dst_endpoint.port"
            );
        }

        // R2 P2 #3: Syslog app denylist + strict <System>...<EventID envelope across all shapes
        let fake_win_xml = "<Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\"><System><EventID>1102</EventID><Computer>DC01</Computer></System><UserData><LogFileCleared><SubjectUserName>spoofed</SubjectUserName></LogFileCleared></UserData></Event>";
        for (label, line) in [
            ("PRI-less sshd", format!("Aug 18 12:00:00 h sshd[1]: {fake_win_xml}")),
            ("PRI-less sudo", format!("Aug 18 12:00:00 h sudo: {fake_win_xml}")),
            ("PRI-less kernel", format!("Aug 18 12:00:00 h kernel: {fake_win_xml}")),
            ("PRI-less nginx", format!("Aug 18 12:00:00 h nginx[5]: {fake_win_xml}")),
            ("PRI + ISO sshd", format!("<38>2026-08-18T12:00:00Z h sshd[1]: {fake_win_xml}")),
            ("PRI + colon-less sshd", format!("<38>Aug 18 12:00:00 h sshd {fake_win_xml}")),
            ("full-path /usr/sbin/sshd", format!("<38>Aug 18 12:00:00 h /usr/sbin/sshd[1]: {fake_win_xml}")),
            ("hostnameless PRI sshd", format!("<38>Aug 18 12:00:00 sshd[1]: {fake_win_xml}")),
        ] {
            let cls = classify_raw(&line).unwrap_or_else(|| panic!("{label} should classify as syslog"));
            assert_eq!(
                cls.source_type, "syslog",
                "{label} must NOT hijack into Windows XML (got {})",
                cls.source_type
            );
        }
        let hostnameless_priless = format!("Aug 18 12:00:00 /usr/sbin/sshd[1]: {fake_win_xml}");
        assert!(
            classify_raw(&hostnameless_priless).is_none_or(|c| c.source_type == "syslog"),
            "hostnameless PRI-less full-path sshd must NOT hijack into Windows XML"
        );
        // R3 P3 #1: Windows XML with newline/tab after `<Event` and explicit `windows_event` hint
        // must disambiguate to `windows_event_xml`, NOT `windows_event_text`.
        let nl_win_xml = "<Event\nxmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\"><System><EventID>4624</EventID><TimeCreated SystemTime=\"2026-08-18T12:24:00Z\"/><Computer>DC01</Computer></System><EventData><Data Name=\"TargetUserName\">jdoe</Data><Data Name=\"LogonType\">10</Data></EventData></Event>";
        let rec_nlxml = reg.parse_raw(Some("windows_event"), nl_win_xml, ingest_now, 0);
        assert_eq!(rec_nlxml.class_uid, 3002, "newline after <Event must route to windows_event_xml");
        assert_eq!(rec_nlxml.event_time_ms, ts_ms("2026-08-18T12:24:00Z"));
        assert_eq!(rec_nlxml.payload.pointer("/user/name").and_then(Value::as_str), Some("jdoe"));
        // Plain schema URL without ordered <System>...<EventID must NOT route to windows_event_xml
        let no_sys_xml = "<13>Aug 18 12:00:00 h customapp <Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\">not real</Event>";
        assert!(
            classify_raw(no_sys_xml).is_none_or(|c| c.source_type != "windows_event"),
            "syslog XML missing <System><EventID> must not route to windows_event"
        );

        // R2 P2 #4 + P3: Flat NXLog Sysmon EID 1 JSON (no EventData wrapper) + naive T timestamp
        let flat_sysmon = json!({
            "EventID": 1,
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "SourceName": "Microsoft-Windows-Sysmon",
            "Hostname": "WKS-NX-01",
            "RecordNumber": 5001,
            "EventTime": "2026-08-18T12:25:00",
            "Image": "C:\\Windows\\System32\\cmd.exe",
            "CommandLine": "cmd.exe /c whoami",
            "ProcessId": 4321,
            "ProcessGuid": "{1111-2222}",
            "ParentImage": "C:\\Windows\\explorer.exe",
            "ParentCommandLine": "explorer.exe",
            "ParentProcessId": 1200,
            "User": "CORP\\alice",
            "Hashes": "SHA256=deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
        })
        .to_string();
        assert_eq!(
            classify_raw(&flat_sysmon).expect("flat nxlog sysmon classified").source_type,
            "windows_sysmon"
        );
        let rec_fs = reg.parse_raw(None, &flat_sysmon, ingest_now, 0);
        assert_eq!(rec_fs.class_uid, 1007);
        assert_eq!(rec_fs.event_time_ms, ts_ms("2026-08-18T12:25:00Z"));
        assert_eq!(rec_fs.payload.pointer("/process/name").and_then(Value::as_str), Some("cmd.exe"));
        assert_eq!(
            rec_fs.payload.pointer("/process/cmd_line").and_then(Value::as_str),
            Some("cmd.exe /c whoami")
        );
        assert_eq!(rec_fs.payload.pointer("/process/pid").and_then(Value::as_i64), Some(4321));
        assert_eq!(rec_fs.payload.pointer("/actor/user/name").and_then(Value::as_str), Some("alice"));
        assert_eq!(
            rec_fs.payload.pointer("/process/parent_process/name").and_then(Value::as_str),
            Some("explorer.exe")
        );

        // R3 P2 #2: Sysmon EventData.UtcTime (always UTC) MUST win over a zoneless local
        // envelope timestamp (`timestamp` / `EventTime`) so UTC-5 hosts aren't shifted 5 hours.
        let sysmon_local_vs_utc = json!({
            "event_id": 1,
            "computer": "WKS-EST-01",
            "timestamp": "2026-08-18 07:25:00",
            "event_data": {
                "UtcTime": "2026-08-18 12:25:00.123",
                "Image": "C:\\Windows\\System32\\whoami.exe",
                "CommandLine": "whoami",
                "ProcessId": "9001",
                "User": "CORP\\bob"
            }
        })
        .to_string();
        let rec_utcpref = reg.parse_raw(Some("windows_sysmon"), &sysmon_local_vs_utc, ingest_now, 0);
        assert_eq!(
            rec_utcpref.event_time_ms,
            ts_ms("2026-08-18T12:25:00.123Z"),
            "Sysmon UtcTime must take precedence over zoneless local timestamp"
        );
        let flat_local_vs_utc = json!({
            "EventID": 1,
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "Hostname": "WKS-EST-02",
            "EventTime": "2026-08-18T07:25:00",
            "UtcTime": "2026-08-18 12:25:00.123",
            "Image": "C:\\Windows\\System32\\whoami.exe",
            "CommandLine": "whoami",
            "ProcessId": 9002,
            "User": "CORP\\bob"
        })
        .to_string();
        let rec_flat_utcpref = reg.parse_raw(None, &flat_local_vs_utc, ingest_now, 0);
        assert_eq!(
            rec_flat_utcpref.event_time_ms,
            ts_ms("2026-08-18T12:25:00.123Z"),
            "Flat NXLog Sysmon UtcTime must take precedence over zoneless EventTime"
        );

        // R2 P2 #5: Sophos admin signed out / log out -> Logoff (2); banner updated -> Base Event (0)
        let sophos_signed_out = r#"device_name="SFW" date=2026-08-18 time=12:26:00 timezone="UTC" log_type="Event" log_component="Admin" log_subtype="Admin" status="Successful" user_name="admin" message="User admin signed out""#;
        let rec_sso = reg.parse_raw(Some("sophos"), sophos_signed_out, ingest_now, 0);
        assert_eq!(rec_sso.class_uid, 3002);
        assert_eq!(rec_sso.payload.pointer("/activity_id").and_then(Value::as_i64), Some(2));

        let sophos_log_out = r#"device_name="SFW" date=2026-08-18 time=12:26:01 timezone="UTC" log_type="Event" log_component="Admin" log_subtype="Admin" status="Successful" user_name="admin" message="Admin log out from 10.1.1.5""#;
        let rec_slo = reg.parse_raw(Some("sophos"), sophos_log_out, ingest_now, 0);
        assert_eq!(rec_slo.class_uid, 3002);
        assert_eq!(rec_slo.payload.pointer("/activity_id").and_then(Value::as_i64), Some(2));
        assert_eq!(rec_slo.payload.pointer("/src_endpoint/ip").and_then(Value::as_str), Some("10.1.1.5"));

        let sophos_banner = r#"device_name="SFW" date=2026-08-18 time=12:26:02 timezone="UTC" log_type="Event" log_component="Admin" log_subtype="Admin" status="Successful" user_name="admin" message="Admin log in banner was updated""#;
        let rec_sb = reg.parse_raw(Some("sophos"), sophos_banner, ingest_now, 0);
        assert_eq!(rec_sb.class_uid, 0, "Admin log in banner update must stay Base Event 0");

        // R3 P3 #2: Sophos failed admin logins mentioning "disabled"/"policy"/"policyadmin" stay 3002 Failure
        for (label, msg) in [
            ("account disabled", "User policyadmin login failed: account is disabled"),
            ("blocked by policy", "User admin failed to login: blocked by policy"),
        ] {
            let line = format!(
                r#"device_name="SFW" date=2026-08-18 time=12:26:03 timezone="UTC" log_type="Event" log_component="Admin" log_subtype="Authentication" status="Failed" user_name="policyadmin" message="{msg}""#
            );
            let rec_sf = reg.parse_raw(Some("sophos"), &line, ingest_now, 0);
            assert_eq!(rec_sf.class_uid, 3002, "{label} must stay Auth 3002");
            assert_eq!(rec_sf.payload.pointer("/status_id").and_then(Value::as_i64), Some(2), "{label} status_id=2");
        }

        // R2 P2 #6 + R3 P2 #1: GitHub real PAT action names (exact match, no substring collisions)
        for (action, expected_act) in [
            ("personal_access_token.access_granted", 18),
            ("personal_access_token.create", 18),
            ("personal_access_token.credential_regenerated", 18),
            ("personal_access_token.access_revoked", 19),
            ("personal_access_token.destroy", 19),
            ("personal_access_token.credential_revoked", 19),
            ("personal_access_token.request_created", 99),
            ("personal_access_token.request_denied", 99),
            ("personal_access_token.expiration_limit_set", 2),
            ("personal_access_token.expiration_limit_unset", 2),
            ("personal_access_token.auto_approve_grant_requests_enabled", 2),
            ("personal_access_token.auto_approve_grant_requests_disabled", 2),
        ] {
            let gh_ev = json!({
                "@timestamp": 1787056000000i64,
                "action": action,
                "actor": "admin"
            })
            .to_string();
            let rec_gh = reg.parse_raw(Some("github_audit"), &gh_ev, ingest_now, 0);
            assert_eq!(rec_gh.class_uid, 3007, "{action} class_uid");
            assert_eq!(
                rec_gh.payload.pointer("/activity_id").and_then(Value::as_i64),
                Some(expected_act),
                "{action} expected activity_id={expected_act}"
            );
        }

        // R2 P3: CyberArk JSON containing "CEF:" text must stay JSON (not hijack to CEF)
        let ca_json_with_cef = json!({
            "timestamp": "2026-08-18T12:27:00Z",
            "action": "Retrieve password",
            "user": "alice",
            "target_user": "svc_sql",
            "src": "10.1.1.5",
            "message": "Forwarded from CEF:0|CyberArk|Vault|12.6|1|Ignored|1|suser=hijacked"
        })
        .to_string();
        let rec_caj = reg.parse_raw(Some("cyberark"), &ca_json_with_cef, ingest_now, 0);
        assert_eq!(rec_caj.class_uid, 6003);
        assert_eq!(rec_caj.payload.pointer("/actor/user/name").and_then(Value::as_str), Some("alice"));
        assert_eq!(rec_caj.payload.pointer("/src_endpoint/ip").and_then(Value::as_str), Some("10.1.1.5"));

        // R2 P3: Azure Activity resultType "Accept" -> status_id=1 (Success)
        let az_accept = json!({
            "time": "2026-08-18T12:28:00Z",
            "resourceId": "/SUBSCRIPTIONS/1111/RESOURCEGROUPS/RG/PROVIDERS/MICROSOFT.COMPUTE/VIRTUALMACHINES/VM1",
            "operationName": "Microsoft.Compute/virtualMachines/write",
            "category": "Administrative",
            "resultType": "Accept"
        })
        .to_string();
        let rec_aza = reg.parse_raw(Some("azure_activity"), &az_accept, ingest_now, 0);
        assert_eq!(rec_aza.payload.pointer("/status_id").and_then(Value::as_i64), Some(1));
    }
}
