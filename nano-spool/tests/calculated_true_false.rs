// SPDX-License-Identifier: AGPL-3.0-or-later

//! `eval same = (a = b) | where same = false`, and true/false fields of an event, must give the
//! same events on every path: Gear-1, DuckDB, real-time rules and cold Parquet.

use nano_spool::detection::{Tier0DetectionEngine, Tier0RuleSpec};
use nano_spool::query::cold_parquet_gear1::{
    execute_cold_parquet_files_direct, ColdGear1Config, ColdGear1Outcome,
};
use nano_spool::query::gear2_duckdb::export_records_to_parquet_bytes;
use nano_spool::query::{parse_and_optimize, DuckDbConfig, QueryEngine};
use nano_spool::storage::live_store::{write_segment_atomic_with_sidecar, ColdSegmentRef};
use nano_spool::storage::{ColdTierProvider, SegmentReader, WriterConfig};
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion, RbacScope};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;

const BASE: i64 = 1_790_000_000_000;

fn record(i: usize, uid: &str, class_uid: u32, source: &str, extra: Value) -> OcsfRecord {
    let t = BASE + i as i64 * 1000;
    let mut payload = json!({
        "class_uid": class_uid, "activity_id": 1, "time": t,
        "metadata": { "uid": uid, "version": "1.10.0", "log_source": source },
    });
    for (k, v) in extra.as_object().unwrap() {
        payload[k] = v.clone();
    }
    OcsfRecord {
        id: mint_uuidv8(t, class_uid, 1, 0xC000 + i as u64),
        event_time_ms: t,
        ingest_time_ms: t + 5,
        class_uid,
        ocsf_version: OcsfVersion::V1_10,
        source_type_id: class_uid as u16,
        source_type: source.into(),
        wire_bytes: payload.to_string().len(),
        payload,
        matched_rule_ids: Vec::new(),
    }
}

fn records() -> Vec<OcsfRecord> {
    let web = |url: Option<&str>, dst: Option<&str>| {
        let mut e = json!({ "src_endpoint": { "hostname": "ws-1", "ip": "10.0.0.5" } });
        if let Some(u) = url {
            e["http_request"] = json!({ "url": { "hostname": u, "url_string": format!("https://{u}/x") } });
        }
        if let Some(d) = dst {
            e["dst_endpoint"] = json!({ "hostname": d });
        }
        e
    };
    let proc = |name: &str, original: Option<&str>| {
        let mut e = json!({
            "device": { "hostname": "ws-2" },
            "process": { "name": name, "file": { "path": format!("C:\\Temp\\{name}") } },
        });
        if let Some(o) = original {
            e["unmapped"] = json!({ "original_file_name": o });
        }
        e
    };
    let logon = |extra: Value| {
        let mut e = json!({ "user": { "name": "alice" } });
        for (k, v) in extra.as_object().unwrap() {
            e[k] = v.clone();
        }
        e
    };
    let rows = vec![
        ("web-same", 4002, "proxy", web(Some("d1.cloudfront.net"), Some("d1.cloudfront.net"))),
        ("web-differ", 4002, "proxy", web(Some("bank.example"), Some("d1.cloudfront.net"))),
        ("web-no-url", 4002, "proxy", web(None, Some("d1.cloudfront.net"))),
        ("web-other", 4002, "proxy", web(Some("bank.example"), Some("shop.example"))),
        ("proc-same", 1007, "windows_sysmon", proc("cmd.exe", Some("cmd.exe"))),
        ("proc-renamed", 1007, "windows_sysmon", proc("svch0st.exe", Some("cmd.exe"))),
        ("proc-no-original", 1007, "windows_sysmon", proc("cmd.exe", None)),
        ("mfa-true", 3002, "okta", logon(json!({ "actor": { "session": { "is_mfa": true } } }))),
        ("mfa-false", 3002, "okta", logon(json!({ "actor": { "session": { "is_mfa": false } } }))),
        ("mfa-missing", 3002, "okta", logon(json!({}))),
        ("word-true", 6003, "app", json!({ "unmapped": { "word": "true" } })),
        ("word-false", 6003, "app", json!({ "unmapped": { "word": "false" } })),
        ("word-other", 6003, "app", json!({ "unmapped": { "word": "maybe" } })),
        ("word-missing", 6003, "app", json!({ "unmapped": { "other": "x" } })),
    ];
    rows.into_iter()
        .enumerate()
        .map(|(i, (uid, class, source, extra))| record(i, uid, class, source, extra))
        .collect()
}

fn uids(rows: &[BTreeMap<String, Value>]) -> String {
    let mut out: Vec<&str> = rows
        .iter()
        .map(|r| r["metadata.uid"].as_str().unwrap_or("?"))
        .collect();
    out.sort_unstable();
    out.join(",")
}

fn real_time(recs: &[OcsfRecord], query: &str) -> String {
    let spec = Tier0RuleSpec {
        rule_id: 1,
        rule_uid: "r".into(),
        name: "r".into(),
        tenant_id: None,
        npl_query: query.into(),
        class_uid_hint: None,
        severity: "low".into(),
        enabled: true,
    };
    let (engine, report) = Tier0DetectionEngine::with_rules(vec![spec]).unwrap();
    if report.loaded != 1 {
        return "scheduled only".into();
    }
    let mut out: Vec<&str> = engine
        .evaluate_batch(recs)
        .iter()
        .map(|m| recs[m.record_index].payload["metadata"]["uid"].as_str().unwrap())
        .collect();
    out.sort_unstable();
    out.join(",")
}

fn cases() -> Vec<(String, &'static str)> {
    let web = "class_uid=4002 | eval same = (http_request.url.hostname = dst_endpoint.hostname) | where same";
    let word = "class_uid=6003 | eval w = unmapped.word | where w";
    vec![
        (format!("{web} = true"), "web-same"),
        (format!("{web} != false"), "web-same"),
        (format!("{web} = false"), "web-differ,web-no-url,web-other"),
        (format!("{web} != true"), "web-differ,web-no-url,web-other"),
        (format!("{word} = true"), "word-true"),
        (format!("{word} = false"), "word-false"),
        ("class_uid=6003 | where unmapped.word = true".into(), "word-true"),
        ("class_uid=6003 | where unmapped.word = false".into(), "word-false"),
        ("class_uid=3002 | where actor.session.is_mfa = true".into(), "mfa-true"),
        ("class_uid=3002 | where actor.session.is_mfa = false".into(), "mfa-false"),
        ("class_uid=3002 actor.session.is_mfa = true".into(), "mfa-true"),
        ("class_uid=3002 | where is_mfa=true OR actor.session.is_mfa=true".into(), "mfa-true"),
        // The filters of the shipped rules.
        (
            r#"class_uid=4002 | where dst_endpoint.hostname CONTAINS "cloudfront.net" OR dst_endpoint.hostname CONTAINS "azureedge.net" | eval fronted_host_matches = (http_request.url.hostname = dst_endpoint.hostname) | where fronted_host_matches = false"#.into(),
            "web-differ,web-no-url",
        ),
        (
            r#"class_uid=1007 activity_id=1 | where unmapped.original_file_name != "" | eval name_matches_metadata = (process.name = unmapped.original_file_name) | where name_matches_metadata = false | where unmapped.original_file_name IN ("cmd.exe", "powershell.exe")"#.into(),
            "proc-renamed",
        ),
    ]
}

#[test]
fn a_true_or_false_filter_gives_the_same_events_on_every_path() {
    let dir = tempfile::tempdir().unwrap();
    let recs = records();
    // One segment per class, as in production.
    let mut segments = Vec::new();
    let mut cold = Vec::new();
    let mut by_class: BTreeMap<u32, Vec<OcsfRecord>> = BTreeMap::new();
    for r in &recs {
        by_class.entry(r.class_uid).or_default().push(r.clone());
    }
    for (class, rows) in by_class {
        let path = dir.path().join(format!("c{class}.parquet"));
        let bytes = export_records_to_parquet_bytes(&rows, "acme", &[], dir.path()).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        cold.push((
            path,
            ColdSegmentRef {
                segment_id: format!("c{class}"),
                object_key: format!("cold/c{class}.parquet"),
                object_uri: format!("file://c{class}.parquet"),
                provider: ColdTierProvider::Local,
                sha256: format!("{class:064}"),
                class_uid: class,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: BASE,
                max_event_time_ms: BASE + 1_000_000,
                row_count: rows.len() as u64,
                bytes: bytes.len() as u64,
                raw_wire_bytes: 1024,
                source_type_ids: vec![class as u16],
                source_type_names: BTreeMap::from([(class as u16, rows[0].source_type.clone())]),
                source_type_counts: BTreeMap::new(),
                tenant_ids: vec!["acme".into()],
                tiered_at_ms: BASE + 2_000_000,
                trailer_sha256: None,
            },
        ));
        let path = dir.path().join(format!("s{class}.seg"));
        let config = WriterConfig {
            segment_id: format!("s{class}"),
            tenant_id: "acme".into(),
            ..WriterConfig::default()
        };
        write_segment_atomic_with_sidecar(&path, rows, config).unwrap();
        segments.push(Arc::new(SegmentReader::open_local(&path).unwrap()));
    }
    let cold: Vec<_> = cold.iter().map(|(p, c)| (p.as_path(), c.clone())).collect();
    let engine = QueryEngine::new(DuckDbConfig::default());
    let scope = RbacScope {
        tenant_id: Some("acme".into()),
        ..RbacScope::default()
    };

    let mut wrong = Vec::new();
    for (query, expected) in cases() {
        let shown = format!("{query} | table metadata.uid");
        let (auto, _) = engine.execute_npl(&shown, &segments, &scope).unwrap();
        let (duck, _) = engine.execute_npl_forced_gear2(&shown, &segments, &scope).unwrap();
        let plan = parse_and_optimize(&shown).unwrap();
        let cold_out = execute_cold_parquet_files_direct(
            Some(&engine),
            &plan,
            &[],
            &cold,
            &scope,
            None,
            (None, None),
            None,
            &ColdGear1Config::default(),
            None,
        )
        .unwrap();
        let cold_uids = match cold_out {
            ColdGear1Outcome::Completed { result, .. } => uids(&result.into_query_result().rows),
            ColdGear1Outcome::FallbackToDuckDb { reason } => format!("not this path ({reason})"),
        };
        println!("{query}\n   expected {expected}");
        for (path, got) in [
            (auto.executed_gear.as_str(), uids(&auto.rows)),
            (duck.executed_gear.as_str(), uids(&duck.rows)),
            ("real-time", real_time(&recs, &query)),
            ("cold", cold_uids),
        ] {
            println!("   {path:<16} {got}");
            let skipped = got == "scheduled only" || got.starts_with("not this path");
            if !skipped && got != expected {
                wrong.push(format!("{path}: {query}: got [{got}], expected [{expected}]"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
