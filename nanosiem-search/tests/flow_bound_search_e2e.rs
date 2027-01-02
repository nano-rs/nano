// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6319: a flow search with a value from an event returns the events that
//! hold this value, and no others, whatever the value is. The fixture is written
//! by the flow binder's own test (`nanosiem-soar/src/flow/tests.rs`,
//! `the_engine_test_runs_what_the_binder_writes`): every nPL position a value
//! may be bound in, with wildcards, ranges, quotes and line breaks.

use std::collections::BTreeSet;
use std::sync::Arc;

use chrono::{TimeZone, Utc};
use nano_spool::storage::{ManifestCoordinator, ManifestSegmentEntry, SegmentWriter, WriterConfig};
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
use nanosiem_core::auth::ScopeSet;
use nanosiem_core::{SearchRequest, TimeRangeInput};
use nanosiem_search::nano_ocsf::backend::NanoOcsfBackend;
use serde_json::{json, Value};

const NOW_MS: i64 = 1_790_000_000_000;

fn text<'a>(row: &'a Value, field: &str) -> Option<&'a str> {
    row.get(field).or_else(|| row.pointer(&format!("/{}", field.replace('.', "/")))).and_then(Value::as_str)
}

fn request(query: &str) -> SearchRequest {
    SearchRequest {
        query: query.to_string(),
        time_range: TimeRangeInput::new(
            Utc.timestamp_millis_opt(NOW_MS - 60_000).unwrap(),
            Utc.timestamp_millis_opt(NOW_MS + 60_000).unwrap(),
        ),
        limit: Some(1000),
        offset: Some(0),
        include_sql: Some(false),
        skip_histogram: true,
        skip_field_stats: true,
        use_cache: false,
        table_view: false,
        request_id: None,
        async_mode: false,
        priority: None,
        dataset: None,
        deep_scan: None,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bound_value_returns_only_its_own_events() {
    let fixture: Value = serde_json::from_str(include_str!("fixtures/flow_bound_search.json")).unwrap();
    let users: Vec<&str> = fixture["values"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    let ips: Vec<String> = (0..users.len()).map(|i| format!("10.1.2.{}", i + 3)).collect();
    let dir = std::env::temp_dir().join(format!("flow_bound_{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let records = users.iter().zip(&ips).enumerate().map(|(i, (user, ip))| {
        let at = NOW_MS - 10_000 + i as i64;
        OcsfRecord {
            id: mint_uuidv8(at, 3002, 1, i as u64 + 1),
            event_time_ms: at,
            ingest_time_ms: at,
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "idp".into(),
            wire_bytes: 128,
            payload: json!({"class_uid": 3002, "actor": {"user": {"name": user}}, "src_endpoint": {"ip": ip}}),
            matched_rule_ids: Vec::new(),
        }
    });
    let segment = dir.join("flow.seg");
    let config = WriterConfig { segment_id: "flow".into(), tenant_id: "default".into(), ..Default::default() };
    let meta = SegmentWriter::write_to_file(&segment, records.collect::<Vec<_>>(), config).unwrap();
    ManifestCoordinator::open(&dir)
        .unwrap()
        .commit_segment(ManifestSegmentEntry::from_meta(&meta, "flow.seg".into(), "l0"), None)
        .unwrap();
    let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());

    // Control: written as plain text, the same values are patterns here.
    for (plain, field, matches) in [
        ("actor.user.name = \"svc*\"", "actor.user.name", 4),
        ("src_endpoint.ip = \"10.0.0.0/8\"", "src_endpoint.ip", ips.len()),
        ("src_endpoint.ip IN (\"10.0.0.0/8\")", "src_endpoint.ip", ips.len()),
        ("actor.user.name LIKE \"%\"", "actor.user.name", users.len()),
    ] {
        let found = backend.execute_search(&request(plain), &ScopeSet::unrestricted()).await.unwrap();
        let got: BTreeSet<&str> = found.results.iter().filter_map(|row| text(row, field)).collect();
        assert_eq!(got.len(), matches, "{plain}: {got:?}");
    }

    let mut wrong = Vec::new();
    let mut ran = 0;
    for case in fixture["cases"].as_array().unwrap() {
        let Some(query) = case["query"].as_str() else { continue };
        let (field, value) = (case["field"].as_str().unwrap(), case["value"].as_str().unwrap().to_lowercase());
        let request = request(query);
        let stored: Vec<&str> =
            if field == "src_endpoint.ip" { ips.iter().map(String::as_str).collect() } else { users.clone() };
        let expected: BTreeSet<&str> = stored
            .into_iter()
            .filter(|s| {
                let s = s.to_lowercase();
                match case["returns"].as_str().unwrap() {
                    "equal" => s == value,
                    "other" => s != value,
                    "containing" => s.contains(&value),
                    "starting" => s.starts_with(&value),
                    "ending" => s.ends_with(&value),
                    other => panic!("{other}"),
                }
            })
            .collect();
        ran += 1;
        match backend.execute_search(&request, &ScopeSet::unrestricted()).await {
            Ok(found) => {
                let got: BTreeSet<&str> = found.results.iter().filter_map(|row| text(row, field)).collect();
                if got != expected {
                    wrong.push(format!("{query:?}\n  {} rows, first {:?}\n     got {got:?}\n  wanted {expected:?}", found.results.len(), found.results.first()));
                }
            }
            Err(e) => wrong.push(format!("{query:?}: {e}")),
        }
    }
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(ran > 1000, "{ran}");
    assert!(wrong.is_empty(), "{} of {ran} wrong:\n{}", wrong.len(), wrong[..wrong.len().min(60)].join("\n"));
}
