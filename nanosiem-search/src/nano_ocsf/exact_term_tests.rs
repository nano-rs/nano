// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6318: `npl_exact_term` against real rows. A value that names an address
//! range (`0.0.0.0/0`) must match only events that carry that very text, never
//! the addresses inside the range, on every path that runs nPL here: the
//! engine's own scan, DuckDB, and the real-time rule matcher (its own parser).

use std::sync::Arc;

use chrono::{TimeZone, Utc};
use nano_spool::detection::{Tier0DetectionEngine, Tier0RuleSpec};
use nano_spool::storage::{ManifestCoordinator, ManifestSegmentEntry, SegmentWriter, WriterConfig};
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
use nanosiem_core::auth::ScopeSet;
use nanosiem_core::query::npl_exact_term;
use nanosiem_core::{SearchRequest, TimeRangeInput};

use super::adapter::compile_core_query;
use super::backend::NanoOcsfBackend;

const NOW_MS: i64 = 1_767_550_000_000;
const FIELD: &str = "src_endpoint.ip";

const ADDRESSES: &[&str] = &["10.0.0.5", "8.8.8.8", "0.0.0.0", "2001:db8::1", "::ffff:10.0.0.9", "::1"];

const RANGES: &[&str] = &[
    "0.0.0.0/0",
    "10.0.0.0/8",
    "10.0.0.5/32",
    "10.0.0.0/08",
    "10.0.0.0/+8",
    "::/0",
    "2001:db8::/32",
    "2001:DB8::/32",
    "::ffff:0.0.0.0/96",
    "::ffff:10.0.0.0/104",
    " 0.0.0.0/0 ",
    "0.0.0.0 / 0",
    "\u{a0}::/0",
];

const SLASHES: &[&str] = &[
    "a/b",
    "/usr/bin/id",
    "https://e.example/p?q=1/2",
    "10.0.0.5/index.html",
    "10.0.0.0/99",
    "10.0.0.0/8/x",
    "\\\\files\\share/x",
];

fn record(i: usize, ip: &str) -> OcsfRecord {
    let at = NOW_MS - 10_000 + i as i64;
    OcsfRecord {
        id: mint_uuidv8(at, 4001, 1, i as _),
        event_time_ms: at,
        ingest_time_ms: at + 1,
        class_uid: 4001,
        ocsf_version: OcsfVersion::V1_10,
        source_type_id: 1,
        source_type: "fw".to_string(),
        wire_bytes: 128,
        payload: serde_json::json!({ "class_uid": 4001, "src_endpoint": { "ip": ip } }),
        matched_rule_ids: Vec::new(),
    }
}

struct Rows {
    dir: std::path::PathBuf,
    backend: Arc<NanoOcsfBackend>,
    records: Vec<OcsfRecord>,
}

impl Rows {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("exact_term_{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let coord = ManifestCoordinator::open(&dir).unwrap();
        let records: Vec<_> =
            ADDRESSES.iter().chain(RANGES).chain(SLASHES).enumerate().map(|(i, v)| record(i, v)).collect();
        let config = WriterConfig { segment_id: "seg".into(), tenant_id: "default".into(), ..Default::default() };
        let meta = SegmentWriter::write_to_file(&dir.join("seg.seg"), records.clone(), config).unwrap();
        coord.commit_segment(ManifestSegmentEntry::from_meta(&meta, "seg.seg".into(), "l0"), None).unwrap();
        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        Self { dir, backend, records }
    }

    async fn search(&self, query: String) -> Vec<String> {
        let at = |ms| Utc.timestamp_millis_opt(ms).unwrap();
        let req = SearchRequest {
            query: query.clone(),
            time_range: TimeRangeInput::new(at(NOW_MS - 60_000), at(NOW_MS + 60_000)),
            limit: Some(100),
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
        };
        let found = self.backend.execute_search(&req, &ScopeSet::unrestricted()).await;
        let found = found.unwrap_or_else(|e| panic!("{query}: {e:?}"));
        values(found.results.iter().map(|r| r[FIELD].as_str().unwrap_or_else(|| panic!("{query}: {r}")).to_string()))
    }

    async fn scan(&self, term: &str) -> Vec<String> {
        self.search(format!("{term} | table {FIELD}")).await
    }

    /// `mode()` has no native form, so DuckDB runs the stages, the `where`
    /// included.
    async fn duckdb(&self, term: &str) -> Vec<String> {
        let query = format!("* | stats mode(source_type) as m, count as n by {FIELD} | where {term}");
        let plan = compile_core_query(&query, None, NOW_MS).unwrap();
        assert_eq!(plan.duckdb_stages.len(), 2, "{query} does not run in DuckDB: {plan:?}");
        self.search(query).await
    }

    fn realtime(&self, term: &str) -> Vec<String> {
        let rule = Tier0RuleSpec {
            rule_id: 1,
            rule_uid: "r1".into(),
            name: "r1".into(),
            tenant_id: None,
            npl_query: term.to_string(),
            class_uid_hint: None,
            severity: "high".into(),
            enabled: true,
        };
        let (engine, report) = Tier0DetectionEngine::with_rules(vec![rule]).unwrap();
        assert_eq!((report.loaded, report.errors.len()), (1, 0), "{term}: {report:?}");
        let hit = |r: &&OcsfRecord| !engine.evaluate_batch(std::slice::from_ref(*r)).is_empty();
        let hits = self.records.iter().filter(hit);
        values(hits.map(|r| r.payload["src_endpoint"]["ip"].as_str().unwrap().to_string()))
    }
}

fn values(found: impl Iterator<Item = String>) -> Vec<String> {
    let mut found: Vec<_> = found.collect();
    found.sort();
    found.dedup();
    found
}

/// The stored values equal to `value`, ignoring ASCII case as `=` does.
fn same(value: &str) -> Vec<String> {
    values(ADDRESSES.iter().chain(RANGES).chain(SLASHES).filter(|v| v.eq_ignore_ascii_case(value)).map(|v| v.to_string()))
}

#[tokio::test]
async fn an_exact_term_for_a_range_matches_no_address() {
    let rows = Rows::new();
    // The plain form is a range on all three paths, or this test proves nothing.
    for plain in ["src_endpoint.ip=\"0.0.0.0/0\"", "src_endpoint.ip IN (\"0.0.0.0/0\")"] {
        for (path, found) in
            [("scan", rows.scan(plain).await), ("duckdb", rows.duckdb(plain).await), ("realtime", rows.realtime(plain))]
        {
            assert!(found.contains(&"8.8.8.8".to_string()), "{path} {plain}: {found:?}");
        }
    }
    let mut wrong = Vec::new();
    for value in RANGES.iter().chain(SLASHES).chain(&ADDRESSES[..2]) {
        let term = npl_exact_term(FIELD, value).unwrap();
        for (path, found) in
            [("scan", rows.scan(&term).await), ("duckdb", rows.duckdb(&term).await), ("realtime", rows.realtime(&term))]
        {
            if found != same(value) {
                wrong.push(format!("{path} {value:?} as {term}: {found:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    let _ = std::fs::remove_dir_all(&rows.dir);
}
