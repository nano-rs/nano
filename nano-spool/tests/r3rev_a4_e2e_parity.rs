// SPDX-License-Identifier: AGPL-3.0-or-later

//! Round 3 review, lane a4: end-to-end three-way parity on edge-case data.
//!
//! Segments are written so each probed column is homogeneous inside its stripe (all floats, all
//! strings, all ints), which keeps the column a plain scalar column and makes Gear-2 run its own
//! SQL for `| where` instead of the JSON (Tier-0 evaluator) fallback.
//! Paths: G1 = `execute_npl` (auto gear), G2 = `execute_npl_forced_gear2`, T0 = Tier-0
//! `evaluate_batch` on the in-flight records. Compared as the set of `metadata.uid`.
//!
//! Run: ftest r3rev_a4_e2e_parity 4000 900 -- --test-threads=1
#![allow(dead_code)]

use nano_spool::detection::{Tier0DetectionEngine, Tier0RuleSpec};
use nano_spool::query::{DuckDbConfig, QueryEngine};
use nano_spool::storage::live_store::write_segment_atomic_with_sidecar;
use nano_spool::storage::{SegmentReader, WriterConfig};
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion, RbacScope};
use serde_json::{json, Map, Value};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

const BASE: i64 = 1_790_000_000_000;

fn rec(i: usize, uid: &str, extra: Value) -> OcsfRecord {
    let t = BASE + i as i64 * 1000;
    let mut o = Map::new();
    o.insert("class_uid".into(), json!(1007));
    o.insert("category_uid".into(), json!(1));
    o.insert("activity_id".into(), json!(1));
    o.insert("time".into(), json!(t));
    o.insert(
        "metadata".into(),
        json!({ "uid": uid, "version": "1.10.0", "log_source": "r3a4" }),
    );
    if let Value::Object(m) = extra {
        for (k, v) in m {
            o.insert(k, v);
        }
    }
    let payload = Value::Object(o);
    let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
    OcsfRecord {
        id: mint_uuidv8(t, 1007, 1, 0xA400 + i as u64),
        event_time_ms: t,
        ingest_time_ms: t + 5,
        class_uid: 1007,
        ocsf_version: OcsfVersion::V1_10,
        source_type_id: 1,
        source_type: "r3a4".into(),
        payload,
        wire_bytes,
        matched_rule_ids: Vec::new(),
    }
}

fn segments_plan() -> Vec<(&'static str, Vec<(&'static str, Value)>)> {
    vec![
        (
            "flt",
            vec![
                ("f0.1", json!({ "bytes": 0.1, "user": {"name": "i"}, "process": {"name": "cafe"} })),
                ("f5.4", json!({ "bytes": 5.4, "user": {"name": "İ"}, "process": {"name": "café"} })),
                ("f5.5", json!({ "bytes": 5.5, "user": {"name": "ı"}, "process": {"name": "ΣΑΣ"} })),
                ("f5.6", json!({ "bytes": 5.6, "user": {"name": "I"}, "process": {"name": "σας"} })),
                ("f5.0", json!({ "bytes": 5.0, "user": {"name": "ß"}, "process": {"name": "١٢٣"} })),
                ("f1000", json!({ "bytes": 1000.0, "user": {"name": "SS"}, "process": {"name": "abc"} })),
                ("f-0", json!({ "bytes": -0.0, "user": {"name": "ẞ"}, "process": {"name": "ABC"} })),
            ],
        ),
        (
            "str",
            vec![
                ("s5.4", json!({ "bytes": "5.4", "user": {"name": "k"}, "process": {"name": "x"} })),
                ("s0x10", json!({ "bytes": "0x10", "user": {"name": "\u{212A}"}, "process": {"name": "y"} })),
                ("s1_000", json!({ "bytes": "1_000", "user": {"name": "Ｋ"}, "process": {"name": "z"} })),
                ("s007", json!({ "bytes": "007", "user": {"name": "K"}, "process": {"name": "w"} })),
                ("s5sp", json!({ "bytes": "5 ", "user": {"name": "kk"}, "process": {"name": "v"} })),
                ("s1e3", json!({ "bytes": "1e3", "user": {"name": "q"}, "process": {"name": "u"} })),
            ],
        ),
        (
            "int",
            vec![
                ("i5", json!({ "bytes": 5, "status_code": "0xC000006A", "unmapped": {"kubernetes": {"labels": {"app.kubernetes.io/name": "nginx"}}} })),
                ("i7", json!({ "bytes": 7, "status_code": "0x0", "unmapped": {"kubernetes": {"labels": {"app": {"kubernetes": {"io/name": "nginx"}}}}} })),
                ("i0", json!({ "bytes": 0, "status_code": "200", "http_response": {"code": 404} })),
                ("i2^53+1", json!({ "bytes": 9_007_199_254_740_993i64 })),
                ("imax", json!({ "bytes": i64::MAX })),
            ],
        ),
    ]
}

struct Ds {
    segs: Arc<Vec<Arc<SegmentReader>>>,
    recs: Arc<Vec<OcsfRecord>>,
}

fn build(dir: &std::path::Path) -> Ds {
    let mut segs = Vec::new();
    let mut all = Vec::new();
    let mut i = 0;
    for (sid, rows) in segments_plan() {
        let mut recs = Vec::new();
        for (uid, extra) in rows {
            recs.push(rec(i, uid, extra));
            i += 1;
        }
        all.extend(recs.iter().cloned());
        let path = dir.join(format!("{sid}.seg"));
        write_segment_atomic_with_sidecar(
            &path,
            recs,
            WriterConfig { segment_id: sid.into(), tenant_id: "acme".into(), ..WriterConfig::default() },
        )
        .unwrap();
        segs.push(Arc::new(SegmentReader::open_local(&path).unwrap()));
    }
    Ds { segs: Arc::new(segs), recs: Arc::new(all) }
}

fn scope() -> RbacScope {
    RbacScope { tenant_id: Some("acme".into()), allowed_source_type_ids: None, denied_source_type_ids: Vec::new(), segment_row_masks: None }
}

fn guarded<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static, secs: u64) -> Result<T, String> {
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .stack_size(16 << 20)
        .spawn(move || {
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
            let _ = tx.send(r.map_err(|p| {
                p.downcast_ref::<String>()
                    .cloned()
                    .or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
                    .unwrap_or_default()
            }));
        })
        .unwrap();
    match rx.recv_timeout(Duration::from_secs(secs)) {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(m)) => Err(format!("PANIC({m})")),
        Err(_) => Err("HANG".into()),
    }
}

fn uids_of(rows: &[std::collections::BTreeMap<String, Value>]) -> Result<Vec<String>, String> {
    let mut v = Vec::new();
    for r in rows {
        match r.get("metadata.uid").and_then(|x| x.as_str()) {
            Some(u) => v.push(u.to_string()),
            None => return Err(format!("row w/o metadata.uid: {:?}", r.keys().collect::<Vec<_>>())),
        }
    }
    v.sort();
    Ok(v)
}

fn gear(engine: &Arc<QueryEngine>, ds: &Ds, q: &str, forced: bool) -> String {
    let (e, s, q) = (engine.clone(), ds.segs.clone(), q.to_string());
    match guarded(
        move || {
            let r = if forced { e.execute_npl_forced_gear2(&q, &s, &scope()) } else { e.execute_npl(&q, &s, &scope()) };
            match r {
                Ok((qr, _)) => uids_of(&qr.rows).map(|u| format!("{} [{}]", u.join(","), qr.executed_gear)),
                Err(e) => Err(format!("ERR({})", format!("{e:#}").chars().take(140).collect::<String>())),
            }
        },
        30,
    ) {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => e,
        Err(e) => e,
    }
}

fn tier0(ds: &Ds, q: &str) -> String {
    let (recs, q) = (ds.recs.clone(), q.to_string());
    match guarded(
        move || {
            let spec = Tier0RuleSpec {
                rule_id: 1,
                rule_uid: "r3a4".into(),
                name: "r3a4".into(),
                tenant_id: None,
                npl_query: q,
                class_uid_hint: None,
                severity: "low".into(),
                enabled: true,
            };
            let (eng, rep) = Tier0DetectionEngine::with_rules(vec![spec]).map_err(|e| format!("ERR({e:#})"))?;
            if let Some(e) = rep.errors.first() {
                return Err(format!("ERR(load: {})", e.error.chars().take(120).collect::<String>()));
            }
            if rep.loaded != 1 {
                return Err("n/a(tier1)".to_string());
            }
            let mut u: Vec<String> = eng
                .evaluate_batch(&recs)
                .iter()
                .map(|m| recs[m.record_index].payload["metadata"]["uid"].as_str().unwrap().to_string())
                .collect();
            u.sort();
            Ok(u.join(","))
        },
        30,
    ) {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => e,
        Err(e) => e,
    }
}

fn strip_gear(s: &str) -> &str {
    s.split(" [").next().unwrap_or(s)
}

fn queries() -> Vec<String> {
    let w = |c: &str| format!("class_uid=1007 | where {c}");
    let mut q = vec![
        // numeric equality / ordering in a where stage (Gear-2 SQL TRY_CAST AS HUGEINT)
        w("bytes=0"),
        w("bytes=5"),
        w("bytes=6"),
        w("bytes=16"),
        w("bytes=1000"),
        w("bytes!=5"),
        w("bytes>5"),
        w("bytes<=5"),
        w("bytes>0"),
        w("bytes=9007199254740993"),
        w("bytes=9007199254740992"),
        w("bytes>9007199254740992"),
        w("bytes=9223372036854775807"),
        w("bytes=5 OR bytes=6"),
        w("bytes=7 OR bytes=8"),
        w("bytes=5.0 OR bytes=99"),
        w("bytes IN (7, 8)"),
        w("bytes IN (5.0, 99)"),
        w("bytes IN (0, 99)"),
        // Unicode case folding in a where stage
        w("user.name=\"i\""),
        w("user.name=\"I\""),
        w("user.name=\"İ\""),
        w("user.name=\"ss\""),
        w("user.name=\"k\""),
        w("user.name IN (\"i\", \"zz\")"),
        w("process.name=\"σας\""),
        w("process.name=\"ΣΑΣ\""),
        // regex dialect
        w("match(process.name, \"^\\\\w+$\")"),
        w("process.name=~\"^\\\\w+$\""),
        w("process.name=~\"^\\\\d+$\""),
        w("process.name=~\"(?<n>abc)\""),
        w("process.name=~\"(?-i)^ABC$\""),
        w("process.name=~\"^abc$\""),
        // the same predicates in the search clause (Rust scan filter everywhere)
        "class_uid=1007 bytes=0".into(),
        "class_uid=1007 bytes=5".into(),
        "class_uid=1007 bytes>5".into(),
        "class_uid=1007 bytes IN (7, 8)".into(),
        "class_uid=1007 user.name=\"i\"".into(),
        "class_uid=1007 process.name=/^\\w+$/".into(),
        // legacy alias that is also a real OCSF base attribute
        "status_code=\"0xC000006A\"".into(),
        "class_uid=1007 status_code=\"0xC000006A\"".into(),
        "class_uid=1007 | where status_code=\"0xC000006A\"".into(),
        "status_code=404".into(),
        // K8s-style keys with dots and slashes
        "unmapped.kubernetes.labels.app.kubernetes.io/name=nginx".into(),
        "unmapped.kubernetes.labels.\"app.kubernetes.io/name\"=nginx".into(),
        "class_uid=1007 | where 'unmapped.kubernetes.labels.app.kubernetes.io/name'=\"nginx\"".into(),
        // eval arithmetic edge cases filtered back to uids
        "class_uid=1007 | eval x=bytes/0 | where x=0".into(),
        "class_uid=1007 | eval x=bytes % 0 | where x=0".into(),
        "class_uid=1007 | eval x=bytes+1 | where x>9007199254740993".into(),
        "class_uid=1007 | eval x=bytes*2 | where x=10".into(),
        "class_uid=1007 | eval x=bytes*bytes | where x>1e30".into(),
        "class_uid=1007 | eval x=\"5\"+1 | where x=6".into(),
        "class_uid=1007 | eval x=bytes . \"\" | where x=\"5\"".into(),
        "class_uid=1007 | where isnull(user.name)".into(),
        "class_uid=1007 | where isnotnull(bytes) AND bytes>=5".into(),
        "class_uid=1007 | where like(user.name, \"%k%\")".into(),
        "class_uid=1007 | where cidr_match(\"10.0.0.0/8\", user.name)".into(),
    ];
    // Force Gear-2 via an extended aggregation-free stage that Gear-1 cannot run is not needed:
    // the forced path is measured directly.
    q.dedup();
    q
}

#[test]
fn r3_bug_e2e_three_way_edge_parity() {
    let dir = std::env::temp_dir().join(format!("r3a4_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let ds = build(&dir);
    let engine = Arc::new(QueryEngine::new(DuckDbConfig {
        memory_limit: "256MB".into(),
        threads: 2,
        ..DuckDbConfig::default()
    }));
    let mut tried = 0;
    let mut div = 0;
    for q in queries() {
        tried += 1;
        let g1 = gear(&engine, &ds, &q, false);
        let g2 = gear(&engine, &ds, &q, true);
        let t0 = tier0(&ds, &q);
        let t0_live = !t0.starts_with("n/a");
        let same = strip_gear(&g1) == strip_gear(&g2) && (!t0_live || strip_gear(&g1) == t0);
        if !same {
            div += 1;
        }
        println!(
            "{} {q}\n    G1={g1}\n    G2={g2}\n    T0={t0}",
            if same { "MATCH  " } else { "DIVERGE" }
        );
    }
    println!("R3A4 PARITY e2e: tried={tried} divergences={div}");
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(div, 0, "{div} of {tried} edge queries diverge across G1/G2/T0");
}

/// The same predicates after an `eval` stage, which keeps the `where` out of the scan filter, so
/// Gear-2 runs its own SQL (`filter_expr_to_duckdb_sql`) while Gear-1 / Tier-0 run Rust.
#[test]
fn r3_bug_e2e_where_after_eval_sql_path() {
    let dir = std::env::temp_dir().join(format!("r3a4_e2e2_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let ds = build(&dir);
    let engine = Arc::new(QueryEngine::new(DuckDbConfig {
        memory_limit: "256MB".into(),
        threads: 2,
        ..DuckDbConfig::default()
    }));
    let preds = [
        "y=0", "y=5", "y=6", "y=16", "y=1000", "y!=5", "y>5", "y<=5", "y>=5.5",
        "y=7 OR y=8", "y=5.0 OR y=99", "y IN (7, 8)", "y IN (5.0, 99)", "y IN (0, 99)",
        "y=9007199254740993", "y>9007199254740992",
    ];
    let upreds = [
        "u=\"i\"", "u=\"I\"", "u=\"İ\"", "u IN (\"i\", \"zz\")", "u=\"ss\"", "u=\"k\"",
        "p=\"σας\"", "p=\"ΣΑΣ\"", "p=~\"^\\\\w+$\"", "p=~\"^\\\\d+$\"", "p=~\"(?<n>abc)\"",
        "p=~\"(?x) a b c\"", "p=~\"[a-z--b]+\"", "p=~\"(?-i)^ABC$\"",
    ];
    let mut qs: Vec<String> = preds
        .iter()
        .map(|p| format!("class_uid=1007 | eval y=bytes | where {p}"))
        .collect();
    qs.extend(upreds.iter().map(|p| {
        format!("class_uid=1007 | eval u=user.name | eval p=process.name | where {p}")
    }));
    let (mut tried, mut div) = (0, 0);
    for q in qs {
        tried += 1;
        let g1 = gear(&engine, &ds, &q, false);
        let g2 = gear(&engine, &ds, &q, true);
        let t0 = tier0(&ds, &q);
        let t0_live = !t0.starts_with("n/a");
        let same = strip_gear(&g1) == strip_gear(&g2) && (!t0_live || strip_gear(&g1) == t0);
        if !same {
            div += 1;
        }
        println!(
            "{} {q}\n    G1={g1}\n    G2={g2}\n    T0={t0}",
            if same { "MATCH  " } else { "DIVERGE" }
        );
    }
    println!("R3A4 PARITY e2e-after-eval: tried={tried} divergences={div}");
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(div, 0, "{div} of {tried} after-eval where queries diverge across G1/G2/T0");
}

/// Auto gear selection: a `sort` without `head`, or `stats` after `eval`, routes the whole query
/// to Gear-2, so the Gear-2 SQL comparison rules reach ordinary searches (not only forced runs).
#[test]
fn r3_bug_auto_gear2_query_differs_from_gear1_equivalent() {
    let dir = std::env::temp_dir().join(format!("r3a4_e2e3_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let ds = build(&dir);
    let engine = Arc::new(QueryEngine::new(DuckDbConfig { memory_limit: "256MB".into(), threads: 2, ..DuckDbConfig::default() }));
    let pairs = [
        ("class_uid=1007 | eval y=bytes | where y=5", "class_uid=1007 | eval y=bytes | where y=5 | sort metadata.uid"),
        ("class_uid=1007 | eval y=bytes | where y>5", "class_uid=1007 | eval y=bytes | where y>5 | sort metadata.uid"),
        ("class_uid=1007 | eval y=bytes | where y IN (7, 8)", "class_uid=1007 | eval y=bytes | where y IN (7, 8) | sort metadata.uid"),
        ("class_uid=1007 | eval u=user.name | where u=\"i\"", "class_uid=1007 | eval u=user.name | where u=\"i\" | sort metadata.uid"),
    ];
    let mut div = 0;
    for (a, b) in pairs {
        let ga = gear(&engine, &ds, a, false);
        let gb = gear(&engine, &ds, b, false);
        let same = strip_gear(&ga) == strip_gear(&gb);
        if !same {
            div += 1;
        }
        println!("{} \n    {a}\n      -> {ga}\n    {b}\n      -> {gb}", if same { "MATCH  " } else { "DIVERGE" });
    }
    println!("R3A4 PARITY auto-gear: tried={} divergences={div}", pairs.len());
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(div, 0);
}

/// Wave 6B: grouped `stats` rows come out in group-key order (ascending, missing last) in
/// Gear-1 and Gear-2, identically on every run (they used to follow hash-map order).
#[test]
fn r3_stats_groups_come_out_in_key_order_in_every_gear() {
    let dir = std::env::temp_dir().join(format!("r3a4_e2e4_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let ds = build(&dir);
    let engine = Arc::new(QueryEngine::new(DuckDbConfig { memory_limit: "256MB".into(), threads: 2, ..DuckDbConfig::default() }));
    for q in [
        "class_uid=1007 | stats count by user.name",
        "class_uid=1007 | stats count by process.name, user.name",
        "class_uid=1007 | eval y=bytes | stats count by y",
    ] {
        let render = |forced: bool| -> String {
            let (r, _) = if forced {
                engine.execute_npl_forced_gear2(q, &ds.segs, &scope()).unwrap()
            } else {
                engine.execute_npl(q, &ds.segs, &scope()).unwrap()
            };
            let keys: Vec<String> = r.columns.iter().filter(|c| *c != "count").cloned().collect();
            r.rows
                .iter()
                .map(|row| keys.iter().map(|k| row.get(k).map(|v| v.to_string()).unwrap_or_default()).collect::<Vec<_>>().join("|"))
                .collect::<Vec<_>>()
                .join(" ; ")
        };
        let first = render(false);
        for _ in 0..5 {
            assert_eq!(render(false), first, "Gear-1 order changed between runs: {q}");
        }
        let g2 = render(true);
        println!("STATS-ORDER {q}\n    G1={first}\n    G2={g2}");
        assert_eq!(g2, first, "Gear-1 and Gear-2 list the groups in different orders: {q}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
