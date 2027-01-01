//! Round 3 review, lane a4: execute the SAME nPL text through the live nanosiem-search adapter
//! (compile_core_query, then the native plan via QueryEngine::execute_plan or, when the adapter
//! promotes stages, `duckdb_pushdown::execute_duckdb_pushdown`) and through nano-spool's own
//! path (`QueryEngine::execute_npl`). Compared as the set of metadata.uid.
#![allow(dead_code)]

use nano_spool::query::{DuckDbConfig, QueryEngine};
use nano_spool::storage::live_store::write_segment_atomic_with_sidecar;
use nano_spool::storage::{SegmentReader, WriterConfig};
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion, RbacScope};
use nanosiem_core::auth::ScopeSet;
use nanosiem_search::nano_ocsf::adapter::compile_core_query;
use nanosiem_search::nano_ocsf::duckdb_pushdown::execute_duckdb_pushdown;
use serde_json::{json, Map, Value};
use std::sync::Arc;

const BASE: i64 = 1_790_000_000_000;

fn rec(i: usize, uid: &str, extra: Value) -> OcsfRecord {
    let t = BASE + i as i64 * 1000;
    let mut o = Map::new();
    o.insert("class_uid".into(), json!(1007));
    o.insert("category_uid".into(), json!(1));
    o.insert("activity_id".into(), json!(1));
    o.insert("time".into(), json!(t));
    o.insert("metadata".into(), json!({ "uid": uid, "version": "1.10.0", "log_source": "r3a4" }));
    if let Value::Object(m) = extra {
        for (k, v) in m {
            o.insert(k, v);
        }
    }
    let payload = Value::Object(o);
    let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
    OcsfRecord {
        id: mint_uuidv8(t, 1007, 1, 0xA500 + i as u64),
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

fn plan() -> Vec<(&'static str, Vec<(&'static str, Value)>)> {
    vec![
        ("int", vec![
            ("i5", json!({ "tb": 5, "tb2": 5, "process": { "cmd_line": "first\nABC" } })),
            ("i7", json!({ "tb": 7, "tb2": 8, "process": { "cmd_line": "first ABC" } })),
            ("big1", json!({ "tb": 9_007_199_254_740_993i64, "tb2": 9_007_199_254_740_992i64, "process": { "cmd_line": "x" } })),
            ("big0", json!({ "tb": 9_007_199_254_740_992i64, "tb2": 1, "process": { "cmd_line": "y" } })),
        ]),
        ("flt", vec![
            ("f5.0", json!({ "tb": 5.0, "tb2": 6.0, "process": { "cmd_line": "Café" } })),
            ("f5.4", json!({ "tb": 5.4, "tb2": 6.0, "process": { "cmd_line": "café" } })),
        ]),
        ("str", vec![
            ("s007", json!({ "tb": "007", "tb2": "7", "process": { "cmd_line": "ABC" } })),
            ("s5.0", json!({ "tb": "5.0", "tb2": "x", "process": { "cmd_line": "abc" } })),
            ("sabc", json!({ "tb": "abc", "tb2": "ABD", "process": { "cmd_line": "" } })),
        ]),
    ]
}

fn uids(rows: impl Iterator<Item = Option<String>>) -> Result<String, String> {
    let mut v = Vec::new();
    for r in rows {
        v.push(r.ok_or("row without metadata.uid")?);
    }
    v.sort();
    Ok(v.join(","))
}

#[test]
fn r3_bug_adapter_exec_vs_npl_exec() {
    let dir = std::env::temp_dir().join(format!("r3a4_adx_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut segs = Vec::new();
    let mut i = 0;
    for (sid, rows) in plan() {
        let recs: Vec<OcsfRecord> = rows
            .into_iter()
            .map(|(u, e)| {
                i += 1;
                rec(i, u, e)
            })
            .collect();
        let p = dir.join(format!("{sid}.seg"));
        write_segment_atomic_with_sidecar(
            &p,
            recs,
            WriterConfig { segment_id: sid.into(), tenant_id: "acme".into(), ..WriterConfig::default() },
        )
        .unwrap();
        segs.push(Arc::new(SegmentReader::open_local(&p).unwrap()));
    }
    let rbac = RbacScope { tenant_id: Some("acme".into()), allowed_source_type_ids: None, denied_source_type_ids: Vec::new(), segment_row_masks: None };
    let engine = QueryEngine::new(DuckDbConfig { memory_limit: "256MB".into(), threads: 2, ..DuckDbConfig::default() });
    let now = BASE + 1_000_000;
    let qs = [
        "class_uid=1007 tb=9007199254740993",
        "class_uid=1007 tb>9007199254740992",
        "class_uid=1007 | where tb=tb2",
        "class_uid=1007 | where tb>tb2",
        "class_uid=1007 | where tb<tb2",
        "class_uid=1007 | eval y=tb | where y=9007199254740993",
        "class_uid=1007 | eval y=tb | where y=5",
        "class_uid=1007 | eval y=tb | where y=7",
        "class_uid=1007 | eval y=tb | where y>5",
        "class_uid=1007 | eval y=tb | where y=\"5\"",
        "class_uid=1007 | where lower(process.cmd_line)=\"abc\"",
        "class_uid=1007 | where lower(process.cmd_line)=\"café\"",
        "class_uid=1007 | eval p=process.cmd_line | where p=~\"first.ABC\"",
        "class_uid=1007 process.cmd_line=/first.ABC/",
        "class_uid=1007 | where match(process.cmd_line, \"first.ABC\")",
        "class_uid=1007 | eval p=lower(process.cmd_line) | where p=/^abc$/",
        "class_uid=1007 | eval p=lower(process.cmd_line) | where p=/(?-i)^ABC$/",
        "class_uid=1007 | stats count by tb | where tb=9007199254740993",
        "class_uid=1007 | stats count by tb | where tb=5",
    ];
    let (mut tried, mut div) = (0, 0);
    for q in qs {
        tried += 1;
        let npl = match engine.execute_npl(q, &segs, &rbac) {
            Ok((r, _)) => {
                if r.columns.iter().any(|c| c == "metadata.uid") {
                    uids(r.rows.iter().map(|x| x.get("metadata.uid").and_then(|v| v.as_str()).map(String::from)))
                        .map(|s| format!("{s} [{}]", r.executed_gear))
                } else {
                    Ok(format!("{:?} [{}]", r.rows, r.executed_gear))
                }
            }
            Err(e) => Err(format!("ERR({})", format!("{e:#}").chars().take(120).collect::<String>())),
        };
        let adapter = match compile_core_query(q, None, now) {
            Err(e) => Err(format!("compile ERR({e})")),
            Ok(c) if !c.post_stages.is_empty() => Err(format!("post_stages={} (not run here)", c.post_stages.len())),
            Ok(c) if !c.duckdb_stages.is_empty() => {
                match execute_duckdb_pushdown(
                    &c.plan.scan_filter, &c.duckdb_stages, &segs, &[], None, None, &rbac,
                    &ScopeSet::unrestricted(), DuckDbConfig::default(), now, None, None,
                    c.class_uid_hint, false, false, 1000,
                ) {
                    Ok(r) => {
                        if r.columns.iter().any(|c| c == "metadata.uid") {
                            uids(r.rows.iter().map(|x| x.get("metadata.uid").and_then(|v| v.as_str()).map(String::from)))
                                .map(|s| format!("{s} [pushdown]"))
                        } else {
                            Ok(format!("{:?} [pushdown]", r.rows))
                        }
                    }
                    Err(e) => Err(format!("pushdown ERR({})", e.chars().take(160).collect::<String>())),
                }
            }
            Ok(c) => match engine.execute_plan(&c.plan, &segs, &rbac) {
                Ok((r, _)) => {
                    if r.columns.iter().any(|c| c == "metadata.uid") {
                        uids(r.rows.iter().map(|x| x.get("metadata.uid").and_then(|v| v.as_str()).map(String::from)))
                            .map(|s| format!("{s} [native {}]", r.executed_gear))
                    } else {
                        Ok(format!("{:?} [native {}]", r.rows, r.executed_gear))
                    }
                }
                Err(e) => Err(format!("ERR({})", format!("{e:#}").chars().take(120).collect::<String>())),
            },
        };
        let strip = |s: &Result<String, String>| match s {
            Ok(x) => Ok(x.split(" [").next().unwrap_or("").to_string()),
            Err(e) => Err(e.clone()),
        };
        // The adapter names a vendor field by its full path (`unmapped.tb`), npl.rs by the
        // name in the query (`tb`). This test compares values, not that spelling.
        let same = strip(&npl) == strip(&adapter).map(|rows| rows.replace("\"unmapped.tb\"", "\"tb\""));
        if !same {
            div += 1;
        }
        println!("{} {q}\n    npl    ={npl:?}\n    adapter={adapter:?}", if same { "MATCH  " } else { "DIVERGE" });
    }
    println!("R3A4 PARITY adapter-exec: tried={tried} divergences={div}");
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(div, 0, "{div} of {tried} queries give different rows via the adapter and npl.rs");
}

/// R3-a4-11: the same `where` run through the adapter's DuckDB pushdown SQL (which used to be
/// a fourth comparison implementation: DOUBLE numbers, DuckDB `lower`, RE2 with dot-all) gives
/// the npl.rs rows.
#[test]
fn r3_pushdown_where_matches_npl() {
    use nanosiem_core::query::{parse_query, Command, Query};
    let dir = std::env::temp_dir().join(format!("r3a4_pdx_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut segs = Vec::new();
    let mut i = 0;
    for (sid, rows) in plan() {
        let recs: Vec<OcsfRecord> = rows
            .into_iter()
            .map(|(u, e)| {
                i += 1;
                rec(i, u, e)
            })
            .collect();
        let p = dir.join(format!("{sid}.seg"));
        write_segment_atomic_with_sidecar(
            &p,
            recs,
            WriterConfig { segment_id: sid.into(), tenant_id: "acme".into(), ..WriterConfig::default() },
        )
        .unwrap();
        segs.push(Arc::new(SegmentReader::open_local(&p).unwrap()));
    }
    let rbac = RbacScope { tenant_id: Some("acme".into()), allowed_source_type_ids: None, denied_source_type_ids: Vec::new(), segment_row_masks: None };
    let engine = QueryEngine::new(DuckDbConfig { memory_limit: "256MB".into(), threads: 2, ..DuckDbConfig::default() });
    let now = BASE + 1_000_000;
    let preds = [
        "tb IN (7, 8)",
        "tb IN (5.0, 99)",
        "tb=7",
        "tb>5",
        "tb<\"abc\"",
        "tb>tb2",
        "tb<tb2",
        "process.cmd_line=/first.ABC/",
        "process.cmd_line=/(?-i)^ABC$/",
        "process.cmd_line=*abc*",
        "process.cmd_line=\"café\"",
    ];
    let mut div = 0;
    for p in preds {
        let q = format!("class_uid=1007 | where {p}");
        let npl = engine
            .execute_npl(&q, &segs, &rbac)
            .map(|(r, _)| uids(r.rows.iter().map(|x| x.get("metadata.uid").and_then(|v| v.as_str()).map(String::from))).unwrap());
        let c = compile_core_query("class_uid=1007", None, now).unwrap();
        let ast = parse_query(&format!("{q} | table metadata.uid")).unwrap();
        let mut cmds = Vec::new();
        let mut cur = &ast;
        while let Query::Piped { source, command } = cur {
            cmds.push(command.clone());
            cur = source;
        }
        cmds.reverse();
        assert!(matches!(cmds[0], Command::Where { .. }), "{cmds:?}");
        let pd = execute_duckdb_pushdown(
            &c.plan.scan_filter, &cmds, &segs, &[], None, None, &rbac,
            &ScopeSet::unrestricted(), DuckDbConfig::default(), now, None, None,
            c.class_uid_hint, false, false, 1000,
        )
        .map(|r| uids(r.rows.iter().map(|x| x.get("metadata.uid").and_then(|v| v.as_str()).map(String::from))).unwrap());
        let same = format!("{npl:?}") == format!("{pd:?}");
        if !same {
            div += 1;
        }
        println!("{} {q}\n    npl     ={npl:?}\n    pushdown={pd:?}", if same { "MATCH  " } else { "DIVERGE" });
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(div, 0, "{div} where predicates differ between the pushdown SQL and npl.rs");
}
