//! Round 3 review, lane a4: does the live nanosiem-search adapter compile the same nPL text the
//! same way as nano-spool's own parser (`parse_and_optimize`, used by Gear-1/Gear-2/Tier-0)?
//!
//! For each query: compile with `adapter::compile_core_query` and with `parse_and_optimize`,
//! fold every remaining `where` stage into the scan filter, evaluate both with the shared
//! Tier-0 / Gear-1 evaluator (`CiCompiledFilter::eval_json`) over the same records and compare
//! the matching uid sets. Divergences print both FilterExprs.
#![allow(dead_code)]

use nano_spool::query::npl::CiCompiledFilter;
use nano_spool::query::{parse_and_optimize, OptimizedNplPlan, PipeStage};
use nano_spool::types::FilterExpr;
use nanosiem_search::nano_ocsf::adapter::compile_core_query;
use serde_json::{json, Value};

fn docs() -> Vec<Value> {
    let base = |uid: &str, extra: Value| {
        let mut d = json!({ "class_uid": 1007, "metadata": { "uid": uid } });
        if let (Value::Object(m), Value::Object(e)) = (&mut d, extra) {
            for (k, v) in e {
                m.insert(k, v);
            }
        }
        d
    };
    vec![
        base("big1", json!({ "tb": 9_007_199_254_740_993i64 })),
        base("big0", json!({ "tb": 9_007_199_254_740_992i64 })),
        base("u64max", json!({ "tb": u64::MAX })),
        base("i64max", json!({ "tb": i64::MAX })),
        base("b5", json!({ "tb": 5 })),
        base("b5f", json!({ "tb": 5.5 })),
        base("b1000", json!({ "tb": 1000 })),
        base("s007", json!({ "tb": "007" })),
        base("alice", json!({ "user": { "name": "Alice" }, "actor": { "user": { "name": "Alice" } }, "process": { "name": "cmd.exe", "cmd_line": "cmd.exe /c whoami" }, "device": { "hostname": "HOST-1" }, "src_endpoint": { "ip": "10.0.0.5" } })),
        base("ALICE", json!({ "user": { "name": "ALICE" }, "process": { "name": "PowerShell.exe" } })),
        base("ali_star", json!({ "user": { "name": "ali*" } })),
        base("dotted_I", json!({ "user": { "name": "İ" } })),
        base("i", json!({ "user": { "name": "i" } })),
        base("empty_user", json!({ "user": { "name": "" } })),
        base("nl", json!({ "message": "first\nABC", "process": { "cmd_line": "first\nABC" } })),
        base("status", json!({ "status_code": "0xC000006A" })),
        base("http404", json!({ "http_response": { "code": 404 } })),
        base("k8s_flat", json!({ "unmapped": { "kubernetes": { "labels": { "app.kubernetes.io/name": "nginx" } } } })),
        base("k8s_nest", json!({ "unmapped": { "kubernetes": { "labels": { "app": { "kubernetes": { "io/name": "nginx" } } } } } })),
        base("ip6", json!({ "src_endpoint": { "ip": "2001:db8::1" } })),
        base("pct", json!({ "user": { "name": "50%_off" } })),
    ]
}

fn queries() -> Vec<&'static str> {
    vec![
        "tb=9007199254740993",
        "bytes=5",
        "protocol=tcp",
        "url=x",
        "tb=9007199254740992",
        "tb>9007199254740992",
        "tb=18446744073709551615",
        "tb=9223372036854775807",
        "tb=1e3",
        "tb=007",
        "tb=5.0",
        "tb=\"5\"",
        "tb!=5",
        "tb>5",
        "tb>=5.5",
        "user.name=alice",
        "user.name=ALICE",
        "user.name=Ali*",
        "user.name=\"ali*\"",
        "user.name=/^ali/",
        "user.name=/(?-i)^ali/",
        "user.name=/(?i)^ALI/",
        "user.name=/(?-i:A)lice/",
        "user.name=~\"^ALI\"",
        "user.name!=alice",
        "NOT user.name=alice",
        "user.name=\"\"",
        "user.name=*",
        "user.name!=*",
        "user.name=i",
        "user.name=İ",
        "user.name=\"50%_off\"",
        "process.name IN (\"cmd.exe\", \"powershell.exe\")",
        "process.name=cmd.exe OR process.name=powershell.exe",
        "process.cmd_line=*whoami*",
        "process.cmd_line=first*",
        "process.cmd_line=/first.ABC/",
        "process.cmd_line=/(?s)first.ABC/",
        "message=first*",
        "alice",
        "whoami",
        "user=alice",
        "src_ip=10.0.0.5",
        "src_ip=10.0.0.0/8",
        "src_endpoint.ip=10.0.0.0/8",
        "src_endpoint.ip=2001:DB8::1",
        "host=HOST-1",
        "command_line=*whoami*",
        "status_code=404",
        "status_code=\"0xC000006A\"",
        "unmapped.kubernetes.labels.app.kubernetes.io/name=nginx",
        "class_uid=1007 | where tb>5",
        "class_uid=1007 | where tb=9007199254740993",
        "class_uid=1007 | where user.name=\"İ\"",
        "class_uid=1007 | where like(user.name, \"%ali%\")",
        "class_uid=1007 | where like(user.name, \"50\\%%\")",
        "class_uid=1007 | where isnull(user.name)",
        "class_uid=1007 | where cidr_match(\"10.0.0.0/8\", src_endpoint.ip)",
        "class_uid=1007 | where match(user.name, \"^ali\")",
    ]
}

/// Fold where stages into one filter; `Err` when other stages remain (not comparable here).
fn as_filter(plan: &OptimizedNplPlan) -> Result<FilterExpr, String> {
    let mut parts = vec![plan.scan_filter.clone()];
    for st in &plan.stages {
        match st {
            PipeStage::Where(e) => parts.push(e.clone()),
            other => {
                let d = format!("{other:?}");
                if d.starts_with("Table") || d.starts_with("Fields") {
                    continue;
                }
                return Err(format!("stage {}", d.chars().take(80).collect::<String>()));
            }
        }
    }
    Ok(FilterExpr::And(parts))
}

fn eval(e: &FilterExpr, docs: &[Value]) -> Result<Vec<String>, String> {
    let f = CiCompiledFilter::compile(e).map_err(|e| format!("{e:#}"))?;
    Ok(docs
        .iter()
        .filter(|d| f.eval_json(d))
        .map(|d| d["metadata"]["uid"].as_str().unwrap().to_string())
        .collect())
}

#[test]
fn r3_bug_adapter_vs_npl_compile_parity() {
    let docs = docs();
    let now = 1_790_000_000_000i64;
    let (mut tried, mut div, mut na) = (0, 0, 0);
    for q in queries() {
        tried += 1;
        let a = compile_core_query(q, None, now);
        let b = parse_and_optimize(q);
        let line = match (a, b) {
            (Ok(a), Ok(b)) => {
                let extra = if a.duckdb_stages.is_empty() && a.post_stages.is_empty() {
                    String::new()
                } else {
                    format!(" (adapter duckdb_stages={} post_stages={})", a.duckdb_stages.len(), a.post_stages.len())
                };
                match (as_filter(&a.plan), as_filter(&b)) {
                    (Ok(fa), Ok(fb)) if extra.is_empty() => match (eval(&fa, &docs), eval(&fb, &docs)) {
                        (Ok(ra), Ok(rb)) if ra == rb => format!("MATCH   {q}: [{}]", ra.join(",")),
                        (ra, rb) => {
                            div += 1;
                            format!(
                                "DIVERGE {q}:\n    adapter={ra:?}\n    npl    ={rb:?}\n    A.filter={}\n    N.filter={}",
                                format!("{fa:?}").chars().take(400).collect::<String>(),
                                format!("{fb:?}").chars().take(400).collect::<String>()
                            )
                        }
                    },
                    (fa, fb) => {
                        na += 1;
                        format!(
                            "N/A     {q}{extra}: adapter={} npl={}",
                            fa.map(|_| "filter".to_string()).unwrap_or_else(|e| e),
                            fb.map(|_| "filter".to_string()).unwrap_or_else(|e| e)
                        )
                    }
                }
            }
            (Err(e), Ok(_)) => {
                div += 1;
                format!("ONE-SIDED {q}: adapter ERR({}) npl OK", e.chars().take(150).collect::<String>())
            }
            (Ok(_), Err(e)) => {
                div += 1;
                format!("ONE-SIDED {q}: adapter OK npl ERR({})", format!("{e:#}").chars().take(150).collect::<String>())
            }
            (Err(a), Err(b)) => format!("BOTH-ERR {q}: {} | {}", a.chars().take(80).collect::<String>(), format!("{b:#}").chars().take(80).collect::<String>()),
        };
        println!("{line}");
    }
    println!("R3A4 PARITY adapter-vs-npl: tried={tried} divergences={div} not-comparable={na}");
    assert_eq!(div, 0, "{div} of {tried} queries compile differently in the adapter and npl.rs");
}
