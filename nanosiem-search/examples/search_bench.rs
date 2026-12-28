// SPDX-License-Identifier: AGPL-3.0-or-later
//! NAN-6179 search benchmark: in-process NanoStore searches through the same
//! `NanoOcsfBackend::execute_search*` entry points the API and search service use,
//! plus parse/compile and response-serialization microbenchmarks.
//!
//! Subcommands:
//!   seed-extra <dir>     add deviations (2099) + wide real-shape events (6005) + bench-anchor.json
//!   compile <out.json>   nPL parse / ClickHouse SQL gen / NanoStore plan latency
//!   run <dir> <out.json> run the parts named in BENCH_PARTS
//!
//! Parts: `queries` (timed query families), `field_stats` (sidebar), `conc` (N callers on the
//! heavy mix) and `parity` (untimed queries that pin tricky semantics by result hash).
//!
//! Every query records a hash of its result rows, histogram and total, so an optimization can be
//! compared for exact values and not only for row counts. `table_view` queries also record a hash
//! limited to the slim columns, which must survive a change in projection width.
//!
//! Env: BENCH_ITERS, BENCH_WARMUP, BENCH_QUERY_SECS (per-query budget), BENCH_CONC ("1,8"),
//!      BENCH_CONC_ROUNDS, BENCH_ONLY (substring list), BENCH_PARTS, BENCH_LABEL,
//!      BENCH_LOOP_SECS (profile mode: loop the selection for N seconds).
//!
//! Driver and comparison: `scripts/bench-search.sh`.

use std::alloc::{GlobalAlloc, Layout};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::Instant;

use chrono::{DateTime, Duration, Utc};
use nanosiem_core::auth::ScopeSet;
use nanosiem_core::query::{parse_query, ClickHouseSqlGenerator, TimeRange};
use nanosiem_core::schema::OcsfProfile;
use nanosiem_core::search::SearchRequest;
use nanosiem_search::handlers::FieldStatsRequest;
use nanosiem_search::NanoOcsfBackend;
use serde_json::{json, Value};

/// Columns a `table_view` page must keep. Spelled out here on purpose: this is the oracle, so it
/// must not follow the engine's own list.
const SLIM: &[&str] = &[
    "id",
    "timestamp",
    "source_type",
    "class_uid",
    "message",
    "metadata.log_source",
    "activity",
    "status",
    "severity",
    "src_endpoint.ip",
    "src_endpoint.hostname",
    "device.hostname",
    "dst_endpoint.ip",
    "dst_endpoint.hostname",
    "user.name",
    "actor.user.name",
    "actor.process.name",
    "process.name",
    "src_endpoint.port",
    "dst_endpoint.port",
    "connection_info.protocol_num",
    "src_endpoint.location.country",
    "src_endpoint.autonomous_system.number",
    "src_endpoint.autonomous_system.name",
    "dst_endpoint.location.country",
    "dst_endpoint.autonomous_system.number",
    "dst_endpoint.autonomous_system.name",
];

/// FNV-1a over a canonical (key-sorted) rendering of `v`.
fn hash_value(v: &Value, h: &mut u64) {
    fn mix(h: &mut u64, bytes: &[u8]) {
        for &b in bytes {
            *h = (*h ^ b as u64).wrapping_mul(0x100_0000_01b3);
        }
    }
    match v {
        Value::Object(o) => {
            let mut keys: Vec<&String> = o.keys().collect();
            keys.sort_unstable();
            mix(h, b"{");
            for k in keys {
                mix(h, k.as_bytes());
                mix(h, b":");
                hash_value(&o[k], h);
            }
            mix(h, b"}");
        }
        Value::Array(a) => {
            mix(h, b"[");
            for x in a {
                hash_value(x, h);
                mix(h, b",");
            }
            mix(h, b"]");
        }
        other => mix(h, other.to_string().as_bytes()),
    }
}
fn hash_one(v: &Value) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325;
    hash_value(v, &mut h);
    h
}

/// Result fingerprints: `rows` is order-sensitive, `set` is not, `slim` covers [`SLIM`] only.
#[derive(PartialEq, Clone, Debug)]
struct Fingerprint {
    rows: String,
    set: String,
    slim: String,
    hist: String,
}
fn fingerprint(rows: &[Value], hist: &Value) -> Fingerprint {
    let (mut ordered, mut set, mut slim) =
        (0xcbf2_9ce4_8422_2325u64, 0u64, 0xcbf2_9ce4_8422_2325u64);
    for row in rows {
        let h = hash_one(row);
        ordered = (ordered ^ h).wrapping_mul(0x100_0000_01b3);
        set = set.wrapping_add(h);
        if let Some(o) = row.as_object() {
            let cut: serde_json::Map<String, Value> = SLIM
                .iter()
                .filter_map(|k| o.get(*k).map(|v| (k.to_string(), v.clone())))
                .collect();
            slim = (slim ^ hash_one(&Value::Object(cut))).wrapping_mul(0x100_0000_01b3);
        }
    }
    let hex = |h: u64| format!("{h:016x}");
    Fingerprint {
        rows: hex(ordered),
        set: hex(set),
        slim: hex(slim),
        hist: hex(hash_one(hist)),
    }
}

struct Counting;
static ALLOCS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);
static JE: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Relaxed);
        BYTES.fetch_add(l.size() as u64, Relaxed);
        JE.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        JE.dealloc(p, l)
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Relaxed);
        BYTES.fetch_add(l.size() as u64, Relaxed);
        JE.alloc_zeroed(l)
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Relaxed);
        BYTES.fetch_add(n as u64, Relaxed);
        JE.realloc(p, l, n)
    }
}
#[global_allocator]
static GLOBAL: Counting = Counting;

extern "C" {
    fn getrusage(who: i32, usage: *mut [i64; 32]) -> i32;
}
/// Process CPU (user + system) in ms, all threads.
fn cpu_ms() -> f64 {
    let mut r = [0i64; 32];
    unsafe { getrusage(0, &mut r) };
    let tv = |s: i64, u: i64| s as f64 * 1e3 + (u & 0xffff_ffff) as f64 / 1e3;
    tv(r[0], r[1]) + tv(r[2], r[3])
}

fn pct(v: &mut [f64], p: f64) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    if v.is_empty() {
        return f64::NAN;
    }
    v[(((v.len() - 1) as f64) * p).round() as usize]
}

struct Q {
    name: &'static str,
    days: f64,
    npl: &'static str,
    ds: Option<&'static str>,
    limit: Option<usize>,
    table_view: bool,
    hist: bool,
}
const fn q(name: &'static str, days: f64, npl: &'static str) -> Q {
    Q {
        name,
        days,
        npl,
        ds: None,
        limit: Some(100),
        table_view: true,
        hist: true,
    }
}
const fn dev(name: &'static str, days: f64, npl: &'static str) -> Q {
    Q {
        name,
        days,
        npl,
        ds: Some("deviations"),
        limit: Some(100),
        table_view: true,
        hist: true,
    }
}

/// Ranked queries end their sort in the group key, because ties at a `head` cutoff are returned in
/// whichever order the threads finish.
fn queries() -> Vec<Q> {
    vec![
        // point lookups
        q("point_ip_absent_30d", 30.0, r#"src_endpoint.ip="203.0.113.77""#),
        q("point_ip_events_30d", 30.0, r#"src_endpoint.ip="10.3.17.42""#),
        q("point_ip_count_30d", 30.0, r#"src_endpoint.ip="10.3.17.42" | stats count"#),
        q("point_host_events_7d", 7.0, r#"device.hostname="wkstn-042.corp.internal""#),
        // case-insensitive substring / keyword
        q("substr_message_rare_30d", 30.0, r#"message="*ENCODEDCOMMAND*""#),
        q("substr_message_absent_30d", 30.0, r#"message="*mimikatz*""#),
        q("substr_cmdline_count_30d", 30.0, r#"process.cmd_line="*EncodedCommand*" | stats count by device.hostname | sort -count, device.hostname | head 20"#),
        q("keyword_absent_30d", 30.0, "mimikatz"),
        q("keyword_common_7d", 7.0, "timeout"),
        // regex
        q("regex_cmdline_30d", 30.0, r#"process.cmd_line=/-encodedcommand\s+sqb[a-z0-9]+/ | stats count by actor.user.name"#),
        q("regex_message_noliteral_7d", 7.0, r#"message=/[0-9]{3}\.corp\.internal: powershell/"#),
        // stats
        q("stats_count_30d", 30.0, "* | stats count"),
        q("stats_by_class_30d", 30.0, "* | stats count by class_uid"),
        q("stats_by_user_30d", 30.0, "* | stats count by actor.user.name | sort -count, actor.user.name | head 10"),
        q("stats_by_srcip_30d", 30.0, "class_uid=4001 | stats count by src_endpoint.ip | sort -count, src_endpoint.ip | head 10"),
        q("stats_multi_agg_30d", 30.0, "class_uid=4001 | stats count, sum(traffic.bytes_out) as out, dc(dst_endpoint.ip) as dsts by src_endpoint.ip | sort -out, src_endpoint.ip | head 20"),
        q("stats_unmapped_30d", 30.0, r#"class_uid=4001 | stats count by unmapped.conn_state"#),
        q("stats_status_where_30d", 30.0, "class_uid=3002 status_id=2 | stats count by actor.user.name, device.hostname | where count > 3 | sort -count, actor.user.name, device.hostname"),
        // timechart
        q("timechart_all_7d", 7.0, "* | timechart span=1h count"),
        q("timechart_by_class_7d", 7.0, "* | timechart span=1h count by class_uid"),
        q("timechart_sum_30d", 30.0, "class_uid=4001 | timechart span=1h sum(traffic.bytes_out) as out"),
        // pipeline stages (eval / rex / dc)
        q("eval_stats_30d", 30.0, r#"class_uid=4001 | eval mb=traffic.bytes_out/1048576 | stats sum(mb) as mb by device.hostname | sort -mb, device.hostname | head 20"#),
        q("rex_stats_7d", 7.0, r#"class_uid=1007 | rex field=process.cmd_line "--job=(?<job>\d+)" | stats dc(job) as jobs by device.hostname | sort -jobs, device.hostname | head 20"#),
        // projection width: identical query, table_view on/off
        q("page_tableview_100_24h", 1.0, "class_uid=1007"),
        Q { table_view: false, ..q("page_wide_100_24h", 1.0, "class_uid=1007") },
        q("page_fields_100_24h", 1.0, "class_uid=1007 | table timestamp, device.hostname, process.name, process.cmd_line"),
        Q { limit: Some(1000), ..q("page_tableview_1000_24h", 1.0, "class_uid=1007") },
        Q { limit: Some(1000), table_view: false, ..q("page_wide_1000_24h", 1.0, "class_uid=1007") },
        Q { limit: Some(1000), ..q("page_fields_1000_24h", 1.0, "class_uid=1007 | table timestamp, device.hostname, process.name, process.cmd_line") },
        q("page_star_100_7d", 7.0, "*"),
        Q { hist: false, ..q("page_star_100_7d_nohist", 7.0, "*") },
        Q { limit: Some(1000), ..q("page_star_1000_7d", 7.0, "*") },
        // wide real-shape events: 32 small segments, 12 vendors with different columns.
        // `slim` is the floor for a `table_view` page.
        q("wide_tableview_100_7d", 7.0, "class_uid=6005"),
        Q { limit: Some(1000), ..q("wide_tableview_1000_7d", 7.0, "class_uid=6005") },
        Q { limit: Some(1000), table_view: false, ..q("wide_full_1000_7d", 7.0, "class_uid=6005") },
        Q { limit: Some(1000), ..q("wide_slim_1000_7d", 7.0, "class_uid=6005 | table timestamp, class_uid, metadata.log_source, message, activity, status, severity, src_endpoint.ip, src_endpoint.hostname, device.hostname, dst_endpoint.ip, dst_endpoint.hostname, user.name, actor.user.name, actor.process.name, process.name, src_endpoint.port, dst_endpoint.port, connection_info.protocol_num, src_endpoint.location.country, dst_endpoint.location.country") },
        // deviations
        dev("dev_page_30d", 30.0, "*"),
        dev("dev_top_surprise_30d", 30.0, "* | sort -deviation.surprise_bits | head 50"),
        dev("dev_stats_relation_30d", 30.0, "deviation.surprise_bits>10 | stats count, max(deviation.surprise_bits) as bits by deviation.relation | sort -count"),
        dev("dev_subject_30d", 30.0, r#"deviation.subject="user-042" | stats count by deviation.object"#),
    ]
}

/// Untimed queries whose result hashes pin semantics that are easy to break: needles that cross a
/// text template boundary, case folding, empty / null / missing values, array and `unmapped` paths,
/// mixed types, engine switch-over, and explicit projections with `table_view`.
fn parity_queries() -> Vec<Q> {
    let mut out = vec![
        // text matching
        q("p_kw_cross_boundary", 7.0, r#""timeout for user-0""#),
        q("p_kw_upper", 7.0, "TIMEOUT"),
        q("p_kw_and", 7.0, "timeout okta"),
        q("p_kw_or", 7.0, "(timeout OR powershell)"),
        q("p_kw_not", 1.0, "class_uid=3002 NOT timeout"),
        q("p_kw_digits", 7.0, "netsvcs 443"),
        q("p_kw_unicode", 7.0, "ÉCHEC"),
        q("p_kw_kelvin", 7.0, "kelvin"),
        q("p_kw_wide", 7.0, "quorum"),
        q("p_kw_glob", 7.0, "time*out"),
        q("p_kw_count", 7.0, "timeout | stats count by class_uid"),
        q("p_msg_cross", 7.0, r#"message="*for user-01*""#),
        q("p_msg_prefix", 7.0, r#"message="Authentication*""#),
        q("p_msg_suffix", 7.0, r#"message="*.internal""#),
        q("p_msg_eq", 7.0, r#"message="quorum lost""#),
        q("p_msg_neq", 1.0, r#"class_uid=3002 message!="*timeout*""#),
        q("p_msg_regex_anchor", 7.0, r"message=/^authentication .* user-01\d/"),
        q("p_raw_substr", 7.0, r#"raw_data="*AssumeRole*""#),
        q("p_msg_empty", 7.0, r#"class_uid=6005 message="""#),
        // projections and values
        q("p_wide_named_field", 7.0, r#"class_uid=6005 unmapped.vendor_3.attr_07="*""#),
        q("p_wide_sort_field", 7.0, "class_uid=6005 | sort -unmapped.score | head 50"),
        q("p_wide_eval_page", 7.0, r#"class_uid=6005 | eval tag=upper(user.name)"#),
        q("p_wide_where_page", 7.0, "class_uid=6005 | where unmapped.score > 50"),
        q("p_wide_rename_page", 7.0, "class_uid=6005 | rename user.name as who"),
        q("p_wide_dedup", 7.0, "class_uid=6005 | dedup user.name"),
        q("p_wide_fields_minus", 7.0, "class_uid=6005 | fields - message"),
        // grouping and null / empty / missing handling
        q("p_by_missing", 7.0, "class_uid=6005 | stats count by unmapped.vendor_3.attr_07 | sort -count"),
        q("p_by_empty", 7.0, "class_uid=6005 | stats count by status_detail | sort -count"),
        q("p_by_mixed", 7.0, "class_uid=6005 | stats count by unmapped.mixed | sort -count"),
        q("p_by_json_child", 7.0, "class_uid=6005 | stats count by unmapped.blob.kind | sort -count"),
        q("p_by_array_leaf", 7.0, "class_uid=6005 | stats count by resources.name | sort -count | head 40"),
        q("p_by_evidence", 30.0, "class_uid=2004 | stats count by evidences.process.name"),
        q("p_by_source", 30.0, "* | stats count by metadata.log_source | sort -count"),
        q("p_by_two", 7.0, "class_uid=6005 | stats count, dc(user.name) as u by severity_id, status_detail"),
        q("p_by_bool_float", 7.0, "class_uid=6005 | stats count, avg(unmapped.ratio) as r by unmapped.flag"),
        q("p_minmax_str", 7.0, "class_uid=6005 | stats min(user.name) as a, max(user.name) as b, values(status_detail) as v by severity_id"),
        q("p_eval_arith", 7.0, "class_uid=6005 | eval x=unmapped.score*2+unmapped.ratio, y=unmapped.score/0, z=unmapped.missing+1 | stats sum(x) as sx, count(y) as cy, count(z) as cz by severity_id"),
        q("p_eval_bigint", 7.0, "class_uid=6005 | eval b=unmapped.big+1 | stats max(b) as m, min(b) as n by severity_id"),
        q("p_eval_text_num", 7.0, "class_uid=6005 | eval n=unmapped.numeric_text*1 | stats sum(n) as s, count(n) as c by severity_id"),
        q("p_eval_if", 7.0, r#"class_uid=6005 | eval k=if(unmapped.score>50,"hi","lo"), l=len(status_detail), c=coalesce(status_detail,user.name) | stats count by k, l"#),
        q("p_eval_mod", 30.0, "class_uid=4001 | eval m=traffic.bytes_out%7, d=traffic.bytes_out-traffic.bytes_in | stats count, sum(d) as sd by m"),
        // engine switch-over for high-cardinality keys
        q("p_hc_ip_all", 30.0, "class_uid=4001 | stats count by src_endpoint.ip | stats count as groups, sum(count) as total"),
        q("p_hc_values", 30.0, "class_uid=4001 | stats count, max(traffic.bytes_out) as m by src_endpoint.ip, dst_endpoint.port | sort -m, src_endpoint.ip | head 25"),
        q("p_hc_list", 7.0, "class_uid=3002 | stats count, list(status_id) as l by actor.user.name | sort actor.user.name | head 20"),
        q("p_hc_raw", 1.0, "class_uid=4001 | stats count by metadata.uid | stats count as groups"),
        dev("p_dev_subject_page", 30.0, r#"deviation.subject="user-042""#),
        dev("p_dev_shadow", 30.0, "* | stats count, avg(deviation.surprise_bits) as a by deviation.shadow"),
    ];
    out.push(Q {
        table_view: false,
        ..q("p_full_page", 1.0, "class_uid=1007")
    });
    out.push(Q {
        limit: Some(500),
        hist: false,
        ..q("p_page_offsetless", 30.0, r#"src_endpoint.ip="10.3.17.42""#)
    });
    out
}

/// The soak-like heavy mix used for the 8-way concurrency number.
const HEAVY: &[&str] = &[
    "substr_message_rare_30d",
    "regex_cmdline_30d",
    "stats_by_user_30d",
    "stats_by_srcip_30d",
    "stats_multi_agg_30d",
    "timechart_by_class_7d",
    "eval_stats_30d",
    "page_star_100_7d",
    "stats_status_where_30d",
    "keyword_common_7d",
    "rex_stats_7d",
    "dev_top_surprise_30d",
];

fn req(q: &Q, end: DateTime<Utc>, sql: bool) -> SearchRequest {
    serde_json::from_value(json!({
        "query": q.npl,
        "time_range": {"start": end - Duration::seconds((q.days * 86400.0) as i64), "end": end},
        "limit": q.limit, "table_view": q.table_view, "skip_histogram": !q.hist,
        "skip_field_stats": true, "dataset": q.ds, "include_sql": sql,
    }))
    .unwrap()
}

fn env<T: std::str::FromStr>(k: &str, d: T) -> T {
    std::env::var(k)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(d)
}

fn note_field(sql: &str, key: &str) -> String {
    sql.split(key)
        .nth(1)
        .map(|s| s.split_whitespace().next().unwrap_or("").to_string())
        .unwrap_or_default()
}

fn fp_json(fps: &[Fingerprint]) -> Value {
    let f = fps.last().unwrap();
    json!({"rows": f.rows, "set": f.set, "slim": f.slim, "hist": f.hist,
        "stable": fps.iter().all(|x| x == f)})
}

async fn run(dir: &str, out: &str) {
    let anchor: Value = serde_json::from_slice(
        &std::fs::read(format!("{dir}/bench-anchor.json")).expect("run seed-extra first"),
    )
    .unwrap();
    let end =
        DateTime::<Utc>::from_timestamp_millis(anchor["anchor_ms"].as_i64().unwrap()).unwrap();
    let t = Instant::now();
    let be = Arc::new(NanoOcsfBackend::open(dir).expect("open backend"));
    let open_ms = t.elapsed().as_secs_f64() * 1e3;
    let scope = ScopeSet::unrestricted();
    let (iters, warm) = (env("BENCH_ITERS", 25usize), env("BENCH_WARMUP", 3usize));
    let only = std::env::var("BENCH_ONLY").unwrap_or_default();
    let sel: Vec<Q> = queries()
        .into_iter()
        .filter(|q| only.is_empty() || only.split(',').any(|o| q.name.contains(o)))
        .collect();
    let loop_secs: u64 = env("BENCH_LOOP_SECS", 0);
    if loop_secs > 0 {
        let t = Instant::now();
        let mut n = 0u64;
        while t.elapsed().as_secs() < loop_secs {
            for q in &sel {
                be.execute_search(&req(q, end, false), &scope)
                    .await
                    .expect(q.name);
                n += 1;
            }
        }
        eprintln!(
            "profile loop: {n} queries, {:.2} ms/query",
            t.elapsed().as_secs_f64() * 1e3 / n as f64
        );
        return;
    }
    let mut rows = Vec::new();
    let parts = std::env::var("BENCH_PARTS").unwrap_or("queries,field_stats,conc".into());
    let part = |p: &str| parts.split(',').any(|x| x == p);
    // Per-query time budget: stop after BENCH_QUERY_SECS once at least 5 samples exist.
    let budget: f64 = env("BENCH_QUERY_SECS", 1.0);
    println!(
        "{:<30} {:>9} {:>9} {:>9} {:>9} {:>7} {:>10} {:>7} {:>9} {:>8} {:>8}  gear",
        "query",
        "cold_ms",
        "p50_ms",
        "p95_ms",
        "cpu_ms",
        "segs",
        "scanned",
        "rows",
        "allocs",
        "json_ms",
        "json_kb"
    );
    for q in sel.iter().filter(|_| part("queries")) {
        let r = req(q, end, false);
        let t = Instant::now();
        let meta = match be.execute_search(&req(q, end, true), &scope).await {
            Ok(m) => m,
            Err(e) => {
                println!("{:<30} ERROR {e}", q.name);
                rows.push(json!({"name": q.name, "error": e.to_string()}));
                continue;
            }
        };
        let cold = t.elapsed().as_secs_f64() * 1e3;
        let v = serde_json::to_value(&meta).unwrap();
        let note = v["generated_sql"]
            .as_str()
            .unwrap_or("")
            .lines()
            .next()
            .unwrap_or("")
            .to_string();
        for _ in 0..(if cold > 500.0 { 1 } else { warm }) {
            be.execute_search(&r, &scope).await.unwrap();
        }
        let (mut ms, mut ser) = (Vec::new(), Vec::new());
        let (a0, b0, c0) = (ALLOCS.load(Relaxed), BYTES.load(Relaxed), cpu_ms());
        let mut last = None;
        let mut fps: Vec<Fingerprint> = vec![fingerprint(&meta.results, &v["histogram"])];
        let q0 = Instant::now();
        while ms.len() < iters && (ms.len() < 5.min(iters) || q0.elapsed().as_secs_f64() < budget) {
            let t = Instant::now();
            let resp = be.execute_search(&r, &scope).await.unwrap();
            ms.push(t.elapsed().as_secs_f64() * 1e3);
            last = Some(resp);
        }
        let samples = ms.len();
        let n = samples as f64;
        let cpu = (cpu_ms() - c0) / n;
        let (allocs, bytes) = (
            (ALLOCS.load(Relaxed) - a0) as f64 / n,
            (BYTES.load(Relaxed) - b0) as f64 / n,
        );
        let resp = last.unwrap();
        fps.push(fingerprint(
            &resp.results,
            &serde_json::to_value(&resp.histogram).unwrap(),
        ));
        let sa = ALLOCS.load(Relaxed);
        let mut jlen = 0;
        for _ in 0..samples {
            let t = Instant::now();
            jlen = serde_json::to_vec(&resp).unwrap().len();
            ser.push(t.elapsed().as_secs_f64() * 1e3);
        }
        let ser_allocs = (ALLOCS.load(Relaxed) - sa) as f64 / n;
        let widest = resp
            .results
            .first()
            .and_then(|r| r.as_object())
            .map(|o| o.len())
            .unwrap_or(0);
        let raw = resp
            .results
            .first()
            .map(|r| r.get("raw_data").is_some())
            .unwrap_or(false);
        let (p50, p95, sp50) = (pct(&mut ms, 0.5), pct(&mut ms, 0.95), pct(&mut ser, 0.5));
        let gear = note_field(&note, "executed_gear=");
        println!(
            "{:<30} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>7} {:>10} {:>7} {:>9.0} {:>8.3} {:>8.1}  {}",
            q.name,
            cold,
            p50,
            p95,
            cpu,
            note_field(&note, "segments="),
            note_field(&note, "rows_scanned="),
            resp.results.len(),
            allocs,
            sp50,
            jlen as f64 / 1024.0,
            gear
        );
        rows.push(json!({"name": q.name, "npl": q.npl, "days": q.days, "dataset": q.ds, "table_view": q.table_view,
            "samples": samples, "first_ms": cold, "p50_ms": p50, "p95_ms": p95, "cpu_ms": cpu, "gear": gear,
            "segments": note_field(&note, "segments="), "rows_scanned": note_field(&note, "rows_scanned="),
            "result_rows": resp.results.len(), "total_count": resp.total_count, "row0_keys": widest, "row0_has_raw_data": raw,
            "allocs": allocs, "alloc_mb": bytes / 1048576.0, "json_p50_ms": sp50, "json_bytes": jlen, "json_allocs": ser_allocs,
            "hash": fp_json(&fps),
            "warnings": v["warnings"].as_array().map(|w| w.iter().map(|x| x["code"].clone()).collect::<Vec<_>>())}));
    }
    if part("parity") {
        let sel = parity_queries();
        let sel = sel
            .iter()
            .filter(|q| only.is_empty() || only.split(',').any(|o| q.name.contains(o)));
        for q in sel {
            let mut fps = Vec::new();
            let mut row =
                json!({"name": q.name, "npl": q.npl, "dataset": q.ds, "table_view": q.table_view});
            for _ in 0..2 {
                match be.execute_search(&req(q, end, false), &scope).await {
                    Ok(r) => {
                        let hist = serde_json::to_value(&r.histogram).unwrap();
                        fps.push(fingerprint(&r.results, &hist));
                        row["result_rows"] = json!(r.results.len());
                        row["total_count"] = json!(r.total_count);
                        row["warnings"] = json!(r
                            .warnings
                            .iter()
                            .flatten()
                            .map(|w| w.code.clone())
                            .collect::<Vec<_>>());
                    }
                    Err(e) => {
                        row["error"] = json!(e.to_string());
                        break;
                    }
                }
            }
            if !fps.is_empty() {
                row["hash"] = fp_json(&fps);
            }
            println!(
                "{:<28} rows={:<6} total={:<9} {}{}",
                q.name,
                row["result_rows"],
                row["total_count"],
                row["hash"]["rows"].as_str().unwrap_or("-"),
                row["error"]
                    .as_str()
                    .map(|e| format!("  ERROR {e}"))
                    .unwrap_or_default()
            );
            rows.push(row);
        }
    }
    // sidebar field stats (fan-out over every column of a page-1 search)
    if part("field_stats") {
        for (name, npl, days) in [
            ("field_stats_star_24h", "*", 1i64),
            ("field_stats_class1007_7d", "class_uid=1007", 7),
            ("field_stats_wide_7d", "class_uid=6005", 7),
            ("field_stats_filtered_7d", "class_uid=3002 status_id=2", 7),
        ] {
            let fr: FieldStatsRequest = serde_json::from_value(
                json!({"query": npl, "start": end - Duration::days(days), "end": end}),
            )
            .unwrap();
            let mut ms = Vec::new();
            let (mut fields, mut total) = (0, 0);
            // For each part of the answer: its hash, and whether every iteration gave the same one.
            // All fields share one memory limit for their values. Once a search fills it, the top
            // values that are kept depend on thread timing.
            let mut hashes: BTreeMap<String, (String, bool)> = BTreeMap::new();
            let q0 = Instant::now();
            for i in 0..(iters.min(10) + 1) {
                if i > 3 && q0.elapsed().as_secs_f64() > 5.0 * budget {
                    break;
                }
                let t = Instant::now();
                let r = be.field_stats_for_query(&fr, &scope).await.unwrap();
                fields = r.fields.len();
                total = r.total_events;
                let elapsed = t.elapsed();
                let names: Vec<&str> = r.fields.iter().map(|f| f.name.as_str()).collect();
                let mut parts = BTreeMap::from([("field order".to_string(), json!(names))]);
                for f in &r.fields {
                    let info = json!([f.field_type, f.count, f.cardinality]);
                    parts.insert(format!("{} counts", f.name), info);
                    parts.insert(format!("{} top values", f.name), json!(f.top_values));
                }
                for (part, v) in &parts {
                    let h = format!("{:016x}", hash_one(v));
                    let e = hashes.entry(part.clone()).or_insert((h.clone(), i == 0));
                    e.1 &= e.0 == h;
                }
                for (part, e) in &mut hashes {
                    e.1 &= parts.contains_key(part);
                }
                if i > 0 {
                    ms.push(elapsed.as_secs_f64() * 1e3);
                }
            }
            let (p50, p95) = (pct(&mut ms, 0.5), pct(&mut ms, 0.95));
            println!(
                "{name:<30} {:>9} {p50:>9.2} {p95:>9.2}  fields={fields}",
                ""
            );
            rows.push(json!({"name": name, "p50_ms": p50, "p95_ms": p95, "fields": fields, "total_count": total,
                "part_hashes": hashes}));
        }
    }
    // concurrency: N callers walking the heavy mix from different offsets
    let mut conc = Vec::new();
    if part("conc") {
        for c in std::env::var("BENCH_CONC")
            .unwrap_or("1,8".into())
            .split(',')
            .filter_map(|s| s.trim().parse::<usize>().ok())
        {
            let rounds = env("BENCH_CONC_ROUNDS", 2usize);
            let c0 = cpu_ms();
            let t0 = Instant::now();
            let hs: Vec<_> = (0..c)
                .map(|w| {
                    let (be, scope) = (be.clone(), scope.clone());
                    tokio::spawn(async move {
                        let all = queries();
                        let mut lat = Vec::new();
                        for r in 0..rounds {
                            for i in 0..HEAVY.len() {
                                let name = HEAVY[(i + w * 5 + r) % HEAVY.len()];
                                let q = all.iter().find(|q| q.name == name).unwrap();
                                let t = Instant::now();
                                be.execute_search(&req(q, end, false), &scope)
                                    .await
                                    .expect(name);
                                lat.push((name, t.elapsed().as_secs_f64() * 1e3));
                            }
                        }
                        lat
                    })
                })
                .collect();
            let mut lat = Vec::new();
            for h in hs {
                lat.extend(h.await.unwrap());
            }
            let wall = t0.elapsed().as_secs_f64();
            let mut all: Vec<f64> = lat.iter().map(|x| x.1).collect();
            let per: serde_json::Map<String, Value> = HEAVY
                .iter()
                .map(|n| {
                    let mut v: Vec<f64> = lat.iter().filter(|x| x.0 == *n).map(|x| x.1).collect();
                    (
                        n.to_string(),
                        json!({"p50_ms": pct(&mut v, 0.5), "p95_ms": pct(&mut v, 0.95)}),
                    )
                })
                .collect();
            let row = json!({"callers": c, "queries": all.len(), "p50_ms": pct(&mut all, 0.5), "p95_ms": pct(&mut all, 0.95), "p99_ms": pct(&mut all, 0.99),
                "qps": all.len() as f64 / wall, "cores_used": (cpu_ms() - c0) / 1e3 / wall, "per_query": per});
            println!(
                "heavy mix x{c}: p50={:.1} p95={:.1} p99={:.1} ms  qps={:.1} cores={:.2}",
                row["p50_ms"].as_f64().unwrap(),
                row["p95_ms"].as_f64().unwrap(),
                row["p99_ms"].as_f64().unwrap(),
                row["qps"].as_f64().unwrap(),
                row["cores_used"].as_f64().unwrap()
            );
            conc.push(row);
        }
    }
    std::fs::write(out, serde_json::to_vec_pretty(&json!({"label": std::env::var("BENCH_LABEL").unwrap_or_default(), "open_ms": open_ms,
        "iters": iters, "cpu_threads": nano_spool::query::configured_query_cpu_threads(), "queries": rows, "concurrency": conc})).unwrap()).unwrap();
}

fn compile(out: &str) {
    let end = DateTime::parse_from_rfc3339("2026-12-25T18:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let n = env("BENCH_COMPILE_ITERS", 2000usize);
    let mut rows = Vec::new();
    println!(
        "{:<30} {:>10} {:>10} {:>10} {:>10} {:>10} {:>8} {:>8}",
        "query",
        "parse_p50",
        "parse_p95",
        "chsql_p50",
        "chsql_p95",
        "nano_p50",
        "p_alloc",
        "g_alloc"
    );
    let mut acc: [Vec<f64>; 3] = Default::default();
    for q in queries().iter().filter(|q| q.ds.is_none()) {
        let range = TimeRange {
            start: end - Duration::days(q.days as i64),
            end,
        };
        let gen = ClickHouseSqlGenerator::scoped_with_table(
            "nanosiem.ocsf_logs",
            nanosiem_core::query::GeneratorScope::unrestricted(),
        )
        .with_profile(Arc::new(OcsfProfile::new()));
        let us = |t: Instant| t.elapsed().as_secs_f64() * 1e6;
        let (mut p, mut g, mut s) = (vec![], vec![], vec![]);
        let (mut pa, mut ga) = (0, 0);
        for i in 0..n + 100 {
            let a = ALLOCS.load(Relaxed);
            let t = Instant::now();
            let ast = parse_query(q.npl).unwrap_or_else(|e| panic!("{}: {e}", q.name));
            let dp = us(t);
            let b = ALLOCS.load(Relaxed);
            let t = Instant::now();
            let _sql = std::hint::black_box(
                gen.generate(&ast, &range)
                    .unwrap_or_else(|e| panic!("{}: {e}", q.name)),
            );
            let dg = us(t);
            let c = ALLOCS.load(Relaxed);
            let t = Instant::now();
            let _ = std::hint::black_box(nano_spool::query::parse_and_optimize(q.npl));
            let ds = us(t);
            if i >= 100 {
                p.push(dp);
                g.push(dg);
                s.push(ds);
                pa += b - a;
                ga += c - b;
            }
        }
        acc[0].extend(&p);
        acc[1].extend(&g);
        acc[2].extend(&s);
        let r = json!({"name": q.name, "parse_p50_us": pct(&mut p, 0.5), "parse_p95_us": pct(&mut p, 0.95), "chsql_p50_us": pct(&mut g, 0.5),
            "chsql_p95_us": pct(&mut g, 0.95), "nano_plan_p50_us": pct(&mut s, 0.5), "parse_allocs": pa / n as u64, "chsql_allocs": ga / n as u64});
        println!(
            "{:<30} {:>10.1} {:>10.1} {:>10.1} {:>10.1} {:>10.1} {:>8} {:>8}",
            q.name,
            r["parse_p50_us"].as_f64().unwrap(),
            r["parse_p95_us"].as_f64().unwrap(),
            r["chsql_p50_us"].as_f64().unwrap(),
            r["chsql_p95_us"].as_f64().unwrap(),
            r["nano_plan_p50_us"].as_f64().unwrap(),
            pa / n as u64,
            ga / n as u64
        );
        rows.push(r);
    }
    let all = json!({"parse_p50_us": pct(&mut acc[0], 0.5), "parse_p95_us": pct(&mut acc[0], 0.95), "chsql_p50_us": pct(&mut acc[1], 0.5),
        "chsql_p95_us": pct(&mut acc[1], 0.95), "nano_plan_p50_us": pct(&mut acc[2], 0.5), "nano_plan_p95_us": pct(&mut acc[2], 0.95)});
    println!("ALL {all}");
    std::fs::write(
        out,
        serde_json::to_vec_pretty(&json!({"all": all, "queries": rows})).unwrap(),
    )
    .unwrap();
}

fn seed_extra(dir: &str) {
    use nano_spool::storage::behavior_ledger::DeviationRecord;
    use nano_spool::storage::live_store::{write_segment_atomic_with_sidecar, ManifestCoordinator};
    let anchor = Utc::now().timestamp_millis();
    let rels = [
        "process.host_process",
        "auth.user_country",
        "cloud.principal_op_family",
        "process.user_process",
        "auth.user_device",
    ];
    let (segs, per) = (
        env("BENCH_DEV_SEGMENTS", 10usize),
        env("BENCH_DEV_ROWS", 20_000usize),
    );
    let day = 86_400_000i64;
    for s in 0..segs {
        let recs: Vec<_> = (0..per).map(|i| {
            let ts = anchor - (s as i64 + 1) * 3 * day + (i as i64 * 3 * day) / per as i64;
            let d: DeviationRecord = serde_json::from_value(json!({
                "tenant_id": "default", "event_time_ms": ts, "ingest_time_ms": ts + 1000, "relation": rels[i % rels.len()],
                "subject": format!("user-{:03}", (i * 7 + s) % 200), "object": format!("obj-{}.exe", (i * 31 + s) % 4000),
                "observed": 1.0 + (i % 17) as f64, "expected": 0.05, "peer_expected": 0.1, "surprise_bits": ((i * 37) % 4000) as f64 / 100.0,
                "active_days": 21, "coverage": "full", "baseline_version": 1, "shadow": i % 3 == 0, "origin_source_type": "windows_sysmon",
                "parser_quarantined": false, "fast_lane_ewma": 0.2, "lexical_perplexity_bits": 3.1, "privileged_budget_30d": 0,
                "exemplar_event_uids": [format!("{:032x}", i)], "device_hostname": format!("wkstn-{:03}.corp.internal", i % 512)
            })).expect("DeviationRecord shape");
            d.to_ocsf_record((s % 1024) as u16, i as u64)
        }).collect();
        let name = format!("scale_c2099_{s:04}.seg");
        let cfg = nano_spool::storage::WriterConfig {
            stripe_rows: 8_192,
            tenant_id: "default".into(),
            logical_path: Some(name.clone()),
            ..Default::default()
        };
        write_segment_atomic_with_sidecar(std::path::Path::new(dir).join(&name), recs, cfg)
            .unwrap();
    }
    seed_wide(dir, anchor);
    let _ = std::fs::remove_file(format!("{dir}/manifest.json"));
    ManifestCoordinator::open(dir).unwrap();
    std::fs::write(
        format!("{dir}/bench-anchor.json"),
        json!({"anchor_ms": anchor}).to_string(),
    )
    .unwrap();
    println!("added {segs} deviation segments x {per} rows; anchor_ms={anchor}");
}

/// Wide real-shape events (class 6005): 32 small segments from 12 vendors, about 90 columns each,
/// with vendor-only `unmapped` fields, arrays, JSON-string blobs, mixed types, empty strings,
/// missing values and non-ASCII text. This is what real parsed logs look like; the scale corpus
/// has narrow rows and hides the cost of `SELECT *` pages.
fn seed_wide(dir: &str, anchor: i64) {
    use nano_spool::storage::live_store::write_segment_atomic_with_sidecar;
    use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
    let per = env("BENCH_WIDE_ROWS", 160usize);
    for s in 0..32usize {
        let vendor = s % 12;
        let recs: Vec<_> = (0..per).map(|i| {
            let ts = anchor - 6 * 86_400_000 + ((i * 32 + s) as i64) * (6 * 86_400_000 / (32 * per as i64)) - 1_000;
            let n = i * 32 + s;
            let mut unmapped = serde_json::Map::new();
            let mut attrs = serde_json::Map::new();
            for a in 0..48 {
                if (i + a) % 5 != 0 {
                    attrs.insert(format!("attr_{a:02}"), json!(format!("v{}-{}", a, (n * 7 + a) % 23)));
                }
            }
            unmapped.insert(format!("vendor_{vendor}"), Value::Object(attrs));
            unmapped.insert("score".into(), json!(n % 100));
            unmapped.insert("ratio".into(), json!((n % 64) as f64 / 64.0));
            unmapped.insert("big".into(), json!(9_007_199_254_740_993i64 + n as i64));
            unmapped.insert("numeric_text".into(), json!([" 12 ", "7.5", "", "abc", "1e3"][n % 5]));
            unmapped.insert("mixed".into(), if n % 3 == 0 { json!(n % 4) } else { json!(format!("m{}", n % 4)) });
            unmapped.insert("blob".into(), json!(format!("{{\"kind\":\"k{}\",\"depth\":{{\"n\":{}}}}}", n % 6, n)));
            if n % 4 != 0 { unmapped.insert("flag".into(), json!(n % 2 == 0)); }
            let message = match n % 6 {
                0 => format!("Datastore quorum lost on shard {} after {} ms for user-{:03}", n % 40, n * 3, n % 200),
                1 => "quorum lost".to_string(),
                2 => format!("Échec de la réplication: nœud {} température 300\u{212A} KELVIN", n % 40),
                3 => String::new(),
                4 => format!("connection timeout for user-{:03} from 10.9.{}.{} to db-{}.corp.internal", n % 200, n % 250, i % 250, n % 40),
                _ => format!("SELECT * FROM t_{} WHERE id = {} -- 100% \\ \"quoted\"", n % 40, n),
            };
            let mut payload = json!({
                "class_uid": 6005, "class_name": "Datastore Activity", "category_uid": 6, "activity_id": 1 + n % 4,
                "activity_name": "Query", "severity_id": 1 + n % 5, "severity": (["Informational", "Low", "Medium", "High", "Critical"][n % 5]),
                "status_id": 1 + n % 2, "status": (["Success", "Failure"][n % 2]), "time": ts, "message": message,
                "raw_data": format!("<{}>{} vendor{} {}", 13 + n % 8, ts, vendor, message),
                "metadata": {"version": "1.10.0", "log_source": format!("wide_vendor_{vendor}"), "product": {"name": format!("Vendor {vendor}"), "vendor_name": "Acme"}, "correlation_uid": format!("corr-{n:06}")},
                "device": {"hostname": format!("db-{:02}.corp.internal", n % 40), "ip": format!("10.9.{}.{}", n % 250, i % 250), "os": {"name": "Linux", "type_id": 200}},
                "src_endpoint": {"ip": format!("10.8.{}.{}", n % 250, i % 250), "port": 40000 + n % 20000, "hostname": format!("app-{:02}", n % 60)},
                "dst_endpoint": {"ip": format!("10.9.{}.{}", n % 250, i % 250), "port": 5432},
                "user": {"name": format!("user-{:03}", n % 200), "uid": format!("{}", 1000 + n % 200), "type_id": 1},
                "actor": {"user": {"name": format!("svc-{:02}", n % 20)}, "process": {"name": "psql", "pid": 100 + n % 900}},
                "resources": (0..n % 4).map(|r| json!({"name": format!("table_{}", (n + r) % 30), "type": "table"})).collect::<Vec<_>>(),
                "unmapped": unmapped
            });
            match n % 7 {
                0 => { payload["status_detail"] = json!(""); }
                1 | 2 => {}
                x => { payload["status_detail"] = json!(format!("detail-{x}")); }
            }
            OcsfRecord {
                id: mint_uuidv8(ts, 6005, 0, n as u64), event_time_ms: ts, ingest_time_ms: ts + 50, class_uid: 6005,
                ocsf_version: OcsfVersion::V1_10, source_type_id: 100 + vendor as u16, source_type: format!("wide_vendor_{vendor}"),
                wire_bytes: 900, payload, matched_rule_ids: Vec::new(),
            }
        }).collect();
        let name = format!("scale_c6005_{s:04}.seg");
        let cfg = nano_spool::storage::WriterConfig {
            stripe_rows: 8_192,
            tenant_id: "default".into(),
            logical_path: Some(name.clone()),
            ..Default::default()
        };
        write_segment_atomic_with_sidecar(std::path::Path::new(dir).join(&name), recs, cfg)
            .unwrap();
    }
    println!("added 32 wide segments x {per} rows");
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("seed-extra") => seed_extra(&a[2]),
        Some("compile") => compile(&a[2]),
        Some("run") => run(&a[2], &a[3]).await,
        _ => panic!(
            "usage: search_bench seed-extra <dir> | compile <out.json> | run <dir> <out.json>"
        ),
    }
}
