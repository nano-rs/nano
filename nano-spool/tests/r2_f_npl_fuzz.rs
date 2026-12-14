// SPDX-License-Identifier: AGPL-3.0-or-later

//! Round 2 review, lane F: bounded, seeded, structure-aware fuzzing of the nPL parser and of the
//! two-gear executor on a tiny store. Run:
//!   cargo test -p nano-spool --test r2_f_npl_fuzz -- --nocapture --test-threads=1
//! Env: R2_SEED (default 0xF00D), R2_ITERS (scales loop counts, default 1).
#![allow(dead_code)]

#[path = "r2_f_harness.rs"]
mod harness;

use harness::{dump, Findings, Outcome, Rng, Runner, Target};
use nano_spool::query::{parse_and_optimize, parse_npl, DuckDbConfig, QueryEngine};
use nano_spool::storage::live_store::write_segment_atomic_with_sidecar;
use nano_spool::storage::{SegmentReader, WriterConfig};
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion, RbacScope};
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;

fn seed() -> u64 {
    std::env::var("R2_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0xF00D)
}
fn iters(base: usize) -> usize {
    let m: usize = std::env::var("R2_ITERS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    base * m
}

const VALID: &[&str] = &[
    "*",
    "error",
    r#"class_uid=1007 device.hostname="host-1""#,
    r#"user.name="user_3" OR user.name="user_4""#,
    r#"NOT process.name="chaos_worker" AND (bytes>10 OR bytes<=0)"#,
    r#"process.cmd_line=/seed=\d+/"#,
    r#"process.cmd_line=/(?i)SEED/ message!="x""#,
    r#"src_endpoint.ip IN ("10.99.0.10", "10.0.0.1")"#,
    r#"user.name NOT IN (a, b, c)"#,
    r#"message CONTAINS "row" | head 5"#,
    r#"device.hostname="host-*" | stats count by device.hostname"#,
    "* | stats count, sum(bytes), avg(bytes), min(bytes), max(bytes), dc(user.name) by class_uid",
    "* | stats count as total by user.name | where total > 1 | sort -total | head 3",
    "* | timechart span=1h count by device.hostname",
    "* | timechart span=5m sum(bytes)",
    "* | eval total=bytes+1, ratio=bytes/div | table total, ratio",
    r#"* | eval x=if(bytes>10, "big", "small") | stats count by x"#,
    r#"* | eval d=extract_domain(url), l=len(message), u=upper(user.name), e=entropy(message)"#,
    r#"* | eval s=substr(message, 2, 5), r=replace(message, "row", "ROW"), m=match(message, "r.w")"#,
    r#"* | eval p=pow(bytes, 2), q=sqrt(bytes), z=round(bytes/3, 2), a=abs(0-bytes), lg=log(bytes)"#,
    r#"* | eval c=cidr_match("10.0.0.0/8", src_endpoint.ip), t=strftime(time, "%Y-%m-%d"), b=base64_decode(message)"#,
    "* | dedup user.name | sort user.name | head 10",
    "* | top 5 user.name",
    "* | rare 3 device.hostname",
    "* | rename user.name as who | table who",
    "* | eventstats count as c by device.hostname | where c >= 2",
    "* | sort -bytes, +user.name | head 1000000",
    "* | fields user.name, bytes | limit 2",
    r#"elem(observables, name="a" AND value="b")"#,
    r#"* | where bytes > 5 AND user.name != "x" | stats max(bytes) as m"#,
    r#"* | eval big=9223372036854775807+1, neg=0-9223372036854775807-2, dz=1/0, md=5%0"#,
    r#"* | eval n=tonumber("1e400"), s=tostring(bytes), c=coalesce(nope, "d"), i=toint(message)"#,
    r#"* | eval dt=date_trunc("hour", time), dp=date_part("dow", time), sp=strptime(message, "%Y")"#,
];

const WORDS: &[&str] = &[
    "*", "error", "class_uid", "device.hostname", "user.name", "bytes", "div", "time", "message",
    "process.cmd_line", "src_endpoint.ip", "url", "nope", "a", "x", "count", "sum", "avg", "min",
    "max", "dc", "by", "as", "span", "AND", "OR", "NOT", "IN", "CONTAINS", "LIKE", "elem", "if",
    "case", "coalesce", "len", "substr", "replace", "match", "pow", "round", "abs", "sqrt", "log",
    "tonumber", "tostring", "toint", "strftime", "strptime", "date_trunc", "date_part",
    "cidr_match", "base64_decode", "hex_decode", "extract_domain", "entropy", "upper", "lower",
    "now", "true", "false", "null", "isnull", "where", "search", "eval", "stats", "eventstats",
    "timechart", "top", "rare", "dedup", "prevalence", "sort", "head", "limit", "table", "fields",
    "rename", "join", "asof_join", "tail", "on", "inner", "left",
];
const PUNCT: &[&str] = &[
    "|", "|", "|", "=", "!=", "==", ">", ">=", "<", "<=", "=~", "~", "(", ")", "(", ")", ",", "+",
    "-", "*", "/", "%", "\"", "'", "/", "\\", " ", " ", " ", "\t", "\n", ".", "[", "]", "[]", "{",
    "}", "!", "&&", "||", ":", ";", "`", "$", "^", "?",
];
const NUMS: &[&str] = &[
    "0", "1", "-1", "5", "10", "007", "9223372036854775807", "9223372036854775808",
    "-9223372036854775808", "18446744073709551615", "18446744073709551616",
    "99999999999999999999999999999999999999", "1e308", "1e309", "-1e309", "1e-400", "0.0", "-0",
    "NaN", "inf", "-inf", "0x10", "1_000", "1.", ".5", "1e", "1.7976931348623157e308",
    "4294967296", "2147483648", "-2147483649",
];
const SPANS: &[&str] = &[
    "span=1h", "span=5m", "span=0", "span=0s", "span=0ms", "span=-5m", "span=-1ms", "span=1",
    "span=9223372036854775807d", "span=9223372036854775807ms", "span=2562047788016h", "span=1ms",
    "span=", "span=h", "span=1w", "span=1.5h", "span=106751991168d", "SPAN=1d",
    "span=-9223372036854775808ms",
];
const MULTI: &[&str] = &[
    "é", "número", "ñ", "ß", "日本語", "字", "😀", "👨‍👩‍👧", "\u{301}", "\u{200b}", "\u{feff}", "\u{202e}",
    "Ω", "ı", "İ", "ǅ", "ﬀ", "\u{a0}", "\u{2028}", "\u{0}", "\u{7f}", "\u{80}", "\u{ffff}", "\u{10ffff}",
    "“", "”", "‘", "’", "＝", "｜", "（", "）", "／", "＂",
];
const REGEXES: &[&str] = &[
    "/a/", "/(?i)a/", "/a/i", "/(a+)+$/", "/(a|aa)+$/", "/(.*a){20}/", "/a{1000}{1000}/",
    "/a{4294967296}/", "/[/", "/(/", "/\\/", "/(?P<n>a)\\k<n>/", "/\\p{Greek}+/", "/(?x) a b /",
    "/\\d{1,99999}/", "/(((((((((((a)))))))))))/", "/[\\w-\\d]/", "/a**/", "/(?<=a)b/", "/\\1/",
    "//", "/", "/é+ñ*/", "/\\x{110000}/", "/[^\\x00-\\x{10FFFF}]/", "/.{0,1000}.{0,1000}.{0,1000}/",
    "/(?s).*(?-s)/", "/\\b{start}/",
];

fn gen_soup(r: &mut Rng) -> String {
    let n = 1 + r.below(40);
    let mut s = String::new();
    for _ in 0..n {
        match r.below(100) {
            0..=39 => s.push_str(r.pick(WORDS)),
            40..=64 => s.push_str(r.pick(PUNCT)),
            65..=74 => s.push_str(r.pick(NUMS)),
            75..=80 => s.push_str(r.pick(SPANS)),
            81..=88 => s.push_str(r.pick(MULTI)),
            89..=94 => s.push_str(r.pick(REGEXES)),
            _ => {
                s.push('"');
                s.push_str(r.pick(MULTI));
                s.push_str(r.pick(WORDS));
                if r.chance(80) {
                    s.push('"');
                }
            }
        }
        if r.chance(55) {
            s.push(' ');
        }
    }
    s
}

/// Grammar-shaped generator: mostly valid pipelines with hostile leaves.
fn gen_pipeline(r: &mut Rng) -> String {
    fn field(r: &mut Rng) -> String {
        if r.chance(12) {
            format!("{}{}", r.pick(WORDS), r.pick(MULTI))
        } else {
            r.pick(&[
                "bytes", "div", "user.name", "device.hostname", "message", "class_uid", "time",
                "src_endpoint.ip", "url", "nope", "unmapped.chaos_seed", "big", "neg", "f",
            ])
            .to_string()
        }
    }
    fn lit(r: &mut Rng) -> String {
        match r.below(6) {
            0 | 1 => r.pick(NUMS).to_string(),
            2 => format!("\"{}\"", r.pick(MULTI)),
            3 => format!("\"{}{}\"", r.pick(WORDS), r.pick(MULTI)),
            4 => "\"\"".to_string(),
            _ => field(r),
        }
    }
    fn expr(r: &mut Rng, d: usize) -> String {
        if d > 4 || r.chance(30) {
            return lit(r);
        }
        match r.below(8) {
            0 | 1 | 2 => format!(
                "{} {} {}",
                expr(r, d + 1),
                r.pick(&["+", "-", "*", "/", "%", ">", "<", "==", "!=", ">=", "<=", "AND", "OR"]),
                expr(r, d + 1)
            ),
            3 => format!("({})", expr(r, d + 1)),
            4 => format!("-{}", expr(r, d + 1)),
            _ => {
                let f = r.pick(&[
                    "if", "case", "coalesce", "len", "substr", "replace", "match", "pow", "round",
                    "abs", "sqrt", "log", "ln", "log10", "tonumber", "tostring", "toint",
                    "strftime", "strptime", "date_trunc", "date_part", "cidr_match",
                    "base64_decode", "base64_encode", "hex_decode", "extract_domain",
                    "extract_tld", "entropy", "upper", "lower", "trim", "reverse", "min", "max",
                    "floor", "ceil", "nullif", "in", "like", "contains", "startswith", "concat",
                    "url_decode", "url_encode", "defang", "refang", "is_rfc1918", "ip_version",
                    "isnull", "now", "regex_match", "typeof",
                ]);
                let argc = r.below(4);
                let args: Vec<String> = (0..argc).map(|_| expr(r, d + 1)).collect();
                format!("{f}({})", args.join(", "))
            }
        }
    }
    fn filt(r: &mut Rng, d: usize) -> String {
        if d > 3 || r.chance(40) {
            return match r.below(7) {
                0 => "*".into(),
                1 => format!("{}={}", field(r), lit(r)),
                2 => format!("{}{}{}", field(r), r.pick(&["!=", ">", "<", ">=", "<=", "=~"]), lit(r)),
                3 => format!("{}={}", field(r), r.pick(REGEXES)),
                4 => format!("{} IN ({}, {})", field(r), lit(r), lit(r)),
                5 => format!("{} CONTAINS {}", field(r), lit(r)),
                _ => lit(r),
            };
        }
        match r.below(4) {
            0 => format!("({})", filt(r, d + 1)),
            1 => format!("NOT {}", filt(r, d + 1)),
            2 => format!("{} OR {}", filt(r, d + 1), filt(r, d + 1)),
            _ => format!("{} AND {}", filt(r, d + 1), filt(r, d + 1)),
        }
    }
    fn agg(r: &mut Rng) -> String {
        let f = r.pick(&["count", "sum", "avg", "min", "max", "dc", "mean", "distinct_count", "p95", "values"]);
        let mut s = if f == "count" && r.chance(60) {
            "count".to_string()
        } else {
            format!("{f}({})", field(r))
        };
        if r.chance(35) {
            s.push_str(&format!(" as {}", field(r)));
        }
        s
    }
    let mut q = filt(r, 0);
    for _ in 0..r.below(5) {
        q.push_str(" | ");
        let stage = match r.below(14) {
            0 => format!("where {}", filt(r, 1)),
            1 | 2 => format!("eval {}={}", field(r), expr(r, 0)),
            3 | 4 => format!("stats {} by {}", agg(r), field(r)),
            5 => format!("stats {}, {}", agg(r), agg(r)),
            6 => format!("timechart {} {} by {}", r.pick(SPANS), agg(r), field(r)),
            7 => format!("sort {}{}", r.pick(&["-", "+", ""]), field(r)),
            8 => format!("{} {}", r.pick(&["head", "limit", "tail"]), r.pick(NUMS)),
            9 => format!("dedup {}", field(r)),
            10 => format!("top {} {}", r.pick(NUMS), field(r)),
            11 => format!("rare {} {}", r.pick(NUMS), field(r)),
            12 => format!("eventstats {} by {}", agg(r), field(r)),
            _ => format!("table {}, {}", field(r), field(r)),
        };
        q.push_str(&stage);
    }
    q
}

fn mutate(r: &mut Rng, base: &str) -> String {
    let mut chars: Vec<char> = base.chars().collect();
    for _ in 0..(1 + r.below(4)) {
        let pos = r.below(chars.len() + 1);
        match r.below(9) {
            0 | 1 => {
                // multibyte char next to an operator or quote
                let ins: Vec<char> = r.pick(MULTI).chars().collect();
                let target = chars
                    .iter()
                    .enumerate()
                    .filter(|(_, c)| "=|()\"/,<>! ".contains(**c))
                    .map(|(i, _)| i)
                    .collect::<Vec<_>>();
                let at = if target.is_empty() {
                    pos
                } else {
                    (r.pick(&target) + r.below(2)).min(chars.len())
                };
                for (k, c) in ins.into_iter().enumerate() {
                    chars.insert(at + k, c);
                }
            }
            2 => {
                if !chars.is_empty() {
                    chars.remove(pos.min(chars.len() - 1));
                }
            }
            3 => {
                let ins: Vec<char> = r.pick(PUNCT).chars().collect();
                for (k, c) in ins.into_iter().enumerate() {
                    chars.insert(pos + k, c);
                }
            }
            4 => {
                let ins: Vec<char> = r.pick(NUMS).chars().collect();
                for (k, c) in ins.into_iter().enumerate() {
                    chars.insert(pos + k, c);
                }
            }
            5 => {
                // duplicate a span
                if chars.len() > 2 {
                    let a = r.below(chars.len());
                    let b = (a + 1 + r.below(12)).min(chars.len());
                    let span: Vec<char> = chars[a..b].to_vec();
                    for (k, c) in span.into_iter().enumerate() {
                        chars.insert(pos.min(chars.len() - 1) + k, c);
                    }
                }
            }
            6 => chars.truncate(pos),
            7 => {
                let ins: Vec<char> = format!(" {} ", r.pick(WORDS)).chars().collect();
                for (k, c) in ins.into_iter().enumerate() {
                    chars.insert(pos + k, c);
                }
            }
            _ => {
                if !chars.is_empty() {
                    let i = pos.min(chars.len() - 1);
                    chars[i] = char::from_u32(r.next() as u32 % 0x250).unwrap_or('?');
                }
            }
        }
    }
    chars.into_iter().collect()
}

fn gen_unicode(r: &mut Rng) -> String {
    let n = r.below(48);
    let mut s = String::new();
    for _ in 0..n {
        match r.below(10) {
            0..=2 => s.push_str(r.pick(MULTI)),
            3..=5 => s.push_str(r.pick(PUNCT)),
            6 => s.push_str(r.pick(WORDS)),
            7 => {
                if let Some(c) = char::from_u32((r.next() as u32) % 0x11_0000) {
                    s.push(c)
                }
            }
            _ => s.push((0x20u8 + (r.next() % 95) as u8) as char),
        }
    }
    s
}

fn gen_input(r: &mut Rng) -> String {
    match r.below(100) {
        0..=9 => {
            let n = r.below(64);
            String::from_utf8_lossy(&r.bytes(n)).into_owned()
        }
        10..=24 => gen_unicode(r),
        25..=44 => gen_soup(r),
        45..=69 => gen_pipeline(r),
        _ => {
            let base = if r.chance(50) {
                r.pick(VALID).to_string()
            } else {
                gen_pipeline(r)
            };
            mutate(r, &base)
        }
    }
}

fn parse_target() -> Target {
    Arc::new(|input: &[u8]| {
        let s = String::from_utf8_lossy(input);
        let a = parse_npl(&s).is_ok();
        let b = match parse_and_optimize(&s) {
            Ok(plan) => {
                let _ = plan.validate_eval_functions();
                let _ = format!("{plan:?}").len();
                true
            }
            Err(_) => false,
        };
        format!("parse_ok={a} opt_ok={b}")
    })
}

#[test]
#[ignore = "R2: heavy fuzz/load/measurement run; run explicitly with --ignored under memcap-run"]
fn r2_fuzz_npl_parser() {
    harness::process_deadline(900);
    let seed = seed();
    let n = iters(200_000);
    let mut r = Rng::new(seed);
    // 2 MiB stack: same as a tokio worker / spawn_blocking thread.
    let mut runner = Runner::new(parse_target(), Duration::from_secs(5), 2 * 1024 * 1024);
    let mut f = Findings::default();
    for q in VALID {
        let out = runner.run(q.as_bytes());
        if !matches!(&out, Outcome::Ok(c) if c.contains("parse_ok=true")) {
            println!("NOTE: corpus query not accepted: {q:?} -> {out:?}");
        }
        f.record(q.as_bytes(), &out);
    }
    for _ in 0..n {
        let s = gen_input(&mut r);
        if s.len() > 4096 {
            continue;
        }
        let out = runner.run(s.as_bytes());
        f.record(s.as_bytes(), &out);
    }
    f.report("npl-parser", seed, &mut runner, true);
    assert!(
        f.panics.is_empty() && f.hangs.is_empty(),
        "nPL parser fuzz: {} distinct panics, {} hangs (seed={seed}); see report above",
        f.panics.len(),
        f.hangs.len()
    );
}

// ------------------------------------------------------------------------------------------
// Executor fuzz on a tiny store, both gears.
// ------------------------------------------------------------------------------------------

fn tiny_store(dir: &std::path::Path) -> Vec<Arc<SegmentReader>> {
    let base = 1_795_900_000_000i64;
    let mut out = Vec::new();
    for (seg_idx, class_uid) in [(0u64, 1007u32), (1, 3002)] {
        let recs: Vec<OcsfRecord> = (0..24u64)
            .map(|i| {
                let seed = seg_idx * 100 + i;
                let t = base + (i as i64) * 60_000;
                let bytes: i64 = match i % 8 {
                    0 => 0,
                    1 => -1,
                    2 => i64::MAX,
                    3 => i64::MIN,
                    4 => 1,
                    _ => (i as i64) * 37,
                };
                let payload = json!({
                    "class_uid": class_uid,
                    "category_uid": 1,
                    "activity_id": 1,
                    "time": t,
                    "bytes": bytes,
                    "div": (i % 3) as i64,
                    "f": if i % 5 == 0 { 0.0 } else { (i as f64) * 1.5e300 },
                    "url": format!("https://sub{}.exämple.com/p?q={i}", i % 3),
                    "device": { "hostname": format!("host-{}", i % 4) },
                    "user": { "name": if i % 6 == 0 { "número-ñ-日本".to_string() } else { format!("user_{}", i % 5) } },
                    "process": { "name": "chaos_worker", "cmd_line": format!("chaos_worker --seed={seed}") },
                    "src_endpoint": { "ip": if i % 7 == 0 { "not-an-ip".to_string() } else { format!("10.99.0.{}", i) } },
                    "message": if i % 9 == 0 { String::new() } else { format!("row {i} 😀 é {}", "a".repeat((i % 4) as usize * 9)) },
                    "observables": [ { "name": "a", "value": "b" }, { "name": "c", "value": format!("{i}") } ],
                    "unmapped": { "chaos_seed": seed },
                    "metadata": { "version": "1.10.0", "log_source": "r2_f" }
                });
                let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
                OcsfRecord {
                    id: mint_uuidv8(t, class_uid, 1, seed),
                    event_time_ms: t,
                    ingest_time_ms: t + 5,
                    class_uid,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: 1,
                    source_type: "r2_f".to_string(),
                    payload,
                    wire_bytes,
                    matched_rule_ids: Vec::new(),
                }
            })
            .collect();
        let path = dir.join(format!("r2f_{seg_idx}.seg"));
        write_segment_atomic_with_sidecar(
            &path,
            recs,
            WriterConfig {
                segment_id: format!("r2f_{seg_idx}"),
                ..WriterConfig::default()
            },
        )
        .unwrap();
        out.push(Arc::new(SegmentReader::open_local(&path).unwrap()));
    }
    out
}

fn exec_target(dir: &std::path::Path, gear2: bool) -> Target {
    let segs = tiny_store(dir);
    let engine = QueryEngine::new(DuckDbConfig {
        memory_limit: "256MB".to_string(),
        threads: 2,
        ..DuckDbConfig::default()
    });
    Arc::new(move |input: &[u8]| {
        let s = String::from_utf8_lossy(input);
        let rbac = RbacScope::default();
        let res = if gear2 {
            engine.execute_npl_forced_gear2(&s, &segs, &rbac)
        } else {
            engine.execute_npl(&s, &segs, &rbac)
        };
        match res {
            Ok((qr, _)) => format!("ok gear={}", qr.executed_gear),
            Err(_) => "err".to_string(),
        }
    })
}

fn gen_exec_input(r: &mut Rng) -> String {
    match r.below(100) {
        0..=54 => gen_pipeline(r),
        55..=64 => gen_soup(r),
        _ => {
            let base = if r.chance(60) {
                r.pick(VALID).to_string()
            } else {
                gen_pipeline(r)
            };
            mutate(r, &base)
        }
    }
}

fn run_exec_fuzz(label: &str, gear2: bool, n: usize) {
    harness::process_deadline(900);
    let seed = seed();
    let tmp = tempfile::tempdir().unwrap();
    let mut r = Rng::new(seed ^ 0xE8EC);
    let mut runner = Runner::new(
        exec_target(tmp.path(), gear2),
        Duration::from_secs(8),
        2 * 1024 * 1024,
    );
    let mut f = Findings::default();
    for q in VALID {
        let out = runner.run(q.as_bytes());
        if !matches!(&out, Outcome::Ok(c) if c.starts_with("ok")) {
            println!("NOTE[{label}]: corpus query did not execute: {q:?} -> {out:?}");
        }
        f.record(q.as_bytes(), &out);
    }
    let started = std::time::Instant::now();
    for _ in 0..n {
        if started.elapsed() > Duration::from_secs(100) {
            println!("[{label}] time budget reached after {} execs", f.execs);
            break;
        }
        let s = gen_exec_input(&mut r);
        if s.len() > 2048 {
            continue;
        }
        let out = runner.run(s.as_bytes());
        f.record(s.as_bytes(), &out);
    }
    f.report(label, seed, &mut runner, true);
    assert!(
        f.panics.is_empty() && f.hangs.is_empty(),
        "{label}: {} distinct panics, {} hangs (seed={seed}); see report above",
        f.panics.len(),
        f.hangs.len()
    );
}

#[test]
#[ignore = "R2: heavy fuzz/load/measurement run; run explicitly with --ignored under memcap-run"]
fn r2_fuzz_npl_exec_auto_gear() {
    run_exec_fuzz("npl-exec-auto", false, iters(20_000));
}

#[test]
#[ignore = "R2: heavy fuzz/load/measurement run; run explicitly with --ignored under memcap-run"]
fn r2_fuzz_npl_exec_forced_gear2() {
    run_exec_fuzz("npl-exec-gear2", true, iters(6_000));
}

// ------------------------------------------------------------------------------------------
// Deep nesting / very long inputs. A stack overflow is an abort (not an unwind), so each case
// is selected by env and run as its own process:
//   R2_CASE=<name> R2_N=<n> cargo test ... --test r2_f_npl_fuzz r2_deep_case -- --exact --nocapture
// ------------------------------------------------------------------------------------------

fn deep_input(case: &str, n: usize) -> String {
    match case {
        "paren_filter" => format!("{}a=1{}", "(".repeat(n), ")".repeat(n)),
        "not_chain" => format!("{}a=1", "NOT ".repeat(n)),
        "bang_chain" => format!("{}a=1", "!".repeat(n)),
        "or_chain" => vec!["a=1"; n].join(" OR "),
        "and_chain" => vec!["a=1"; n].join(" AND "),
        "implicit_and_chain" => vec!["a=1"; n].join(" "),
        "eval_paren" => format!("* | eval x={}1{}", "(".repeat(n), ")".repeat(n)),
        "eval_neg" => format!("* | eval x={}1", "-".repeat(n)),
        "eval_not" => format!("* | eval x={}1", "NOT ".repeat(n)),
        "eval_add_chain" => format!("* | eval x={}", vec!["1"; n].join("+")),
        "eval_fn_nest" => format!("* | eval x={}1{}", "abs(".repeat(n), ")".repeat(n)),
        "eval_if_nest" => format!("* | eval x={}1{}", "if(1,".repeat(n), ",0)".repeat(n)),
        "where_paren" => format!("* | where {}a=1{}", "(".repeat(n), ")".repeat(n)),
        "where_or_chain" => format!("* | where {}", vec!["a=1"; n].join(" OR ")),
        "pipes" => format!("*{}", " | head 5".repeat(n)),
        "eval_stages" => format!("*{}", " | eval x=x+1".repeat(n)),
        "in_list" => format!("a IN ({})", vec!["1"; n].join(",")),
        "stats_aggs" => format!("* | stats {}", vec!["count"; n].join(",")),
        "elem_preds" => format!("elem(o, {})", vec!["a=1"; n].join(" AND ")),
        "unterminated_str" => format!("a=\"{}", "x".repeat(n)),
        "unterminated_regex" => format!("a=/{}", "x".repeat(n)),
        "regex_nest" => format!("a=/{}a{}/", "(".repeat(n), ")".repeat(n)),
        "regex_rep" => format!("a=/{}/", "a{999}".repeat(n)),
        "eval_concat_chain" => format!("* | eval x={}", vec!["a"; n].join(" . ")),
        "eval_cmp_chain" => format!("* | eval x={}", vec!["1"; n].join("==")),
        "eval_and_chain" => format!("* | eval x={}", vec!["a"; n].join(" AND ")),
        "eval_or_chain" => format!("* | eval x={}", vec!["a"; n].join("||")),
        "eval_mul_chain" => format!("* | eval x={}", vec!["2"; n].join("*")),
        "eval_fn_args" => format!("* | eval x=coalesce({})", vec!["a"; n].join(",")),
        "eval_assignments" => format!("* | eval {}", (0..n).map(|i| format!("x{i}=1")).collect::<Vec<_>>().join(",")),
        "where_fn_chain" => format!("* | where {}", vec!["len(a)>1"; n].join(" AND ")),
        "where_stages" => format!("*{}", " | where a=1".repeat(n)),
        "where_after_eval_stages" => format!("* | eval a=1{}", " | where a=1".repeat(n)),
        "rename_stages" => format!("*{}", " | rename a as b".repeat(n)),
        "sort_keys" => format!("* | sort {}", vec!["-a"; n].join(",")),
        "table_fields" => format!("* | table {}", vec!["a"; n].join(",")),
        "stats_by_fields" => format!("* | stats count by {}", (0..n).map(|i| format!("f{i}")).collect::<Vec<_>>().join(",")),
        "regex_many" => vec!["a=/x{50}y{50}/"; n].join(" OR "),
        "regex_big_rep" => vec!["a=/(?:x{1000}){1000}/"; n].join(" OR "),
        "slash_ws" => format!("a={}", " /x/ ".repeat(n)),
        "quote_escapes" => format!("a=\"{}\"", "\\\"".repeat(n)),
        "keywords" => vec!["kw"; n].join(" "),
        "risk_params" => format!("* | risk score=5 {}", vec!["reason=\"x\""; n].join(" ")),
        "top_fields" => format!("* | top {}", vec!["a"; n].join(",")),
        "glob_stars" => format!("a={}", "*a".repeat(n)),
        "like_pct" => format!("a like \"{}\"", "%a".repeat(n)),
        "auto_g2_eval_stages" => format!("* | eventstats count as c by user.name{}", " | eval x=c+1".repeat(n)),
        "auto_g2_and_chain" => format!("* | eventstats count as c by user.name | eval x={}", vec!["c"; n].join(" AND ")),
        "auto_g2_heads" => format!("* | eventstats count as c by user.name{}", " | head 5".repeat(n)),
        other => panic!("unknown R2_CASE {other}"),
    }
}

pub const DEEP_CASES: &[&str] = &[
    "paren_filter", "not_chain", "bang_chain", "or_chain", "and_chain", "implicit_and_chain",
    "eval_paren", "eval_neg", "eval_not", "eval_add_chain", "eval_fn_nest", "eval_if_nest",
    "where_paren", "where_or_chain", "pipes", "eval_stages", "in_list", "stats_aggs",
    "elem_preds", "unterminated_str", "unterminated_regex", "regex_nest", "regex_rep",
    "eval_concat_chain", "eval_cmp_chain", "eval_and_chain", "eval_or_chain", "eval_mul_chain",
    "eval_fn_args", "eval_assignments", "where_fn_chain", "where_stages", "where_after_eval_stages",
    "rename_stages", "sort_keys", "table_fields", "stats_by_fields", "regex_many", "regex_big_rep",
    "slash_ws", "quote_escapes", "keywords", "risk_params", "top_fields", "glob_stars", "like_pct",
];

/// Step 0: the known Critical. These inputs made `tokenize_eval` loop forever at 4477b4c800.
/// At HEAD they must return a clean error within milliseconds and allocate almost nothing.
#[test]
fn r2_step0_lone_amp_pipe_terminates() {
    harness::process_deadline(120);
    let mut runner = Runner::new(parse_target(), Duration::from_secs(3), 2 * 1024 * 1024);
    runner.echo = true;
    let mut bad = Vec::new();
    let mut inputs: Vec<String> = [
        "* | eval x = a & b", "* | eval x = a | b", "* | eval x = (a | b)", "* | eval x = &",
        "* | eval x=&", "* | eval x = a &", "* | eval x = (a |)", "* | eval x = a && b & c",
        "* | where len(a) & 1", "* | where (len(a) | 1) > 0", "* | where a & b", "a & b", "(a | b)",
        "* | eval x = a ^ b", "* | eval x = a ~ b", "* | eval x = a ; b", "* | eval x = a ` b",
        "* | eval x = a . . b", "* | eval x = .", "* | eval x = a.", "* | eval x = .5.", "* | eval x = a\u{0}b",
        "* | eval x = \u{feff}", "* | eval x = \u{a0}&\u{a0}", "* | where \u{2028}", "* | eval x = a \u{ff06} b",
    ].iter().map(|s| s.to_string()).collect();
    // every single char (ASCII + a multibyte sample) in 4 positions, eval + where + head filter
    let mut cs: Vec<char> = (0u8..=0x7f).map(|b| b as char).collect();
    cs.extend(MULTI.iter().flat_map(|m| m.chars()));
    for c in cs {
        for t in ["* | eval x = a {} b", "* | eval x = ({})", "* | eval x = {}", "* | eval x = a{}{}b",
                  "* | where f(a) {} b", "* | where ({})", "a {} b", "({})", "a={}", "* | stats count by {}",
                  "* | timechart span=1{} count", "* | sort {}", "* | head {}", "* | risk score={}"] {
            inputs.push(t.replace("{}", &c.to_string()));
        }
    }
    for q in &inputs {
        harness::alloc_reset_peak();
        let before = harness::alloc_live();
        let t0 = std::time::Instant::now();
        let out = runner.run(q.as_bytes());
        let el = t0.elapsed();
        let grew = harness::alloc_peak().saturating_sub(before);
        if el > Duration::from_millis(500) || grew > 8 * 1024 * 1024 || matches!(out, Outcome::Panic(_)) {
            println!("SUSPECT {:?} elapsed={el:?} alloc_growth={grew} out={out:?}", q);
            bad.push(q.clone());
        }
    }
    let out = runner.run(b"* | eval x = a & b");
    println!("STEP0 repro `* | eval x = a & b` -> {out:?}");
    assert!(matches!(&out, Outcome::Ok(c) if c == "parse_ok=false opt_ok=false"), "must be a clean parse error: {out:?}");
    assert!(bad.is_empty(), "{} suspect inputs: {bad:?}", bad.len());
    println!("STEP0 OK: {} inputs, all returned fast with bounded allocation", inputs.len());
}

/// Parse-time scaling. For each case and each target byte length, parse + optimize on a thread
/// with R2_STACK_KB (default 2048) of stack and print time and peak heap growth.
/// A stack overflow aborts the process: the last "SCALE-START" line names the culprit.
/// Env: R2_CASES (comma list, default all), R2_SKIP (comma list), R2_SIZES (bytes, default 1000,10000,100000).
#[test]
#[ignore = "R2: heavy fuzz/load/measurement run; run explicitly with --ignored under memcap-run"]
fn r2_scale_parse() {
    harness::process_deadline(1500);
    harness::init_alloc_cap();
    let stack_kb: usize = std::env::var("R2_STACK_KB").ok().and_then(|s| s.parse().ok()).unwrap_or(2048);
    let sizes: Vec<usize> = std::env::var("R2_SIZES").ok().map(|s| s.split(',').filter_map(|x| x.parse().ok()).collect())
        .unwrap_or_else(|| vec![1000, 10_000, 100_000]);
    let only: Option<Vec<String>> = std::env::var("R2_CASES").ok().map(|s| s.split(',').map(|x| x.to_string()).collect());
    let skip: Vec<String> = std::env::var("R2_SKIP").ok().map(|s| s.split(',').map(|x| x.to_string()).collect()).unwrap_or_default();
    let do_exec = std::env::var("R2_EXEC").map(|v| v == "1").unwrap_or(false);
    let tmp = tempfile::tempdir().unwrap();
    let segs = if do_exec { tiny_store(tmp.path()) } else { Vec::new() };
    let engine = Arc::new(QueryEngine::new(DuckDbConfig { memory_limit: "256MB".to_string(), threads: 2, ..DuckDbConfig::default() }));
    let mut slow = Vec::new();
    for case in DEEP_CASES {
        if skip.iter().any(|s| s == case) || only.as_ref().is_some_and(|o| !o.iter().any(|s| s == case)) {
            continue;
        }
        let mut prev: Option<(usize, f64)> = None;
        for &target in &sizes {
            // find n so that the input is about `target` bytes
            let unit = deep_input(case, 64).len().saturating_sub(deep_input(case, 32).len()).max(1) as f64 / 32.0;
            let n = ((target as f64) / unit).max(1.0) as usize;
            let q = deep_input(case, n);
            let len = q.len();
            println!("SCALE-START case={case} n={n} len={len} stack_kb={stack_kb} exec={do_exec}");
            use std::io::Write as _;
            let _ = std::io::stdout().flush();
            let _ = std::fs::write(format!("{}/cur-scale.txt", std::env::var("R2_CUR_DIR").unwrap_or_else(|_| std::env::temp_dir().join("r2-f").display().to_string())), format!("case={case} n={n}"));
            harness::alloc_reset_peak();
            let before = harness::alloc_live();
            let (tx, rx) = std::sync::mpsc::channel();
            let segs2 = segs.clone();
            let eng = Arc::clone(&engine);
            std::thread::Builder::new().name("r2scale".into()).stack_size(stack_kb * 1024).spawn(move || {
                let t0 = std::time::Instant::now();
                let r = parse_and_optimize(&q);
                let ok = r.is_ok();
                let err = r.as_ref().err().map(|e| format!("{e:#}").chars().take(90).collect::<String>()).unwrap_or_default();
                let t_parse = t0.elapsed();
                let t1 = std::time::Instant::now();
                drop(r);
                let t_drop = t1.elapsed();
                let mut ex = String::new();
                if do_exec && ok {
                    let t2 = std::time::Instant::now();
                    let g1 = eng.execute_npl(&q, &segs2, &RbacScope::default()).map(|(r, _)| format!("ok rows={}", r.rows.len())).unwrap_or_else(|e| format!("err {}", format!("{e:#}").chars().take(80).collect::<String>()));
                    let g1ms = t2.elapsed().as_millis();
                    let t3 = std::time::Instant::now();
                    let g2 = eng.execute_npl_forced_gear2(&q, &segs2, &RbacScope::default()).map(|(r, _)| format!("ok rows={}", r.rows.len())).unwrap_or_else(|e| format!("err {}", format!("{e:#}").chars().take(80).collect::<String>()));
                    ex = format!(" auto[{g1ms}ms]={g1} gear2[{}ms]={g2}", t3.elapsed().as_millis());
                }
                let _ = tx.send((ok, err, t_parse, t_drop, ex));
            }).unwrap();
            match rx.recv_timeout(Duration::from_secs(90)) {
                Ok((ok, err, tp, td, ex)) => {
                    let ms = tp.as_secs_f64() * 1e3;
                    let growth = harness::alloc_peak().saturating_sub(before);
                    let ratio = prev.map(|(pl, pm)| (ms / pm.max(0.001)) / (len as f64 / pl as f64)).unwrap_or(1.0);
                    println!("SCALE case={case} len={len} ok={ok} parse_ms={ms:.2} drop_ms={:.2} heap_peak_growth_kb={} amplification={:.0}x super_linear_factor={ratio:.1}{ex} err={err:?}",
                        td.as_secs_f64() * 1e3, growth / 1024, growth as f64 / len.max(1) as f64);
                    if (ratio > 3.0 && ms > 20.0) || ms > 2000.0 || growth as f64 / len.max(1) as f64 > 2000.0 {
                        slow.push(format!("{case} len={len} ms={ms:.1} factor={ratio:.1} heap_kb={}", growth / 1024));
                    }
                    prev = Some((len, ms));
                }
                Err(e) => {
                    println!("SCALE-HANG case={case} n={n} len={len}: {e:?} (worker panicked or > 90s); aborting");
                    let _ = std::io::stdout().flush();
                    std::process::abort();
                }
            }
        }
    }
    println!("SCALE SUMMARY suspicious: {slow:#?}");
}

/// Hand-picked execution edge cases on the tiny store, both gears, one at a time with echo.
#[test]
#[ignore = "R2: heavy fuzz/load/measurement run; run explicitly with --ignored under memcap-run"]
fn r2_exec_edges() {
    harness::process_deadline(1200);
    let tmp = tempfile::tempdir().unwrap();
    let qs: Vec<String> = [
        "* | timechart span=0 count", "* | timechart span=0s count", "* | timechart span=0ms count by device.hostname",
        "* | timechart span=-5m count", "* | timechart span=-1ms count", "* | timechart span=1ms count",
        "* | timechart span=1ms count by user.name", "* | timechart span=9223372036854775807ms count",
        "* | timechart span=9223372036854775807d count", "* | timechart span=2562047788016h count",
        "* | timechart span=106751991168d count", "* | timechart span=-9223372036854775808ms count",
        "* | timechart span=9223372036854775807s count", "* | timechart span=153722867280913m count",
        "* | head 0", "* | head 18446744073709551615", "* | head 9223372036854775807", "* | head 18446744073709551616",
        "* | head -1", "* | limit 4294967296", "* | tail 18446744073709551615", "* | tail 0",
        "* | sort -bytes | head 18446744073709551615", "* | sort -bytes | head 10000", "* | sort -bytes | head 10001",
        "* | top 18446744073709551615 user.name", "* | top 0 user.name", "* | rare 18446744073709551615 user.name",
        "* | top limit=18446744073709551615 user.name", "* | dedup user.name | head 18446744073709551615",
        "* | stats count by user.name | head 18446744073709551615",
        "* | eval x=substr(message, 9223372036854775807, 9223372036854775807)", "* | eval x=substr(message, -5, -5)",
        "* | eval x=substr(message, 1e308, 1e308)", "* | eval x=substr(message, 0-1e308, 5)", "* | eval x=substr(message, 2, 0-3)",
        "* | eval x=round(bytes, 400)", "* | eval x=round(bytes, 0-400)", "* | eval x=round(bytes, 1e308)", "* | eval x=round(f, 9223372036854775807)",
        "* | eval x=pow(bytes, bytes)", "* | eval x=pow(10, 1e308)", "* | eval x=toint(1e308)", "* | eval x=toint(f*f)", "* | eval x=tolong(0-1e308)",
        "* | eval x=bytes%0, y=bytes/0, z=0-bytes", "* | eval x=abs(bytes), y=bytes*bytes, z=bytes+bytes",
        "* | eval x=strftime(1e308, \"%Y\")", "* | eval x=strftime(bytes, \"%Y\")", "* | eval x=strftime(time, \"%\")",
        "* | eval x=strftime(time, \"%9999999Y\")", "* | eval x=strftime(time, \"%Q%!%+%-%:::z\")", "* | eval x=strftime(0-9223372036854775807, \"%s\")",
        "* | eval x=strptime(message, \"%\")", "* | eval x=strptime(\"99999999999999999999\", \"%s\")", "* | eval x=date_trunc(\"bogus\", time), y=date_part(\"bogus\", time)",
        "* | eval x=date_trunc(\"hour\", bytes), y=date_part(\"dow\", f)", "* | eval x=cidr_match(\"10.0.0.0/99\", src_endpoint.ip), y=cidr_match(\"::/129\", src_endpoint.ip), z=cidr_match(\"/\", \"/\")",
        "* | eval x=base64_decode(\"====\"), y=hex_decode(\"zz0\"), z=url_decode(\"%\"), w=url_decode(\"%e9%zz%\")",
        "* | eval x=replace(message, \"\", \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\")", "* | eval x=replace(message, \"(a*)*b\", \"$1$1$1$1\")",
        "* | eval x=match(message, \"(a+)+$\"), y=match(message, \"(.*a){20}\"), z=match(message, \"a{1000}{1000}\")",
        "* | eval x=match(message, \"(?:x{1000}){1000}\")", "* | eval x=like(message, \"%a%a%a%a%a%a%a%a%a%a%a%a%a%a%a%a%a%a%a%a%a%a%b\")",
        "message=/(a+)+$/", "message=/(.*a){20}/", "message=/a{1000}{1000}/", "message=/(?:x{1000}){1000}/", "message=/\\x{110000}/", "message=//",
        "message=/[^\\x00-\\x{10FFFF}]/", "user.name=\"*\u{301}*\"", "user.name=*n\u{fa}*", "user.name=?????", "message like \"%\u{1f600}%\"",
        "bytes>9223372036854775807", "bytes>=-9223372036854775808", "bytes<1e400", "bytes=NaN", "time>99999999999999999999",
        "* | stats sum(bytes), avg(bytes), min(bytes), max(bytes)", "* | stats sum(f), avg(f)", "* | eventstats sum(bytes) as s by user.name | eval t=s+s",
        "* | stats count by user.name | sort -count | head 1 | eval x=count/0", "* | rename user.name as bytes | stats sum(bytes)",
        "* | rename bytes as time | timechart span=1h count", "* | eval time=\"x\" | timechart span=1h count", "* | eval time=1e308 | timechart span=1ms count",
        "* | eval time=0-9223372036854775807 | timechart span=1d count", "* | table", "* | fields", "* | sort", "* | dedup", "* | stats",
        "* | join type=left x on a", "* | asof_join x on a, b", "* | prevalence", "* | prevalence user.name", "* | risk score=5",
        "* | risk score=1e308 weight=1", "* | risk score=-5", "elem(observables, name=\"a\")", "elem(observables, name=/(a+)+$/)", "elem(nope, x>1)",
        "elem(\"\", \"\"=\"\")", "* | eval \u{0}=1", "* | eval \"=1", "* | eval x.y.z=1 | table x.y.z", "* | eval class_uid=\"x\" | where class_uid=1007",
        "* | eval __nano_where_0=1 | where len(message)>1", "* | where len(message)>1 | where len(message)>2 | table __nano_where_0, __nano_where_1",
    ].iter().map(|s| s.to_string()).collect();
    let mut f = Findings::default();
    for gear2 in [false, true] {
        let mut runner = Runner::new(exec_target(tmp.path(), gear2), Duration::from_secs(20), 2 * 1024 * 1024);
        runner.echo = true;
        for q in &qs {
            harness::alloc_reset_peak();
            let before = harness::alloc_live();
            let t0 = std::time::Instant::now();
            let out = runner.run(q.as_bytes());
            let el = t0.elapsed();
            let grew = harness::alloc_peak().saturating_sub(before);
            println!("EDGE gear2={gear2} ms={} heap_growth_kb={} out={out:?} q={q:?}", el.as_millis(), grew / 1024);
            if el > Duration::from_secs(2) || grew > 64 * 1024 * 1024 {
                println!("EDGE-SUSPECT gear2={gear2} ms={} heap_growth_kb={} q={q:?}", el.as_millis(), grew / 1024);
            }
            f.record(q.as_bytes(), &out);
        }
        f.report(if gear2 { "exec-edges-gear2" } else { "exec-edges-auto" }, 0, &mut runner, true);
    }
    assert!(f.panics.is_empty() && f.hangs.is_empty(), "exec edges: {} distinct panics, {} hangs", f.panics.len(), f.hangs.len());
}

/// Parse + execute (both gears) one deep input on a 2 MiB stack thread with a watchdog.
/// R2_EXEC=0 limits it to parse + optimize.
#[test]
fn r2_deep_case() {
    let Ok(case) = std::env::var("R2_CASE") else {
        println!("r2_deep_case: set R2_CASE (one of {DEEP_CASES:?}) and R2_N; skipping");
        return;
    };
    harness::process_deadline(300);
    let n: usize = std::env::var("R2_N").ok().and_then(|s| s.parse().ok()).unwrap_or(10_000);
    let do_exec = std::env::var("R2_EXEC").map(|v| v != "0").unwrap_or(true);
    let q = deep_input(&case, n);
    println!("DEEP case={case} n={n} len={} exec={do_exec}", q.len());
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let (tx, rx) = std::sync::mpsc::channel();
    harness::install_hook();
    std::thread::Builder::new()
        .name("deep-2mib".into())
        .stack_size(2 * 1024 * 1024)
        .spawn(move || {
            let t0 = std::time::Instant::now();
            let p = parse_and_optimize(&q).map(|_| ()).map_err(|e| format!("{e:#}"));
            let parse_ms = t0.elapsed().as_millis();
            let mut exec = String::from("skipped");
            if do_exec {
                let segs = tiny_store(&dir);
                let engine = QueryEngine::new(DuckDbConfig::default());
                let t1 = std::time::Instant::now();
                let g1 = engine
                    .execute_npl(&q, &segs, &RbacScope::default())
                    .map(|(r, _)| format!("ok rows={} gear={}", r.rows.len(), r.executed_gear))
                    .unwrap_or_else(|e| format!("err {}", format!("{e:#}").chars().take(160).collect::<String>()));
                let g1_ms = t1.elapsed().as_millis();
                let t2 = std::time::Instant::now();
                let g2 = engine
                    .execute_npl_forced_gear2(&q, &segs, &RbacScope::default())
                    .map(|(r, _)| format!("ok rows={}", r.rows.len()))
                    .unwrap_or_else(|e| format!("err {}", format!("{e:#}").chars().take(160).collect::<String>()));
                exec = format!("auto[{g1_ms}ms]: {g1} | gear2[{}ms]: {g2}", t2.elapsed().as_millis());
            }
            let _ = tx.send((p.map_err(|e| e.chars().take(160).collect::<String>()), parse_ms, exec));
        })
        .unwrap();
    match rx.recv_timeout(Duration::from_secs(60)) {
        Ok((p, parse_ms, exec)) => println!("DEEP RESULT case={case} n={n} parse[{parse_ms}ms]={p:?} exec={exec}"),
        Err(e) => panic!("DEEP HANG-or-PANIC case={case} n={n}: {e:?} (worker panicked or exceeded 60s)"),
    }
}

#[test]
fn r2_print_sample_inputs() {
    let mut r = Rng::new(seed());
    for _ in 0..12 {
        let s = gen_input(&mut r);
        println!("sample: {}", dump(s.as_bytes()));
    }
}

/// BUG (lane F, F1): a FLAT operator chain in `eval` / function-style `where` is parsed
/// iteratively into a left-deep `EvalExpr::Binary` tree, so MAX_PARSE_DEPTH never triggers, and
/// the recursive passes over that tree (validate, optimize, drop) overflow the stack. A stack
/// overflow is a process abort, so this test runs the input in a child process and asserts the
/// child survives. Fails today: the child dies with SIGABRT at 20,000 terms (a 40 KB query).
#[test]
fn r2_bug_flat_eval_chain_aborts_process() {
    let exe = std::env::current_exe().unwrap();
    let mut failed = Vec::new();
    for case in ["eval_add_chain", "eval_concat_chain", "eval_and_chain", "where_fn_chain"] {
        let st = std::process::Command::new(&exe)
            .args(["--exact", "r2_deep_case", "--nocapture", "--test-threads=1"])
            .env("R2_CASE", case)
            .env("R2_N", "20000")
            .env("R2_EXEC", "0")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        println!("child case={case} n=20000 len={} status={st:?}", deep_input(case, 20000).len());
        if !st.success() {
            failed.push(format!("{case}: {st:?}"));
        }
    }
    assert!(failed.is_empty(), "parse_and_optimize aborted the whole process (stack overflow) on flat chains: {failed:?}");
}

/// BUG (lane F, F2): `strftime(<ts>, "<invalid chrono format>")` panics inside eval
/// (`dt.format(&fmt).to_string()`, npl.rs:2093-2095). Correct behavior: Null or a clean error.
/// Checked on three surfaces: Gear-1 search, Tier-0 rule load, Tier-0 per-event evaluation.
#[test]
fn r2_bug_strftime_invalid_format_panics_search_and_tier0() {
    use nano_spool::detection::{Tier0DetectionEngine, Tier0RuleSpec};
    harness::process_deadline(120);
    let tmp = tempfile::tempdir().unwrap();
    let segs = tiny_store(tmp.path());
    let engine = QueryEngine::new(DuckDbConfig { memory_limit: "256MB".to_string(), threads: 2, ..DuckDbConfig::default() });
    let q = r#"class_uid=1007 | eval x=strftime(time, "%") | where x="a""#;
    let search = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        engine.execute_npl(q, &segs, &RbacScope::default()).map(|(r, _)| r.rows.len()).map_err(|e| format!("{e:#}"))
    }));
    println!("SEARCH gear1 outcome: {}", match &search { Ok(r) => format!("returned {r:?}"), Err(_) => "PANIC".to_string() });

    let spec: Tier0RuleSpec = serde_json::from_value(json!({
        "rule_id": 77, "rule_uid": "r2-f-strftime", "name": "r2_f_strftime", "npl_query": q, "severity": "low"
    })).unwrap();
    let (t0, report) = Tier0DetectionEngine::with_rules(vec![spec]).unwrap();
    println!("TIER0 load report: {report:?}");
    let t = 1_795_900_000_000i64;
    let payload = json!({"class_uid": 1007, "category_uid": 1, "activity_id": 1, "time": t, "message": "m",
        "metadata": {"version": "1.10.0", "log_source": "r2_f"}});
    let rec = OcsfRecord { id: mint_uuidv8(t, 1007, 1, 1), event_time_ms: t, ingest_time_ms: t, class_uid: 1007,
        ocsf_version: OcsfVersion::V1_10, source_type_id: 1, source_type: "r2_f".into(), wire_bytes: 10, payload,
        matched_rule_ids: Vec::new() };
    let tier0 = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| t0.evaluate_batch(&[rec]).len()));
    println!("TIER0 evaluate_batch outcome: {}", match &tier0 { Ok(n) => format!("returned {n} matches"), Err(_) => "PANIC".to_string() });
    assert!(search.is_ok(), "Gear-1 search panicked on an invalid strftime format");
    assert!(tier0.is_ok(), "Tier-0 per-event evaluation panicked on an invalid strftime format (ingest hot path)");
}
