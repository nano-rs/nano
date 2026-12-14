// SPDX-License-Identifier: AGPL-3.0-or-later

//! Round 3 review, lane a4: micro-differential of the shared comparison rules.
//!
//! For every (scalar value, predicate) pair this evaluates the SAME `FilterExpr` with
//!   - Rust: `CiCompiledFilter::eval_json` (the evaluator Tier-0 and the Gear-1 JSON fallback use),
//!   - SQL : `eval_filters_batch_in_duckdb` (the `filter_expr_to_duckdb_sql` text Gear-2 runs for
//!           `| where` stages and cold Parquet scans),
//! over one VARCHAR column built with the shared canonical renderer. Any row set difference,
//! one-sided error, panic or hang is printed and counted.
//!
//! Run: ftest r3rev_a4_filter_diff 4000 600 -- --test-threads=1
#![allow(dead_code)]

use nano_spool::query::eval_filters_batch_in_duckdb;
use nano_spool::query::npl::CiCompiledFilter;
use nano_spool::types::{CmpOp, FilterExpr};
use serde_json::{json, Value};
use std::sync::mpsc;
use std::time::Duration;

fn values() -> Vec<(&'static str, Value)> {
    vec![
        ("int5", json!(5)),
        ("f5.0", json!(5.0)),
        ("s5", json!("5")),
        ("s5.5", json!("5.5")),
        ("s5.4", json!("5.4")),
        ("s5.6", json!("5.6")),
        ("s6", json!("6")),
        ("s007", json!("007")),
        ("s0x10", json!("0x10")),
        ("s1_000", json!("1_000")),
        ("s1e3", json!("1e3")),
        ("int1000", json!(1000)),
        ("s5tab", json!("5\t")),
        ("s5nl", json!("5\n")),
        ("s_sp5sp", json!(" 5 ")),
        ("s+5", json!("+5")),
        ("s-0", json!("-0")),
        ("f-0.0", json!(-0.0)),
        ("int0", json!(0)),
        ("sNaN", json!("NaN")),
        ("sinf", json!("inf")),
        ("s-inf", json!("-inf")),
        ("sInfinity", json!("Infinity")),
        ("int2^53+1", json!(9_007_199_254_740_993i64)),
        ("int2^53", json!(9_007_199_254_740_992i64)),
        ("i64max", json!(i64::MAX)),
        ("i64min", json!(i64::MIN)),
        ("u64max", json!(u64::MAX)),
        ("s2^64", json!("18446744073709551616")),
        ("s2^127", json!("170141183460469231731687303715884105728")),
        ("f1e20", json!(1e20)),
        ("f1.5e300", json!(1.5e300)),
        ("f0.1", json!(0.1)),
        ("s.5", json!(".5")),
        ("s5.", json!("5.")),
        ("s1e400", json!("1e400")),
        ("empty", json!("")),
        ("null", Value::Null),
        ("MISSING", json!("__MISSING__")),
        ("true", json!(true)),
        ("strue", json!("TRUE")),
        ("abc", json!("abc")),
        ("ABC", json!("ABC")),
        ("sharp_s", json!("ß")),
        ("cap_sharp_s", json!("ẞ")),
        ("SS", json!("SS")),
        ("dotted_I", json!("İ")),
        ("i", json!("i")),
        ("dotless_i", json!("ı")),
        ("kelvin", json!("\u{212A}")),
        ("k", json!("k")),
        ("fullwidth_K", json!("Ｋ")),
        ("fullwidth_k", json!("ｋ")),
        ("arabic_123", json!("١٢٣")),
        ("fullwidth_123", json!("１２３")),
        ("cafe", json!("café")),
        ("CAFE", json!("CAFÉ")),
        ("cafe_nfd", json!("cafe\u{0301}")),
        ("sigma", json!("ΣΑΣ")),
        ("sigma_l", json!("σας")),
        ("multi\nline", json!("first\nABC")),
    ]
}

fn docs() -> Vec<Value> {
    values()
        .into_iter()
        .map(|(id, v)| {
            if id == "MISSING" {
                json!({ "uid": id })
            } else {
                json!({ "uid": id, "v": v })
            }
        })
        .collect()
}

fn cmp(op: CmpOp, lit: &str) -> FilterExpr {
    FilterExpr::Compare { field: "v".into(), op, value: lit.into() }
}

fn predicates() -> Vec<(String, FilterExpr)> {
    let mut out = Vec::new();
    let eq_lits = [
        "5", "6", "5.0", "7", "007", "16", "1000", "1e3", "0", "-0", "0.0", "-0.0", "1",
        "9007199254740993", "9007199254740992", "9223372036854775807", "-9223372036854775808",
        "18446744073709551615", "18446744073709551616", "1e20", "100000000000000000000",
        "1.5e300", "0.1", "nan", "inf", "Infinity", "", "abc", "ABC", "true", "ß", "ss", "SS",
        "ẞ", "i", "İ", "ı", "I", "k", "K", "\u{212A}", "ｋ", "Ｋ", "é", "café", "CAFÉ", "123",
        "σας", "ΣΑΣ", " 5", "5 ", "+5", ".5", "5.",
    ];
    for l in eq_lits {
        out.push((format!("= {l:?}"), cmp(CmpOp::Eq, l)));
        out.push((format!("!= {l:?}"), cmp(CmpOp::Neq, l)));
    }
    for l in ["5", "5.5", "0", "-1", "abc", "", "9007199254740992", "1e308", "1e3", "Z", "a"] {
        out.push((format!("> {l:?}"), cmp(CmpOp::Gt, l)));
        out.push((format!(">= {l:?}"), cmp(CmpOp::Gte, l)));
        out.push((format!("< {l:?}"), cmp(CmpOp::Lt, l)));
        out.push((format!("<= {l:?}"), cmp(CmpOp::Lte, l)));
    }
    let regexes = [
        "^5$", "^abc$", "(?-i)^abc$", "(?-i)^ABC$", r"^\d+$", r"^\w+$", r"^\w+é$", r"\bcafé\b",
        r"^caf\w$", "^ß$", "^ẞ$", "^ss$", "^k$", "^K$", "^i$", "^İ$", "^σας$", r"^\s*5\s*$",
        "^.$", "(?s)first.ABC", "first.ABC", "(?m)^ABC$", "^ABC$", r"\Aabc\z", r"^\p{L}+$",
        r"^[[:alpha:]]+$", r"^[[:digit:]]+$", "^(a+)+$", "(?i)ABC", "(?U)a+", "x*", "",
    ];
    for r in regexes {
        out.push((format!("~ {r:?}"), cmp(CmpOp::Regex, r)));
        out.push((format!("~i {r:?}"), cmp(CmpOp::RegexIgnoreCase, r)));
    }
    for c in ["ß", "SS", "ss", "İ", "i", "é", "É", "\u{212A}", "k", "5", "ABC", ""] {
        out.push((format!("contains {c:?}"), cmp(CmpOp::Contains, c)));
        out.push((format!("icontains {c:?}"), cmp(CmpOp::ContainsIgnoreCase, c)));
    }
    // IN-style OR groups (Gear-2 rewrites >=2 Eq branches on one field into `lower(col) IN (...)`).
    for (a, b) in [("5", "6"), ("7", "8"), ("5.0", "x"), ("1000", "x"), ("ß", "x"), ("ẞ", "x"),
                   ("0", "x"), ("-0", "x"), ("9007199254740993", "x"), ("k", "x"), ("i", "x")] {
        out.push((
            format!("IN ({a:?},{b:?})"),
            FilterExpr::Or(vec![cmp(CmpOp::Eq, a), cmp(CmpOp::Eq, b)]),
        ));
        out.push((
            format!("NOT IN ({a:?},{b:?})"),
            FilterExpr::Not(Box::new(FilterExpr::Or(vec![cmp(CmpOp::Eq, a), cmp(CmpOp::Eq, b)]))),
        ));
    }
    out
}

enum G<T> {
    Done(T),
    Panic(String),
    Hang,
}

fn guarded<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static, secs: u64) -> G<T> {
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
        Ok(Ok(v)) => G::Done(v),
        Ok(Err(m)) => G::Panic(m),
        Err(_) => G::Hang,
    }
}

fn names(ids: &[String]) -> String {
    ids.join(",")
}

fn rust_eval(e: &FilterExpr, docs: &[Value]) -> Result<Vec<String>, String> {
    let f = CiCompiledFilter::compile(e).map_err(|e| format!("{e:#}"))?;
    Ok(docs
        .iter()
        .filter(|d| f.eval_json(d))
        .map(|d| d["uid"].as_str().unwrap().to_string())
        .collect())
}

fn duck_eval(e: &FilterExpr, docs: &[Value]) -> Result<Vec<String>, String> {
    let r = eval_filters_batch_in_duckdb(std::slice::from_ref(e), docs).map_err(|e| format!("{e:#}"))?;
    Ok(r[0]
        .iter()
        .map(|i| docs[*i as usize]["uid"].as_str().unwrap().to_string())
        .collect())
}

fn run_diff(preds: Vec<(String, FilterExpr)>, docs: Vec<Value>) -> (usize, Vec<String>) {
    let mut tried = 0;
    let mut divs = Vec::new();
    for (label, e) in preds {
        tried += 1;
        let (e1, d1) = (e.clone(), docs.clone());
        let r = guarded(move || rust_eval(&e1, &d1), 20);
        let (e2, d2) = (e.clone(), docs.clone());
        let s = guarded(move || duck_eval(&e2, &d2), 60);
        let line = match (r, s) {
            (G::Done(Ok(a)), G::Done(Ok(b))) => {
                if a == b {
                    None
                } else {
                    let only_r: Vec<String> = a.iter().filter(|x| !b.contains(x)).cloned().collect();
                    let only_s: Vec<String> = b.iter().filter(|x| !a.contains(x)).cloned().collect();
                    Some(format!(
                        "DIVERGE {label}: rust-only=[{}] sql-only=[{}]",
                        names(&only_r),
                        names(&only_s)
                    ))
                }
            }
            (G::Done(Err(a)), G::Done(Err(_))) => {
                println!("both-err {label}: {}", a.chars().take(100).collect::<String>());
                None
            }
            (G::Done(Err(a)), G::Done(Ok(b))) => Some(format!(
                "ONE-SIDED {label}: rust ERR({}) sql OK({} rows)",
                a.chars().take(120).collect::<String>(),
                b.len()
            )),
            (G::Done(Ok(a)), G::Done(Err(b))) => Some(format!(
                "ONE-SIDED {label}: rust OK({} rows) sql ERR({})",
                a.len(),
                b.chars().take(160).collect::<String>()
            )),
            (r, s) => Some(format!(
                "CRASH {label}: rust={} sql={}",
                match r { G::Panic(m) => format!("PANIC({m})"), G::Hang => "HANG".into(), _ => "ok".into() },
                match s { G::Panic(m) => format!("PANIC({m})"), G::Hang => "HANG".into(), _ => "ok".into() },
            )),
        };
        if let Some(l) = line {
            println!("{l}");
            divs.push(l);
        }
    }
    (tried, divs)
}

/// Measurement test: prints every divergence and the parity count. Fails if any divergence.
#[test]
fn r3_bug_rust_vs_duckdb_comparison_rules() {
    let (tried, divs) = run_diff(predicates(), docs());
    println!("R3A4 PARITY scalar: tried={tried} divergences={}", divs.len());
    assert!(divs.is_empty(), "{} of {tried} predicates diverge between Rust and DuckDB SQL", divs.len());
}

/// Pathological regex shapes: very long patterns, huge repetition, invalid syntax.
#[test]
fn r3_bug_regex_pathological_parity() {
    let long_alt = (0..5000).map(|i| format!("w{i}x")).collect::<Vec<_>>().join("|");
    let pats: Vec<String> = vec![
        "(".into(),
        "[".into(),
        "a{2,1}".into(),
        r"\Z".into(),
        r"(?<=a)b".into(),
        r"(a)\1".into(),
        "a{1000}{1000}".into(),
        "(?P<n>abc)".into(),
        "(?<n>abc)".into(),
        "a".repeat(200_000),
        long_alt,
        format!("^({})$", "a?".repeat(3000)),
        r"\x{110000}".into(),
        r"[\p{Greek}&&\p{Ll}]".into(),
        r"[a-z--b]".into(),
        "(?x) a b c".into(),
        "\u{0}".into(),
    ];
    let mut preds = Vec::new();
    for p in pats {
        let label: String = p.chars().take(40).collect();
        preds.push((format!("~ {label:?} (len {})", p.len()), cmp(CmpOp::Regex, &p)));
        preds.push((format!("~i {label:?} (len {})", p.len()), cmp(CmpOp::RegexIgnoreCase, &p)));
    }
    let (tried, divs) = run_diff(preds, docs());
    println!("R3A4 PARITY regex-pathological: tried={tried} divergences={}", divs.len());
    assert!(divs.is_empty(), "{} of {tried} pathological regex predicates diverge", divs.len());
}

/// The release note says "A missing value is never greater or smaller than anything." With a
/// non-numeric literal the Rust and SQL rules both order "" (missing) below the literal.
#[test]
fn r3_bug_missing_value_orders_against_text_literal() {
    let docs = vec![json!({ "uid": "missing" }), json!({ "uid": "null", "v": null }), json!({ "uid": "b", "v": "b" })];
    let mut bad = Vec::new();
    for (op, lit) in [(CmpOp::Lt, "abc"), (CmpOp::Lte, "abc"), (CmpOp::Lt, "5x"), (CmpOp::Gt, "")] {
        let e = cmp(op.clone(), lit);
        let r = rust_eval(&e, &docs).unwrap();
        let s = duck_eval(&e, &docs).unwrap();
        println!("R3A4 MISSING-ORDER {op:?} {lit:?}: rust={r:?} sql={s:?}");
        if r.iter().chain(s.iter()).any(|u| u == "missing" || u == "null") {
            bad.push(format!("{op:?} {lit:?}"));
        }
    }
    assert!(bad.is_empty(), "a missing value orders against a text literal: {bad:?}");
}
