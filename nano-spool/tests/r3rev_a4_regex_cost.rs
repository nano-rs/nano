// SPDX-License-Identifier: AGPL-3.0-or-later

//! Round 3 review, lane a4: cost of compiling a long case-sensitive regex literal.
//! Run: ftest r3rev_a4_regex_cost 4000 600 -- --test-threads=1
use nano_spool::query::npl::CiCompiledFilter;
use nano_spool::query::parse_and_optimize;
use nano_spool::types::{CmpOp, FilterExpr};
use serde_json::json;
use std::time::Instant;

fn time_compile(op: CmpOp, pat: &str) -> (u128, bool) {
    let e = FilterExpr::Compare { field: "v".into(), op, value: pat.into() };
    let t = Instant::now();
    let r = CiCompiledFilter::compile(&e);
    let ok = r.is_ok();
    let ms = t.elapsed().as_millis();
    if let Ok(f) = r {
        let t2 = Instant::now();
        let _ = f.eval_json(&json!({"v": "aaaa"}));
        println!("    eval {} ms", t2.elapsed().as_millis());
    }
    (ms, ok)
}

/// Measures compile time of `v=~"a{N}"`-as-literal for growing N. Fails if 50k chars takes > 2 s.
#[test]
fn r3_bug_long_regex_literal_compile_cost() {
    let mut worst = 0u128;
    for n in [1_000usize, 2_000, 4_000, 8_000, 16_000, 32_000, 50_000] {
        let pat = "a".repeat(n);
        let (ms, ok) = time_compile(CmpOp::Regex, &pat);
        let (msi, oki) = time_compile(CmpOp::RegexIgnoreCase, &pat);
        println!("R3A4 REGEX-COST n={n} cs={ms}ms ok={ok} ci={msi}ms ok={oki}");
        if n == 50_000 {
            worst = ms;
        }
    }
    // Through the parser as a user would type it.
    let q = format!("process.name=/(?-i){}/", "a".repeat(16_000));
    let t = Instant::now();
    let r = parse_and_optimize(&q).map(|p| CiCompiledFilter::compile(&p.scan_filter).is_ok());
    println!("R3A4 REGEX-COST parsed 16k (?-i) literal: {:?} in {} ms", r.map_err(|e| e.to_string()), t.elapsed().as_millis());
    assert!(worst < 2_000, "compiling a 50k-char case-sensitive regex took {worst} ms");
}
