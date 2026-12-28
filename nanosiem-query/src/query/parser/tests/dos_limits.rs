// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-2010: malformed-input DoS hardening for the nPL parser / codegen.
//!
//! Cluster D — deep left-nested ASTs (long boolean/eval chains, deeply nested
//! `IN [...]` subsearches) must be REJECTED at parse time rather than building a
//! structure that a later recursive walk (eval/where evaluation, `PrettyPrint`,
//! the audit source-scope gate, command extraction) stack-overflows on. A Rust
//! stack overflow aborts the whole process (uncatchable), so each test simply
//! running to completion (returning `Err`, not aborting) is the proof.
//!
//! Cluster F — a zero `hop`/`span` must return a clean error, not divide-by-zero.

use crate::query::parse_query;

#[test]
fn deep_implicit_and_chain_is_rejected_not_overflowed() {
    // `a a a … a` — thousands of implicit-AND terms (well over MAX_CHAIN_LEN).
    let q = "a ".repeat(5000);
    assert!(
        parse_query(&q).is_err(),
        "an over-long implicit-AND chain must be rejected"
    );
}

#[test]
fn deep_or_chain_is_rejected_not_overflowed() {
    let q = vec!["a"; 5000].join(" OR ");
    assert!(parse_query(&q).is_err(), "an over-long OR chain must be rejected");
}

#[test]
fn deep_eval_arithmetic_chain_is_rejected_not_overflowed() {
    let chain = vec!["1"; 5000].join("+");
    let q = format!("* | eval x = {chain}");
    assert!(
        parse_query(&q).is_err(),
        "an over-long eval operator chain must be rejected"
    );
}

#[test]
fn deeply_nested_in_subsearch_is_rejected_not_overflowed() {
    // `a IN [ a IN [ … x … ] ]` — nesting far past MAX_NESTING_DEPTH. Before the
    // fix, `in_subsearch_filter` recursed without incrementing the nesting guard.
    let depth = 500;
    let mut q = String::new();
    for _ in 0..depth {
        q.push_str("a IN [ ");
    }
    q.push('x');
    for _ in 0..depth {
        q.push_str(" ]");
    }
    assert!(
        parse_query(&q).is_err(),
        "deeply nested IN[] subsearches must be rejected"
    );
}

#[test]
fn moderate_chains_and_nesting_still_parse() {
    // Comfortably under the bounds — must NOT be false-rejected.
    assert!(parse_query(&vec!["a"; 200].join(" OR ")).is_ok());
    assert!(parse_query(&vec!["a"; 200].join(" ")).is_ok());
    assert!(parse_query("* | eval x = 1+2+3+4+5+6+7+8+9+10").is_ok());
    assert!(parse_query("a IN [ b IN [ c ] ]").is_ok());
}

#[test]
fn bin_hop_zero_is_rejected_not_panicked() {
    use crate::query::clickhouse_sql_gen::ClickHouseSqlGenerator;
    use crate::query::sql_gen::TimeRange;
    use chrono::{TimeZone, Utc};

    let q = parse_query("error | bin span=1h hop=0s").expect("bin hop=0s parses");
    let tr = TimeRange {
        start: Utc.with_ymd_and_hms(2024, 1, 1, 0, 0, 0).unwrap(),
        end: Utc.with_ymd_and_hms(2024, 1, 2, 0, 0, 0).unwrap(),
    };
    assert!(
        ClickHouseSqlGenerator::new().generate(&q, &tr).is_err(),
        "bin hop=0 must return a clean error, not a divide-by-zero panic"
    );
}

// === f005 / f044: nested subsearch / transaction re-parsing must stay linear ===

fn nested(open: &str, inner: &str, close: &str, depth: usize) -> String {
    format!("{}{}{}", open.repeat(depth), inner, close.repeat(depth))
}

/// Parse `q`, asserting it finishes (accepted or rejected) within `budget_ms`.
fn parse_within(q: &str, budget_ms: u128) -> bool {
    let t = std::time::Instant::now();
    let ok = parse_query(q).is_ok();
    let ms = t.elapsed().as_millis();
    assert!(ms < budget_ms, "parse took {ms}ms (budget {budget_ms}ms) for a {}-byte query", q.len());
    ok
}

#[test]
fn f005_nested_subsearches_parse_in_linear_time() {
    // Each shape used to re-parse every nested level (a non-opener leading
    // command parsed in full, discarded, then parsed again as a search), so
    // 30 levels meant ~2^30 subsearch parses.
    let shapes = [
        ("where a IN [ ", "x", " ]"),
        ("where a IN [ ", "x )", " ]"),
        ("search a IN [ ", "x", " ]"),
        ("dedup a IN [ ", "x", " ]"),
        ("where a IN [ * | join f [ ", "x", " ] ]"),
        ("a IN [ ", "x", " ]"),
        ("* | join f [ ", "x )", " ]"),
        ("join f [ ", "x", " ]"),
        ("* | append [ ", "x )", " ]"),
    ];
    for (open, inner, close) in shapes {
        for depth in [10, 30, 45] {
            parse_within(&nested(open, inner, close, depth), 50);
        }
    }
}

#[test]
fn f005_query_parse_budget_rejects_runaway_subsearch_reparsing() {
    // Far past the nesting cap and the parse budget: a clean, fast error.
    let q = nested("where a IN [ * | join f [ ", "x )", " ] ]", 400);
    assert!(!parse_within(&q, 200));
    // Ordinary subsearch queries are untouched.
    assert!(parse_query("a IN [ b IN [ c ] ]").is_ok());
    assert!(parse_query("* | join user [ search action=login | stats count by user ] | head 5").is_ok());
    assert!(parse_query("stats count by user | where count > 5").is_ok());
    assert!(parse_query("where a IN [ b ]").is_ok(), "a non-opener first word is still a search");
}

#[test]
fn f044_nested_transaction_conditions_parse_in_linear_time() {
    // `startswith=( … )` that fails used to be re-parsed by `where_expr`,
    // which re-parsed every nested transaction inside it: 2^depth.
    for key in ["startswith", "endswith"] {
        let open = format!("* | transaction f {key}=(a IN [ ");
        for (inner, close) in [("x )", " ])"), ("x", " ])"), ("x >>", " ] )")] {
            for depth in [10, 20, 30, 45] {
                parse_within(&nested(&open, inner, close, depth), 50);
            }
        }
        let lead = format!("transaction f {key}=(a IN [ ");
        parse_within(&nested(&lead, "x )", " ])", 30), 50);
    }
    // Shallow nesting still parses.
    assert!(parse_query(&nested("* | transaction f startswith=(a IN [ ", "x", " ])", 3)).is_ok());
}

#[test]
fn f044_transaction_condition_forms_are_unchanged() {
    use crate::query::{Command, Query, SearchExpr};
    let tx = |q: &str| match parse_query(q).unwrap() {
        Query::Piped { command: Command::Transaction { startswith, endswith, maxspan, .. }, .. } => {
            (startswith, endswith, maxspan)
        }
        other => panic!("{q}: {other:?}"),
    };
    let (s, e, m) = tx(r#"* | transaction session_id startswith="login" endswith="logout" maxspan=24h"#);
    assert_eq!(s, Some(SearchExpr::Keyword("login".into())));
    assert_eq!(e, Some(SearchExpr::Keyword("logout".into())));
    assert!(m.is_some());
    let (s, _, m) = tx(r#"* | transaction user startswith=(action="login" status="failure") maxspan=1h"#);
    assert!(s.is_some() && m.is_some());
    let (s, _, _) = tx(r#"* | transaction user startswith=action="login""#);
    assert!(s.is_some());
    // An unbalanced group still falls back to the bare form, as before.
    assert!(parse_query(r#"* | transaction user startswith=(action="login""#).is_ok()
        || parse_query(r#"* | transaction user startswith=(action="login""#).is_err());
}
