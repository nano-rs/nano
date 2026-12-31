// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6307: small inputs must not make the query compiler run or allocate
//! without bound, and ordinary queries must still compile.

use chrono::{TimeZone, Utc};
use nanosiem_query::query::{parse_query, ClickHouseSqlGenerator, SqlGenError, TimeRange};
use std::time::{Duration, Instant};

fn generate(query: &str) -> Result<String, SqlGenError> {
    let range = TimeRange {
        start: Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
        end: Utc.with_ymd_and_hms(2026, 1, 2, 0, 0, 0).unwrap(),
    };
    let ast = parse_query(query).unwrap_or_else(|e| panic!("{query}: {e}"));
    ClickHouseSqlGenerator::new().generate(&ast, &range)
}

fn nest(depth: usize, seed: &str, wrap: impl Fn(&str) -> String) -> String {
    (0..depth).fold(seed.to_string(), |inner, _| wrap(&inner))
}

/// f007: each level lowered its datetime operand, threw the result away and
/// lowered it again, so 40 levels took 2^40 steps.
#[test]
fn nested_datetime_arithmetic_is_not_exponential() {
    // Depths stay inside the parser's 50-level nesting limit.
    for (depth, wrap) in [
        (40, (|e: &str| format!("relative_time({e} - 1, \"-1h\")")) as fn(&str) -> String),
        (40, |e| format!("from_epoch({e} - 5)")),
        (24, |e| format!("from_epoch(epoch({e}))")),
        (40, |e| format!("date_trunc(\"hour\", {e} - a)")),
    ] {
        let expr = nest(depth, "now()", wrap);
        for query in [format!("* | eval x={expr}"), format!("* | where bytes > {expr} - 1")] {
            let start = Instant::now();
            // Either outcome is fine; the time is what matters.
            let _ = generate(&query);
            assert!(start.elapsed() < Duration::from_secs(5), "{query}");
        }
    }
}

/// Functions that repeat an argument in their SQL multiply the text.
#[test]
fn functions_that_repeat_an_argument_hit_a_clear_limit() {
    let expr = nest(40, "a", |e| format!("levenshtein({e}, \"b\")"));
    let start = Instant::now();
    let error = generate(&format!("* | eval x={expr}")).expect_err("must hit the budget");
    assert!(error.to_string().contains("too complex"), "{error}");
    assert!(start.elapsed() < Duration::from_secs(10));
}

/// One argument written once per list item: 500 copies of a 3 MiB argument
/// were built before anything was measured.
#[test]
fn an_argument_repeated_per_item_is_refused_before_it_is_built() {
    let private = nest(6, "src_ip", |e| format!("is_private_ip({e})"));
    let long = nest(2, &private, |e| format!("ip_version({e})"));
    generate(&format!("* | eval x={long}")).expect("the argument alone is within the budget");
    for expr in [
        format!("{long} IN ({})", vec!["a"; 500].join(", ")),
        format!("cidr_match({long}, {})", vec!["\"1/1\""; 500].join(", ")),
        // Many long arguments, which the function's own SQL holds together.
        format!("coalesce({})", vec![long.as_str(); 60].join(", ")),
        format!("max({})", vec![long.as_str(); 60].join(", ")),
        format!("concat({})", vec![long.as_str(); 60].join(", ")),
    ] {
        for query in [format!("* | eval x={expr}"), format!("* | where bytes > ({expr})")] {
            let start = Instant::now();
            let error = generate(&query).expect_err("must hit the budget");
            assert!(error.to_string().contains("too complex"), "{error}");
            assert!(start.elapsed() < Duration::from_secs(10));
        }
    }
    // Ordinary long lists are untouched.
    for q in [
        format!("* | eval x=a IN ({})", vec!["b"; 1000].join(", ")),
        format!("* | eval x=cidr_match(src_ip, {})", vec!["\"10.0.0.0/8\""; 1000].join(", ")),
    ] {
        generate(&q).expect("long lists compile");
    }
}

/// The typo check compared the whole unknown word with every command.
#[test]
fn a_parse_error_on_a_long_word_is_fast() {
    let start = Instant::now();
    parse_query(&format!("* | stats count {}", "a".repeat(500_000))).expect_err("not a command");
    parse_query(&format!("* | {}", "a".repeat(500_000))).expect_err("not a command");
    assert!(start.elapsed() < Duration::from_secs(2), "{:?}", start.elapsed());
}

/// Names are compared by character, so the limits must be too: these six
/// characters are eighteen bytes, and nine edits reach any short name.
#[test]
fn a_non_ascii_name_gets_no_unrelated_suggestions() {
    use nanosiem_query::query::suggest_similar_fields;
    assert!(suggest_similar_fields("日本語名前場", 5).is_empty());
    assert!(!suggest_similar_fields("src_ipp", 5).is_empty());
}

#[test]
fn ordinary_datetime_expressions_still_compile() {
    for q in [
        "* | eval age=now() - time",
        "* | eval age=(now() - time) / 3600",
        r#"* | eval t=relative_time(now() - 1, "-1h")"#,
        "* | eval e=epoch(now() - INTERVAL 1 HOUR)",
        r#"* | eval d=levenshtein(lower(a), "powershell")"#,
        "* | where time > now() - INTERVAL 1 HOUR",
    ] {
        generate(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    }
    // A long flat expression is not "nested".
    let sum = vec!["bytes"; 900].join(" + ");
    generate(&format!("* | eval x={sum}")).expect("long sums compile");
}

/// f002: text that spells the internal `dataset=signals` source placeholder
/// is ordinary text.
#[test]
fn the_signals_placeholder_cannot_be_written_in_a_query() {
    use nanosiem_query::query::Dataset;
    let range = TimeRange {
        start: Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
        end: Utc.with_ymd_and_hms(2026, 1, 2, 0, 0, 0).unwrap(),
    };
    for q in [
        r#"* | stats count by "__nano_signals_source__""#,
        r#"* | eval x="__nano_signals_source__""#,
        r#"* | eval "__nano_signals_source__"=1"#,
    ] {
        let sql = ClickHouseSqlGenerator::new()
            .with_dataset(Dataset::Signals)
            .generate(&parse_query(q).unwrap(), &range)
            .unwrap();
        assert!(sql.contains("__nano_signals_source__"), "text was rewritten: {sql}");
        // Exactly one detections source, at the scan.
        assert_eq!(sql.matches("FROM signals AS s").count(), 1, "{sql}");
    }
}

/// f055: each alias is replaced by its definition, so a chain that uses the
/// previous alias twice doubled per link.
#[test]
fn chained_sql_aliases_are_refused_not_expanded() {
    use nanosiem_query::query::sql_to_npl::{compare_npl_with_sql, sql_dataset};
    let ctx = sql_context();
    let mut items = vec!["concat(message, message) AS x0".to_string()];
    for i in 1..60 {
        items.push(format!("concat(x{}, x{}) AS x{i}", i - 1, i - 1));
    }
    let one_select = format!("SELECT {} FROM ocsf_logs", items.join(", "));
    // The same chain, one link per nested SELECT.
    let mut nested = "SELECT concat(message, message, message, message) AS x0 FROM ocsf_logs".to_string();
    for i in 1..12 {
        nested = format!("SELECT concat(x{0}, x{0}, x{0}, x{0}) AS x{i} FROM ({nested})", i - 1);
    }
    for sql in [one_select, nested] {
        let start = Instant::now();
        let error = compare_npl_with_sql(&sql, "*", &ctx).expect_err("must be refused");
        assert!(error.contains("expand to too much text"), "{error}");
        sql_dataset(&sql, &ctx);
        assert!(start.elapsed() < Duration::from_secs(20), "{:?}", start.elapsed());
    }
}

#[test]
fn ordinary_sql_aliases_still_compare() {
    use nanosiem_query::query::sql_to_npl::compare_npl_with_sql;
    // Many aliases, some reading others, in any order.
    let items: Vec<String> = (0..60)
        .map(|i| match i {
            0 => "lower(message) AS a0".to_string(),
            i => format!("concat(a{}, 'x') AS a{i}", i - 1),
        })
        .collect();
    let sql = format!("SELECT {} FROM ocsf_logs", items.join(", "));
    compare_npl_with_sql(&sql, "*", &sql_context()).expect("a linear chain is comparable");
}

/// Reading one nested call must not read its argument more than once.
#[test]
fn nested_sql_functions_are_read_in_linear_time() {
    use nanosiem_query::query::sql_to_npl::{convert_sql_to_npl, sql_dataset};
    let ctx = sql_context();
    for wrap in [
        (|e: &str| format!("arrayStringConcat({e})")) as fn(&str) -> String,
        |e| format!("lower({e})"),
        |e| format!("toString({e})"),
        |e| format!("coalesce({e}, 1)"),
        |e| format!("if({e} = 1, 1, 2)"),
        |e| format!("replace({e}, 'a', 'b')"),
        |e| format!("(({e}) + a)"),
        |e| format!("min({e})"),
        |e| format!("arrayStringConcat(groupUniqArray({e}))"),
        |e| format!("toFloat64OrNull(toString({e}))"),
        |e| format!("position({e}, 'a')"),
        |e| format!("not({e})"),
        |e| format!("has({e}, 'a')"),
        |e| format!("(CASE WHEN {e} THEN 1 ELSE 2 END)"),
    ] {
        let expr = nest(24, "a", wrap);
        for sql in [
            format!("SELECT {expr} AS x FROM ocsf_logs"),
            format!("SELECT * FROM ocsf_logs WHERE {expr}"),
            format!("SELECT * FROM ocsf_logs WHERE {expr} = 'a'"),
        ] {
            let start = Instant::now();
            sql_dataset(&sql, &ctx);
            convert_sql_to_npl(&sql, &ctx);
            assert!(start.elapsed() < Duration::from_secs(5), "{:?} {sql}", start.elapsed());
        }
    }
}

fn sql_context() -> nanosiem_query::query::sql_to_npl::ConvertContext {
    use nanosiem_query::schema::{profile_for_id, SchemaId};
    nanosiem_query::query::sql_to_npl::ConvertContext::new(profile_for_id(SchemaId::Ocsf))
}

/// f212: every unclosed `$__timeFilter(` scanned to the end of the text.
#[test]
fn unclosed_time_macros_expand_in_linear_time() {
    use nanosiem_query::sql_hygiene::expand_sql_time_macros;
    let (s, e) = (Utc::now(), Utc::now());
    for unit in ["$__timeFilter(", "$__timeFilter(a ", "$__timeFilter('x' "] {
        let sql = unit.repeat(60_000);
        let start = Instant::now();
        assert_eq!(expand_sql_time_macros(&sql, &s, &e), sql, "unclosed macros stay as written");
        assert!(start.elapsed() < Duration::from_secs(5), "{:?}", start.elapsed());
    }
    // A closed macro after an unclosed one still expands.
    let out = expand_sql_time_macros("f($__timeFilter( $__timeFilter(ts)", &s, &e);
    assert!(out.starts_with("f($__timeFilter( (ts BETWEEN '"), "{out}");
}

/// f236: the typo check built a (name length × field length) table per
/// schema field, for a name of any length.
#[test]
fn a_huge_field_name_is_checked_quickly() {
    use nanosiem_query::query::{suggest_similar_fields, validation::validate_query_fields};
    for name in ["a".repeat(900_000), "é".repeat(400_000)] {
        let query = parse_query(&format!("{name}=1")).unwrap();
        let start = Instant::now();
        validate_query_fields(&query);
        assert!(suggest_similar_fields(&name, 5).is_empty());
        assert!(start.elapsed() < Duration::from_secs(5), "{:?}", start.elapsed());
    }
    assert!(suggest_similar_fields("source_ip", 5).contains(&"src_ip".to_string()));
}

/// Looking for arithmetic in a group must not use up the step budget twice.
#[test]
fn large_nested_groups_parse() {
    // `a=1` takes two steps per level, a word one.
    for (term, terms, depth) in [("a", 550, 16), ("a", 1000, 9), ("a=1", 500, 15), ("a=1", 900, 8)] {
        for join in [" OR ", " AND ", " "] {
            let group = nest(depth, &vec![term; terms].join(join), |e| format!("({e})"));
            for q in [group.clone(), format!("* | where {group}")] {
                parse_query(&q).unwrap_or_else(|e| panic!("{terms} x {term:?}, {depth} deep, {join:?}: {e}"));
            }
        }
    }
}

/// A limit hit while looking for arithmetic is an error, not "no arithmetic".
#[test]
fn a_limit_inside_a_group_is_reported() {
    let long = vec!["a"; 1100].join(" + ");
    for q in [format!("({long} > 1)"), format!("* | where ({long} > 1)")] {
        let error = parse_query(&q).expect_err("too long a chain");
        assert!(error.to_string().contains("depth exceeded"), "{error}");
    }
    let nested = nest(40, &vec!["a=1"; 1000].join(" OR "), |e| format!("({e})"));
    let error = parse_query(&nested).expect_err("too many steps");
    assert!(error.to_string().contains("too complex"), "{error}");
}

/// Each `"a"=/b` filter searched the whole rest of the query for a `\/`.
#[test]
fn path_filters_do_not_scan_the_rest_of_the_query() {
    let stage = format!("| where {}", vec![r#""a"=/b"#; 500].join(" AND "));
    let query = format!("* {} | where c=\"{}\"", stage.repeat(12), "x".repeat(900_000));
    let start = Instant::now();
    parse_query(&query).expect("must parse");
    assert!(start.elapsed() < Duration::from_secs(2), "{:?}", start.elapsed());
}
