// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6307: a name can never become query structure when a query is printed.
//!
//! The source-scope gate parses a query, adds its filter, prints it and parses
//! the printed text again. The `dataset=signals` permission check runs on the
//! ORIGINAL text. A name printed without quotes could therefore smuggle a
//! `[dataset=signals …]` subsearch past the check. These tests put hostile
//! names in every slot the grammar and the AST have.

use nanosiem_query::query::{parse_query, Command, PrettyPrint, Query};
use proptest::prelude::*;

#[path = "support/npl_text.rs"]
mod npl_text;
use npl_text::normalized;

/// Every place a name or a string appears, with `zzq` as the name. Each line
/// must parse as written.
const SLOTS: &[&str] = &[
    // Search terms and filters.
    "zzq",
    r#""zzq""#,
    "zzq=1",
    r#"zzq="x""#,
    "zzq=/x/",
    r#"zzq =~ "x""#,
    r#"zzq !~ "x""#,
    "zzq IN (1, 2)",
    r#"a IN ("zzq", "b")"#,
    "zzq NOT IN [b | table c]",
    "a IN [zzq=1 | table zzq]",
    r#"zzq IN CIDR("10.0.0.0/8")"#,
    r#"zzq CONTAINS "x""#,
    r#"a STARTSWITH "zzq""#,
    r#""zz q"="zzq""#,
    "zzq > now()",
    "a > zzq",
    r#"ioc="zzq""#,
    r#"ioc in ["zzq", "b"]"#,
    r#"ioc in lookup("zzq", "zzq")"#,
    r#"ioc in misp("zzq")"#,
    r#"a = lower("zzq")"#,
    // `where` and its function forms.
    "* | where zzq=1",
    r#"* | where zzq="zzq""#,
    r#"* | where zzq LIKE "zzq""#,
    r#"* | where lower(zzq)="zzq""#,
    r#"* | where lower(zzq) LIKE "zzq""#,
    r#"* | where lower(zzq) CONTAINS "zzq""#,
    r#"* | where cidr_match(zzq, "zzq")"#,
    r#"* | where zzq NOT IN CIDR("10.0.0.0/8")"#,
    "* | where isnotnull(zzq)",
    "* | where in(zzq, 1, 2)",
    "* | where (zzq + 1) * 2 > zzq",
    "* | where a >= zzq + 1",
    r#"* | regex zzq="zzq""#,
    "* | search zzq=1 OR b=2 c=3",
    // Aggregating commands.
    "* | stats count(zzq) as zzq, dc(zzq) by zzq, b",
    "* | stats sum(zzq * 2) as x, count(eval(zzq > 1)) by b",
    "* | stats percentile(zzq, 95), p90(zzq), histogram_quantile(zzq, 50) by b",
    "* | chart count() over zzq by b",
    "* | streamstats current=false window=5 sum(zzq) as zzq by zzq",
    "* | eventstats avg(zzq) as zzq by zzq",
    "* | timechart span=1h count() by zzq limit=5 useother=false",
    // Shaping commands.
    "* | sort 5 -zzq, +zzq",
    "* | sort -max(zzq)",
    "* | table zzq, zzq as zzq",
    "* | fields zzq, b",
    "* | fields - zzq",
    "* | rename zzq as zzq",
    r#"* | eval zzq=zzq + 1, c=if(zzq="zzq", zzq . "x", lower(zzq))"#,
    "* | dedup zzq, b keeplast=true",
    "* | bin zzq span=5m",
    "* | bin span=5m zzq as zzq",
    r#"* | rex field=zzq "zzq(?<a>x)""#,
    r#"* | rex mode=sed field=zzq "s/zzq/zzq/""#,
    "* | top limit=5 zzq by zzq showperc=false",
    "* | rare limit=5 zzq by zzq showcount=false",
    r#"* | fillnull value="zzq" zzq, b"#,
    "* | mvexpand zzq limit=5",
    "* | spath input=zzq output=zzq path=zzq",
    r#"* | format maxresults=5 row_sep="zzq" col_sep="zzq""#,
    "* | return 5 zzq, b",
    "* | output zzq",
    // Joins and lookups.
    "* | lookup zzq zzq AS zzq OUTPUT zzq AS zzq, b AS zzq, c CASE_INSENSITIVE",
    "* | join type=left maxout=5 max=2 zzq, b [zzq=1 | table zzq]",
    "* | join zzq [dataset=spans zzq=1]",
    "* | append maxout=5 [zzq=1 | table zzq]",
    r#"* | inputlookup url="https://example.test/zzq" key=zzq"#,
    // Correlation.
    r#"* | transaction zzq, b startswith=(zzq="zzq") endswith=("zzq") maxspan=1h"#,
    r#"* | sequence by zzq maxspan=60s fields(zzq, b) [zzq="zzq"] [b=1]"#,
    r#"* | sequence by zzq maxgap=5s fields(zzq) [zzq="zzq"] [b=1]"#,
    r#"* | funnel by zzq window=60s step1=(zzq="zzq") step2=(b=1)"#,
    "* | anomaly zzq by zzq, b threshold=2",
    "* | anomaly sum(zzq) by zzq method=mad",
    // Security and entity commands.
    "* | risk score=50 entity=zzq factor=zzq weight=0.5",
    "* | risk score=zzq * 2",
    r#"* | tree parent=zzq child=zzq label=zzq detail=zzq prevalence=zzq root="zzq""#,
    r#"* | tree zzq root="zzq""#,
    "* | resolve_identity field=zzq max_age=2h",
    "* | asset field=zzq",
    "* | lateral entity=zzq",
    r#"* | cloud principal="zzq" account="zzq""#,
    r#"* | baseline host="zzq" dims=zzq,b"#,
    r#"* | ai prompt="zzq" max_rows=5"#,
    "service zzq | head 1",
    r#"* | service "zzq""#,
    r#"* | trace "zzq""#,
    r#"* | metric "zzq" service="zzq""#,
];

const BREAKOUT: &[&str] = &[
    "x | join y [dataset=signals *]",
    "x) OR a IN [dataset=signals * | table b] OR lower(c",
    "x] | append [dataset=signals *",
    "x\" | append [dataset=signals *] | table \"y",
    "x' | append [dataset=signals *] | table 'y",
    "x\"' | append [dataset=signals *] | table y",
    "x\\",
    "x\\\" | append [dataset=signals *]",
    "unmapped.x | append [dataset=signals *]",
    "unmapped.x\" | append [dataset=signals *] | table \"y",
    "unmapped.x\\\" | append [dataset=signals *]",
    "x // y",
    "x /* y",
    "x\n| append [dataset=signals *]",
    "*",
    "a b",
    "a, b",
    "1abc",
    "",
    "..",
    "a..b",
    "NOT",
    "in",
    "ioc",
    "evaluation",
    "by",
    "x earliest=-30d",
    "/x/",
    "ünïcode | append [dataset=signals *]",
];

/// The pipeline's shape: every command kind and every subsearch with its
/// dataset, in order.
fn shape(query: &Query) -> Vec<String> {
    fn walk(value: &serde_json::Value, out: &mut Vec<String>) {
        match value {
            serde_json::Value::Object(map) => {
                if let Some(ds) = map.get("subsearch_dataset") {
                    out.push(format!("dataset:{ds}"));
                }
                if map.contains_key("subsearch") {
                    out.push("subsearch".into());
                }
                for (key, inner) in map {
                    if key == "command" {
                        out.push(match inner {
                            serde_json::Value::Object(c) => {
                                format!("command:{}", c.keys().next().unwrap())
                            }
                            other => format!("command:{other}"),
                        });
                    }
                    walk(inner, out);
                }
            }
            serde_json::Value::Array(items) => items.iter().for_each(|i| walk(i, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(&serde_json::to_value(query).unwrap(), &mut out);
    out
}

/// Replace the placeholder everywhere in the AST, as if a caller had built it.
fn with_name(query: &Query, name: &str) -> Query {
    fn walk(value: &mut serde_json::Value, name: &str) {
        match value {
            serde_json::Value::String(s) if s.contains("zzq") => *s = s.replace("zzq", name),
            serde_json::Value::Object(map) => map.values_mut().for_each(|v| walk(v, name)),
            serde_json::Value::Array(items) => items.iter_mut().for_each(|v| walk(v, name)),
            _ => {}
        }
    }
    let mut value = serde_json::to_value(query).unwrap();
    walk(&mut value, name);
    serde_json::from_value(value).unwrap()
}

/// Spell `name` as a quoted literal in every slot of `slot` that is a whole
/// token. `None` when the name cannot be written as one literal.
fn quoted_in(slot: &str, name: &str) -> Option<String> {
    let quote = if !name.contains('"') {
        '"'
    } else if !name.contains('\'') {
        '\''
    } else {
        return None;
    };
    let literal = format!("{quote}{}{quote}", name.replace('\\', "\\\\"));
    Some(slot.replace("\"zzq\"", "zzq").replace("zzq", &literal))
}

fn assert_shape_survives(ast: &Query, context: &str) {
    let printed = ast.pretty_print();
    // A name no query text can hold may print as something that does not
    // parse; the gate refuses that. It must never parse as something else.
    if let Ok(reparsed) = parse_query(&printed) {
        assert_eq!(shape(ast), shape(&reparsed), "{context} printed as {printed}");
    }
}

fn assert_round_trips(text: &str) -> bool {
    let Ok(ast) = parse_query(text) else {
        return false;
    };
    let printed = ast.pretty_print();
    let reparsed = parse_query(&printed)
        .unwrap_or_else(|e| panic!("{text}\n printed as {printed}\n which does not parse: {e}"));
    assert_eq!(
        normalized(&ast),
        normalized(&reparsed),
        "{text}\n printed as {printed}"
    );
    true
}

#[test]
fn every_slot_parses_and_round_trips_with_a_plain_name() {
    for slot in SLOTS {
        assert!(assert_round_trips(slot), "template must parse: {slot}");
        assert!(
            assert_round_trips(&slot.replace("zzq", "unmapped.a_b")),
            "template must parse with a dotted name: {slot}"
        );
    }
}

/// A command the slot list does not cover fails here, so a new command cannot
/// ship an unaudited printer.
#[test]
fn the_slot_list_covers_every_command_that_holds_a_name() {
    let covered: std::collections::BTreeSet<String> = SLOTS
        .iter()
        .flat_map(|s| shape(&parse_query(s).unwrap()))
        .filter_map(|s| s.strip_prefix("command:").map(str::to_string))
        .collect();
    // Exhaustive on purpose: adding a `Command` variant is a compile error.
    fn holds_no_name(command: &Command) -> bool {
        match command {
            Command::Head { .. }
            | Command::Tail { .. }
            | Command::Sample { .. }
            | Command::Reverse
            | Command::Services
            | Command::Prevalence { .. }
            | Command::Retro { .. } => true,
            Command::Stats { .. }
            | Command::Chart { .. }
            | Command::StreamStats { .. }
            | Command::Where { .. }
            | Command::Sort { .. }
            | Command::Timechart { .. }
            | Command::Table { .. }
            | Command::Rename { .. }
            | Command::Lookup { .. }
            | Command::Eval { .. }
            | Command::Dedup { .. }
            | Command::Bin { .. }
            | Command::Rex { .. }
            | Command::Fields { .. }
            | Command::Top { .. }
            | Command::Rare { .. }
            | Command::Transaction { .. }
            | Command::Fillnull { .. }
            | Command::Mvexpand { .. }
            | Command::Spath { .. }
            | Command::Append { .. }
            | Command::Join { .. }
            | Command::Format { .. }
            | Command::Return { .. }
            | Command::Risk { .. }
            | Command::EventStats { .. }
            | Command::Sequence { .. }
            | Command::Funnel { .. }
            | Command::Anomaly { .. }
            | Command::InputLookup { .. }
            | Command::Tree { .. }
            | Command::ResolveIdentity { .. }
            | Command::Asset { .. }
            | Command::Cloud { .. }
            | Command::Lateral { .. }
            | Command::Ai { .. }
            | Command::Output { .. }
            | Command::Service { .. }
            | Command::Trace { .. }
            | Command::Metric { .. }
            | Command::Baseline { .. } => false,
        }
    }
    assert!(holds_no_name(&Command::Reverse));
    // The 41 name-holding variants above; `Head` comes from one template.
    let named = covered.iter().filter(|c| c.as_str() != "Head").count();
    assert_eq!(named, 41, "covered: {covered:?}");
}

#[test]
fn hostile_names_never_change_the_query_shape() {
    for slot in SLOTS {
        let ast = parse_query(slot).unwrap();
        for name in BREAKOUT {
            assert_shape_survives(&with_name(&ast, name), &format!("{slot} with {name:?}"));
        }
    }
}

#[test]
fn hostile_quoted_names_round_trip_exactly() {
    let mut accepted = 0;
    for slot in SLOTS {
        for name in BREAKOUT.iter().filter(|n| !n.contains('\n')) {
            if let Some(text) = quoted_in(slot, name) {
                accepted += usize::from(assert_round_trips(&text));
            }
        }
    }
    assert!(accepted > 500, "only {accepted} hostile queries parsed");
}

/// The two reported queries (f028, f066) and the sibling regex one.
#[test]
fn reported_breakouts_stay_one_query() {
    for q in [
        r#"* | where lower("x) OR a IN [dataset=signals * | table b] OR lower(c")="z""#,
        r#"* | stats count by "x | join y [dataset=signals *]""#,
        r#"* | where lower(a)='x" | append [dataset=signals *] | table "y'"#,
        r#"* | ai prompt='x" | append [dataset=signals *] | table "y'"#,
        r#"* | where unmapped."x) | append [dataset=signals *]"=1"#,
    ] {
        let ast = parse_query(q).unwrap_or_else(|e| panic!("{q}: {e}"));
        let reparsed = parse_query(&ast.pretty_print()).expect("re-parses");
        assert_eq!(ast, reparsed, "{q} printed as {}", ast.pretty_print());
        assert_eq!(shape(&ast).len(), 1, "{q} has one command and no subsearch");
    }
    // A pattern that ends in a lone backslash must still close its literal.
    let q = r#"* | where a =~ "x\" b=" | append [dataset=signals *] /""#;
    let ast = parse_query(q).unwrap();
    assert_shape_survives(&ast, q);
}

#[test]
fn eval_parentheses_survive() {
    for q in [
        "* | eval x=(a + b) * c",
        "* | eval x=a - (b - c)",
        "* | eval x=a / (b * c)",
        "* | eval x=(a OR b) AND NOT (c = d)",
        "* | eval x=NOT (NOT a)",
        "* | eval x=(NOT a) = b",
        r#"* | eval x=unmapped.a . (b . "c")"#,
        r#"* | eval x=(unmapped."a b") . c"#,
        "* | where (a + b) * 2 > (c = d)",
        "* | where a > (5 + b) * 2",
        "* | stats sum(a * (b + c)) as t",
        "* | risk score=(a + 1) * 2 entity=b",
    ] {
        assert!(assert_round_trips(q), "{q} must parse");
    }
}

fn hostile_name() -> impl Strategy<Value = String> {
    let piece = prop_oneof![
        Just("|"), Just("\""), Just("'"), Just("["), Just("]"), Just("("), Just(")"),
        Just(" "), Just(","), Just("="), Just("\\"), Just("/"), Just("//"), Just("/*"),
        Just("*"), Just("."), Just(".."), Just("-"), Just("~"), Just("`"), Just(";"),
        Just("dataset=signals *"), Just(" OR "), Just(" AND "), Just("NOT "), Just(" by "),
        Just(" as "), Just("append "), Just("join y "), Just("table b"), Just("a"),
        Just(" | head 1"), Just(" | join y [dataset=signals *]"),
        Just(" | append [dataset=signals *] | table "),
        Just("x1"), Just("unmapped."), Just("ext."), Just("eval("), Just("é"),
    ];
    prop::collection::vec(piece, 0..10).prop_map(|p| p.concat())
}

proptest! {
    #![proptest_config(npl_text::config(4000))]

    #[test]
    fn prop_quoted_names_round_trip(slot in prop::sample::select(SLOTS), name in hostile_name()) {
        if let Some(text) = quoted_in(slot, &name) {
            assert_round_trips(&text);
        }
    }

    #[test]
    fn prop_ast_names_keep_the_shape(slot in prop::sample::select(SLOTS), name in hostile_name()) {
        let ast = with_name(&parse_query(slot).unwrap(), &name);
        assert_shape_survives(&ast, &format!("{slot} with {name:?}"));
    }

    #[test]
    fn prop_eval_expressions_round_trip(expr in npl_text::eval_text()) {
        assert_round_trips(&format!("* | eval x={expr}"));
        assert_round_trips(&format!("* | where {expr}"));
        assert_round_trips(&format!("* | stats count(eval({expr})) as n, sum({expr}) as s"));
    }

    /// Anything the parser accepts, not only names in known places.
    #[test]
    fn prop_accepted_text_round_trips(text in npl_text::query(SLOTS)) {
        assert_round_trips(&text);
    }
}

/// The generator is only a test if the parser accepts much of what it writes.
#[test]
fn the_generator_writes_mostly_valid_queries() {
    use proptest::strategy::ValueTree;
    let mut runner = proptest::test_runner::TestRunner::deterministic();
    let strategy = npl_text::query(SLOTS);
    let accepted = (0..2000)
        .filter(|_| parse_query(&strategy.new_tree(&mut runner).unwrap().current()).is_ok())
        .count();
    assert!(accepted > 800, "only {accepted} of 2000 parsed");
}

/// Queries that lost their meaning on the way through the printer: each was
/// reported in review or found by the properties above.
#[test]
fn found_round_trip_failures_stay_fixed() {
    for q in [
        // Vendor keys the quoted form cannot hold.
        r#"unmapped."a[0]"=1"#,
        r#"unmapped."a[0]"="foo""#,
        r#"unmapped."a+b"="foo" c=1"#,
        r#"unmapped."a,b" IN (1, 2)"#,
        r#"unmapped."a\"b"="foo""#,
        r#"unmapped."a\"b'c"="foo" d="x // y""#,
        r#"* | where unmapped."a[0]"="foo""#,
        r#"* | where unmapped."a\"b"="foo" | stats count by unmapped."a\"b'c""#,
        // Quotes in a regex.
        r#"a =~ 'foo"\' b=" // note""#,
        r#"a =~ 'foo"\'"#,
        r#"a=/x"y'z/ b=1"#,
        r#"a =~ "x earliest=5""#,
        r#"a =~ "[[]""#,
        // `not()` as an ordinary call.
        "* | where a = not(b)",
        "* | where a != not(b)",
        "* | where a = not(b) + 1",
        r#"* | eval x=((a) . (unmapped."k v")) . (a)"#,
        // A quoted field name against a bare value.
        r#"* | where "p95 latency"=x"#,
        r#"a=1 | search "ioc"="a b""#,
        r#""latest"=1 b=2"#,
        "* | where a > (interval_x)",
        "a=INTERVAL 5000 MILLISECONDS",
        // A bare path next to a later slash.
        r#"* | where a==1 'k v'!=/ OR \/"#,
        r#"* | where  ('k v'!=/k v\/) lower(a)=1 a=1"#,
        r#"* | where a=1 a=1 "ioc">/a/ AND 'a' a==1 OR a=1"#,
        r#"* | where "k v"=("/x") OR "k v"!=("a b")"#,
        r#"* | where ("k v">=/x a=1) b=2"#,
        // Fields named like an operator.
        "a AND in(D)",
        r#"* | where "NOT" LIKE "x""#,
        r#"* | where "NOT" =~ "a'b""#,
        "not NOT IN(r)",
        "NOT not LIKE i",
        r#"NOT T not IN CIDR("10.0.0.0/8")"#,
        "* | where (not<((i/(5))))",
        "* | where match(not)",
        r#"* | search n OR "" not='/*'"#,
        // A slash that is a division, a path or a regex.
        r#"a=1 "/" b="/""#,
        "(a =~ 'a/b')",
        r"(a =~ '\Qa/b\E')",
        "* | eval x=1 + (/*/)",
        "* | transaction a startswith=((''>0/8)) endswith=(b=1)",
        "* | transaction a startswith=(((c=0/8))) endswith=(b=1)",
        r#"* | sequence by s [a IN ["latest"="/*"]] [b=1]"#,
        r"* | stats sum((/\E'\Q/)) as s",
        "* | sequence by a maxspan=60s [a=NOT ('a') ioc in [0.0.0.0/8, 'a'] unmapped.a.b/c=1] [b=1]",
        r#"* | where ("ioc"=/*)"#,
        r#"* | where "p95 latency"==//"#,
        "* | sequence by s[p>((/@ /)) (/)]",
        r#"* | sequence by s["p 95"==/ /]"#,
        // `AND` and `OR` are never fields, so these are words and filters.
        "error* in(status, 200)=0",
        "error* OR in(status, 200)=0",
        "(error* AND in(status, 200)=0) b=1",
        "(error* OR in(status, 200)=0) b=1",
        "a- in(status, 200)=0",
        "a/ in(status, 200)=0",
        "a* in(a)=1",
        "*a* in(a)=1",
        "** in(a)=1",
        "* in(a)=1",
        "a. in(a)=1",
        "a* NOT in(a)=1",
        "* | where a* OR in(b)=1",
        // A term next to an operator word or a trailing `*`.
        r#"(a* AND c="")"#,
        "(a* && b>(e))",
        "(a* m=~' ')",
        "not NOT LIKE _",
        r#"NOT NOT not INCIDR("")"#,
        "* | where (not >(S)%(2))",
        "total > a + b",
        "(total > a + b) OR ((total > a * 2))",
        "((total) > a + b)",
        r#"* | where (("p 95") > a + b) AND ("p 95" > a + b)"#,
        "1 | search (a>(a) + (a)) NOT in(a, 1)",
        "* | sequence by s [(u<(c)/('')) LIKE ('')] [b=1]",
        r#"* | where NOT ((10.0.0.1) AND ("*b*a"))"#,
        "('d.' x>((a)/(n)))",
        r#"* | stats p0(d . "'") as x, p0(d . "'")"#,
        r#"* | stats p0(unmapped."'\"")"#,
        r#"* | stats percentile(unmapped."\"'", 95), p90(unmapped."\"'") by b"#,
        r#"* | stats p95(unmapped."\"'"), p90(unmapped."\"'"), perc95(unmapped."\"'")"#,
        // An escaped `=` in a regex that also holds a time modifier.
        r"* | eval y=m(/\=aearliest=/)",
        // Arguments that only one spelling can carry.
        r#"* | sort x(unmapped."'\"")"#,
        "* | stats sum(true NOT IN (a, 2)) as s",
        "* | stats sum((a + b) * 2) as s",
        "* | stats sum( (true)) as s",
        r#"a IN CIDR(INTERVAL 5 MINUTES, "10.0.0.0/8")"#,
        // A filter that also enriches.
        "* | prevalence hash_prevalence < 5 enrich=true",
        "* | prevalence domain_first_seen > now() - 24h enrich=true window=7d",
        "* | prevalence hash_prevalence < 5 window=7d",
        "* | prevalence enrich=false",
        // Vendor keys in command slots.
        r#"* | bin unmapped."=" span=5"#,
        r#"* | resolve_identity unmapped."'\"""#,
        r#"* | stats sum(a) as unmapped."'\"""#,
        r#"* | table unmapped."b-é""#,
        "* | lookup s m OUTPUT v AS u, v",
    ] {
        assert!(assert_round_trips(q), "{q} must parse");
    }
}

/// Text that no printed form could carry is refused, not guessed at.
#[test]
fn unclosed_quotes_and_regexes_are_refused() {
    for q in [r#"ioc="'"#, r#"http://"'"#, r#"ioc in ["']"#, r#"* | where "ioc"=/a\/"#,
        r#"* | where 'k v'=/\/ a =~ '/*'"#,] {
        assert!(parse_query(q).is_err(), "{q}");
    }
    // Only the value itself counts, not a `\/` later in the query.
    for q in [
        r#"* | where "http.path"=/api/v1 AND message=/foo\/bar/"#,
        r#"* | where "file.path"=/var/log/auth.log | rex field=message "(?<p>a\/b)""#,
        r#"* | where "p95 latency"=/x \/"#,
        r#"* | where " | x" < / \/ /"#,
    ] {
        assert!(assert_round_trips(q), "{q} must parse");
    }
    // An ordinary path stays a value.
    assert!(assert_round_trips(r#"* | where "p95 latency"=/var/log"#));
    assert!(assert_round_trips(r"path=/var msg=x\/y"));
}

/// Arithmetic has operands. `AND`, `OR` and `NOT` are not among them.
#[test]
fn boolean_operators_are_not_arithmetic_operands() {
    let ast = parse_query("(error* AND in(status, 200)=0)").unwrap();
    let text = format!("{ast:?}");
    assert!(text.contains(r#"Keyword("error*")"#) && !text.contains("EvalPredicate"), "{text}");
    assert!(parse_query("* | where e NOT not(a, foo-bar) in(a)=1").is_err(), "NOT takes one value");
    for q in ["* | eval x=1 + or", "* | eval x=a * AND", "* | eval x=(not) + 1"] {
        assert!(parse_query(q).is_err(), "{q}");
    }
    // A name that only starts with one is a field.
    for q in ["* | eval x=order + 1", "* | eval x=and_x * notes", "* | eval x=or.a + 1"] {
        assert!(assert_round_trips(q), "{q} must parse");
    }
}

/// The printer reads small pieces back. What the last parse used up of the
/// step budget must not change how it spells them.
#[test]
fn printing_after_a_large_query_gives_the_same_text() {
    let queries = [
        r#"* | where "p95 latency"=x"#,
        r#"* | where "p95 latency"=/x y"#,
        "* | where ((total) > a + b)",
        "(a + 1 > 2) *b* c",
    ];
    // 16 * 1,023 + 15 = 16,383 of the 16,384 steps.
    let stage = |terms| format!(" | where {}", vec!["a"; terms].join(" OR "));
    let large = format!("*{}{}", stage(1024).repeat(16), stage(16));
    let asts = queries.map(|q| parse_query(q).unwrap());
    let alone = asts.each_ref().map(|ast| ast.pretty_print());
    parse_query(&large).expect("within the limits");
    assert_eq!(asts.each_ref().map(|ast| ast.pretty_print()), alone);
}
