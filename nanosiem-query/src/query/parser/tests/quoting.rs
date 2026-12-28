// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-2241/NAN-2328: nPL string-literal quoting — what each delimiter carries,
//! plus fail-only compatibility for SPL's familiar `\"` spelling.
//!
//! The grammar deliberately has no backslash escape for quotes (NAN-1157), so
//! `"C:\Windows\System32\"` parses as a path rather than an unterminated
//! string. A query that already parses keeps those semantics. If parsing fails
//! at an unambiguous SPL-style escaped quote, the top level retries after
//! expressing that literal with nPL's other delimiter.

use crate::query::{parse_query, Command, Query, SearchExpr, Value};

/// The rex pattern from a piped query, or a panic naming what was found.
fn rex_pattern(npl: &str) -> String {
    let parsed = parse_query(npl).unwrap_or_else(|e| panic!("{npl} must parse: {e:?}"));
    fn find(q: &Query) -> Option<String> {
        match q {
            Query::Piped { source, command } => match command {
                Command::Rex { pattern, .. } => Some(pattern.clone()),
                _ => find(source),
            },
            Query::Search(_) => None,
        }
    }
    find(&parsed).unwrap_or_else(|| panic!("no rex command in {npl}"))
}

// ---------------------------------------------------------------------------
// Single-quoted literals carry `"` verbatim
// ---------------------------------------------------------------------------

#[test]
fn single_quoted_rex_pattern_keeps_its_double_quotes() {
    // The reported repro. `[^"]+` is the load-bearing part: dropping the `"`
    // leaves `[^]+`, which is a legal regex that matches nothing.
    let pattern = r#""name":"app_name","value":"(?<app>[^"]+)""#;
    assert_eq!(
        rex_pattern(&format!(
            "source_type=gws_token | rex field=message '{pattern}' | head 1"
        )),
        pattern
    );
}

#[test]
fn single_quoted_values_keep_their_double_quotes() {
    match parse_query(r#"message='{"action":"delete"}'"#).unwrap() {
        Query::Search(SearchExpr::FieldFilter { value, .. }) => {
            assert_eq!(value, Value::String(r#"{"action":"delete"}"#.to_string()));
        }
        other => panic!("expected a FieldFilter, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// NAN-1157: double-quoted behaviour is deliberate and unchanged
// ---------------------------------------------------------------------------

#[test]
fn double_quoted_windows_path_with_trailing_backslash_still_parses() {
    match parse_query(r#"file_path="C:\Windows\System32\""#).unwrap() {
        Query::Search(SearchExpr::FieldFilter { value, .. }) => {
            assert_eq!(value, Value::String(r"C:\Windows\System32\".to_string()));
        }
        other => panic!("expected a FieldFilter, got {other:?}"),
    }
}

#[test]
fn double_quoted_string_still_ends_at_the_first_quote() {
    // The whole point of NAN-1157: the backslash is an ordinary character, so
    // the literal ends at the `"` right after it. Pinned so the NAN-2241
    // serializer work cannot quietly "fix" the grammar instead.
    match parse_query(r#"user="a\" "#.trim_end()).unwrap() {
        Query::Search(SearchExpr::FieldFilter { value, .. }) => {
            assert_eq!(value, Value::String(r"a\".to_string()));
        }
        other => panic!("expected a FieldFilter, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// SPL-compatible `\"` recovery
// ---------------------------------------------------------------------------

#[test]
fn spl_escaped_double_quotes_in_rex_are_accepted() {
    let npl = r#"source_type=gws_token | rex field=message "\"name\":\"app_name\"" | head 1"#;
    assert_eq!(rex_pattern(npl), r#""name":"app_name""#);
}

#[test]
fn spl_escaped_rex_recovery_stops_before_later_quoted_clauses() {
    // The compatibility scanner must use SPL's actual unescaped closing quote,
    // not the last quote in the query. Otherwise the later where value is
    // swallowed into the rex pattern.
    let npl = r#"source_type=windows_sysmon signature_id=22 | rex field=message "\"QueryName\":\"(?<qname>[^\"]+)\"" | where qname="example.com" | head 40"#;
    assert_eq!(rex_pattern(npl), r#""QueryName":"(?<qname>[^"]+)""#);
}

#[test]
fn spl_escaped_recovery_repairs_every_rex_stage_in_one_pipeline() {
    let npl = r#"source_type=limacharlie_edr event_type=network_summary | rex field=message "\"IS_OUTGOING\":(?<outg>\d+)" | rex field=message "\"FILE_PATH\":\"(?<fpath>[^\"]+)\"" | stats count by fpath, outg | sort -count"#;
    let parsed =
        parse_query(npl).unwrap_or_else(|e| panic!("multi-rex SPL query must parse: {e:?}"));
    fn collect_rex(query: &Query, patterns: &mut Vec<String>) {
        if let Query::Piped { source, command } = query {
            collect_rex(source, patterns);
            if let Command::Rex { pattern, .. } = command {
                patterns.push(pattern.clone());
            }
        }
    }
    let mut patterns = Vec::new();
    collect_rex(&parsed, &mut patterns);
    assert_eq!(
        patterns,
        vec![
            r#""IS_OUTGOING":(?<outg>\d+)"#.to_string(),
            r#""FILE_PATH":"(?<fpath>[^"]+)""#.to_string(),
        ]
    );
}

// ---------------------------------------------------------------------------
// rex follows Splunk double-layer escaping
// ---------------------------------------------------------------------------
//
// In a double-quoted SPL `rex "..."`, the string parser collapses `\\` to `\`
// first and PCRE parses what is left. So `\\d+` and `\d+` both hand `\d+` to
// the regex engine, and a literal backslash in the data needs `\\\\`.

/// ClickHouse SQL for a query on the OCSF profile.
fn rex_sql(npl: &str) -> String {
    use crate::query::clickhouse_sql_gen::ClickHouseSqlGenerator;
    use crate::query::TimeRange;
    use crate::schema::OcsfProfile;
    let q = parse_query(npl).unwrap_or_else(|e| panic!("{npl} must parse: {e:?}"));
    let tr = TimeRange {
        start: "2026-10-08T00:00:00Z".parse().unwrap(),
        end: "2026-10-08T01:00:00Z".parse().unwrap(),
    };
    ClickHouseSqlGenerator::new()
        .with_profile(std::sync::Arc::new(OcsfProfile::new()))
        .generate(&q, &tr)
        .unwrap_or_else(|e| panic!("{npl} must generate SQL: {e}"))
}

#[test]
fn rex_double_and_single_backslash_digit_class_both_reach_the_regex_as_one() {
    let doubled = rex_pattern(r#"* | rex field=message "id=(?<n>\\d+)""#);
    let single = rex_pattern(r#"* | rex field=message "id=(?<n>\d+)""#);
    assert_eq!(doubled, r"id=(?<n>\d+)");
    assert_eq!(single, r"id=(?<n>\d+)");
    let re = regex::Regex::new(&doubled).expect("valid regex");
    assert_eq!(
        re.captures("id=4625").and_then(|c| c.name("n")).map(|m| m.as_str()),
        Some("4625")
    );
    // Both spellings produce the same SQL. The SQL literal doubles the
    // backslash once, so ClickHouse's regex sees `\d+`.
    let sql_doubled = rex_sql(r#"* | rex field=message "id=(?<n>\\d+)""#);
    let sql_single = rex_sql(r#"* | rex field=message "id=(?<n>\d+)""#);
    assert_eq!(sql_doubled, sql_single);
    assert!(sql_doubled.contains(r"'id=(\\d+)'"), "{sql_doubled}");
}

#[test]
fn rex_quadruple_backslash_is_a_literal_backslash_for_domain_user() {
    let npl = r#"* | rex field=user "(?P<domain>[^\\\\]+)\\\\(?P<username>.+)""#;
    let pat = rex_pattern(npl);
    assert_eq!(pat, r"(?P<domain>[^\\]+)\\(?P<username>.+)");
    let re = regex::Regex::new(&pat).expect("parsed rex pattern must be a valid regex");
    let caps = re.captures(r"CORP\alice").expect("must match DOMAIN\\user");
    assert_eq!(caps.name("domain").map(|m| m.as_str()), Some("CORP"));
    assert_eq!(caps.name("username").map(|m| m.as_str()), Some("alice"));
    let sql = rex_sql(npl);
    assert!(sql.contains(r"'([^\\\\]+)\\\\(.+)'"), "{sql}");
}

#[test]
fn rex_unc_path_needs_four_backslashes_per_literal_backslash() {
    // Data `\\server\share`: two literal backslashes, then one.
    let npl = r#"* | rex field=file.path "\\\\\\\\(?<host>[^\\\\]+)\\\\(?<share>[^\\\\]+)""#;
    let pat = rex_pattern(npl);
    assert_eq!(pat, r"\\\\(?<host>[^\\]+)\\(?<share>[^\\]+)");
    let re = regex::Regex::new(&pat).expect("valid regex");
    let caps = re.captures(r"\\fs01\finance").expect("must match a UNC path");
    assert_eq!(caps.name("host").map(|m| m.as_str()), Some("fs01"));
    assert_eq!(caps.name("share").map(|m| m.as_str()), Some("finance"));
    let sql = rex_sql(npl);
    assert!(
        sql.contains(r"'\\\\\\\\([^\\\\]+)\\\\([^\\\\]+)'"),
        "{sql}"
    );
}

#[test]
fn rex_mode_sed_ignores_delimiter_inside_regex_char_class() {
    let npl = r#"* | rex mode=sed "s/([A-Za-z0-9+/]{20,}={0,2})/[BASE64_REDACTED]/g""#;
    let parsed = parse_query(npl).expect("sed with '/' inside [...] must parse");
    let Query::Piped {
        command:
            Command::Rex {
                pattern,
                mode:
                    crate::query::RexMode::Sed {
                        pattern: sed_pat,
                        replacement,
                    },
                ..
            },
        ..
    } = parsed
    else {
        panic!("expected RexMode::Sed");
    };
    assert_eq!(pattern, "([A-Za-z0-9+/]{20,}={0,2})");
    assert_eq!(sed_pat, "([A-Za-z0-9+/]{20,}={0,2})");
    assert_eq!(replacement, "[BASE64_REDACTED]");
    let re = regex::Regex::new(&sed_pat).expect("sed pattern must be a valid regex");
    assert_eq!(
        re.replace_all("tok=QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=", replacement.as_str()),
        "tok=[BASE64_REDACTED]"
    );
}

#[test]
fn escaped_quote_diagnostic_does_not_hijack_unrelated_syntax_errors() {
    // A trailing-backslash Windows path CONTAINS `\"` but is perfectly valid;
    // when such a query fails for an unrelated reason the error must describe
    // THAT reason, not the escape trap.
    let npl = r#"file_path="C:\Windows\System32\" | stas count"#;
    let err = parse_query(npl).expect_err("`stas` is not a command");
    assert!(
        !err.message.contains("escape"),
        "mislabelled an unrelated error as the `\\\"` trap: {}",
        err.message
    );
}

#[test]
fn valid_trailing_backslash_path_is_not_an_error_at_all() {
    assert!(parse_query(r#"file_path="C:\Windows\System32\""#).is_ok());
}

// ═════════════════════════════════════════════════════════════════════════════
// Bare emails (NAN-2271)
// ═════════════════════════════════════════════════════════════════════════════

/// An email is a first-class SIEM search term — an account, a phishing sender,
/// an OAuth grantee. Typing one bare is the obvious first move on a Workspace
/// or O365 estate, and it failed with `Unexpected token '@'` while
/// `admin.reports.audit.readonly` parsed fine, because `.` was in the bare-token
/// charset and `@` was not.
#[test]
fn a_bare_email_is_a_search_term() {
    for query in [
        "dan@nano.rs",
        "dan@nano.rs | stats count by source_type",
        "source_type=gws_login dan@nano.rs",
        "aws@nano.rs OR dan@nano.rs",
    ] {
        assert!(
            crate::query::parse_query(query).is_ok(),
            "bare email must parse: {query}"
        );
    }
}

/// The quoted form kept working the whole time — it is what an analyst falls
/// back to — and must keep working now that the bare form does too.
#[test]
fn the_quoted_form_still_parses() {
    for query in [r#""dan@nano.rs""#, r#"user="dan@nano.rs""#] {
        assert!(crate::query::parse_query(query).is_ok(), "{query}");
    }
}

/// `@` earns its place in the charset only because nothing else in the grammar
/// claims it. If a future operator does, this is where that collision surfaces.
#[test]
fn an_email_survives_into_the_parsed_term() {
    let parsed = crate::query::parse_query("dan@nano.rs").expect("parses");
    let rendered = format!("{parsed:?}");
    assert!(
        rendered.contains("dan@nano.rs"),
        "the whole address must reach the AST, not just `dan`: {rendered}"
    );
}

/// Every term type an analyst types bare (NAN-2272).
///
/// The charset accreted one character at a time without anyone asking what a
/// SIEM search actually looks like. Each of these was unsearchable without
/// quotes; IPv6 is the one a hunt agent hit in the field.
///
/// Asserts the WHOLE token survives, not merely that the query parses — that is
/// how `@` hid: `dan@nano.rs` parsed `dan` and then choked, so a laxer check
/// would have called it fine.
#[test]
fn the_bare_terms_a_siem_analyst_actually_types() {
    for (label, term) in [
        ("ipv6", "2605:d580:140c:23ec:f867:a0ba:cd2f:a493"),
        ("host:port", "10.0.0.1:443"),
        ("cidr", "10.0.0.0/8"),
        ("windows path", r"C:\Windows\System32\cmd.exe"),
        ("unc path", r"\\fileserver\share"),
        ("domain\\user", r"CORP\dlussier"),
        ("registry", r"HKLM\Software\Microsoft"),
        ("plus address", "dan+alerts@nano.rs"),
        ("email", "dan@nano.rs"),
        ("hash", "a1b2c3d4e5f60718293a4b5c6d7e8f90"),
        ("domain", "login.microsoftonline.com"),
        ("guid", "550e8400-e29b-41d4-a716-446655440000"),
    ] {
        let parsed = crate::query::parse_query(term)
            .unwrap_or_else(|e| panic!("{label} must parse bare: {term} — {e:?}"));
        let rendered = format!("{parsed:?}");
        // `Debug` escapes backslashes, so compare against the escaped form —
        // otherwise a Windows path looks like a truncation when it is intact.
        let expected = term.replace('\\', "\\\\");
        assert!(
            rendered.contains(&expected),
            "{label}: only part of the token reached the AST — {expected} not in {rendered}"
        );
    }
}

/// `/` is shared with regex literals. A LEADING slash must still be a regex,
/// which is what makes it safe to allow mid-token: `regex_filter` is registered
/// ahead of `keyword_search`.
#[test]
fn a_leading_slash_is_still_a_regex_not_a_keyword() {
    let parsed = crate::query::parse_query("user=/admin.*/").expect("regex filter parses");
    let rendered = format!("{parsed:?}");
    assert!(
        rendered.contains("Regex") || rendered.contains("regex"),
        "a leading / must remain a regex literal: {rendered}"
    );
}

/// The operators these characters could have shadowed still parse as operators.
#[test]
fn the_added_characters_did_not_swallow_an_operator() {
    for query in [
        "status=500",
        "count > 10",
        "source_type=gws_login AND user=dan",
        "NOT admin",
        "a OR b",
    ] {
        assert!(crate::query::parse_query(query).is_ok(), "{query}");
    }
}

/// The same terms, but as FIELD VALUES rather than bare keywords.
///
/// These went through a different path — `filter_value` tries the typed parsers
/// first, and each matched a prefix and *succeeded*, so `alt` never backtracked
/// to the widened string tokenizer. `src_ip=2605:d580:…` parsed the number 2605
/// and choked on the rest. This is the form an agent actually writes (NAN-2269).
#[test]
fn the_new_characters_work_as_field_values_too() {
    for (query, expected) in [
        ("src_ip=2605:d580:140c:23ec:f867:a0ba:cd2f:a493", "2605:d580:140c:23ec:f867:a0ba:cd2f:a493"),
        ("dest=10.0.0.1:443", "10.0.0.1:443"),
        ("net=10.0.0.0/8", "10.0.0.0/8"),
        ("user=dan+alerts@nano.rs", "dan+alerts@nano.rs"),
        ("sender=dan@nano.rs", "dan@nano.rs"),
        ("path=C:\\Windows\\System32", "C:\\Windows\\System32"),
        ("user=CORP\\dlussier", "CORP\\dlussier"),
        // Leading digits are the trap: the number parser grabs them.
        ("user=123+alerts@nano.rs", "123+alerts@nano.rs"),
    ] {
        let parsed = crate::query::parse_query(query)
            .unwrap_or_else(|e| panic!("{query} should parse: {e}"));
        let rendered = format!("{parsed:?}");
        // Debug-escapes backslashes, so escape the needle the same way.
        let needle = expected.replace('\\', "\\\\");
        assert!(
            rendered.contains(&needle),
            "{query}: whole value must reach the AST, got {rendered}"
        );
    }
}

/// The boundary check must not steal values the typed parsers should own.
#[test]
fn typed_values_are_still_typed() {
    for (query, expected) in [
        ("status=500", "Number(500.0)"),
        ("src_ip=192.168.1.1", "192.168.1.1"),
        ("enabled=true", "Bool(true)"),
    ] {
        let parsed = crate::query::parse_query(query)
            .unwrap_or_else(|e| panic!("{query} should parse: {e}"));
        let rendered = format!("{parsed:?}");
        assert!(rendered.contains(expected), "{query}: got {rendered}");
    }
}

/// `+` and `/` are value characters now, so the boundary check must not turn
/// eval arithmetic into a string. Asserting the AST rather than just `is_ok()`:
/// `1+2` parsing as the *string* `"1+2"` would still be Ok, and silently wrong.
#[test]
fn eval_arithmetic_is_still_arithmetic() {
    for (query, expected) in [
        (
            "* | eval total=1+2",
            "BinaryOp { left: Literal(Number(1.0)), op: Add, right: Literal(Number(2.0)) }",
        ),
        (
            "* | eval pct=bytes_in/bytes_out",
            "BinaryOp { left: Field(\"bytes_in\"), op: Div, right: Field(\"bytes_out\") }",
        ),
        // Inside a function call, where the argument list is comma-terminated.
        (
            "* | eval y=lower(1+2)",
            "BinaryOp { left: Literal(Number(1.0)), op: Add, right: Literal(Number(2.0)) }",
        ),
    ] {
        let parsed = crate::query::parse_query(query)
            .unwrap_or_else(|e| panic!("{query} should parse: {e}"));
        let rendered = format!("{parsed:?}");
        assert!(
            rendered.contains(expected),
            "{query}: expected arithmetic, got {rendered}"
        );
    }

    // Bare intervals (`eval d=5m`, `ttl=5m`) do not parse on main either — the
    // interval parser is reachable only from the commands that take a span.
    for query in ["* | timechart span=1h count", "* | head 100"] {
        assert!(crate::query::parse_query(query).is_ok(), "{query}");
    }
}

#[test]
fn quoted_unmapped_segments_parse_without_breaking_eval_concat() {
    let q1 = crate::query::parse_query(
        r#"unmapped.kubernetes.labels."app.kubernetes.io/name"=*"#,
    )
    .expect("quoted unmapped presence filter must parse");
    let dbg1 = format!("{q1:?}");
    assert!(
        dbg1.contains("unmapped.kubernetes.labels.app.kubernetes.io/name"),
        "expected unquoted dotted/slashed field name, got {dbg1}"
    );

    let q2 = crate::query::parse_query(
        r#"unmapped.kubernetes.labels."app.kubernetes.io/name"="web" | table unmapped.kubernetes.labels."app.kubernetes.io/name""#,
    )
    .expect("quoted unmapped equality + table must parse");
    let dbg2 = format!("{q2:?}");
    assert!(
        dbg2.contains("unmapped.kubernetes.labels.app.kubernetes.io/name"),
        "expected unquoted field in table too, got {dbg2}"
    );

    let q3 = crate::query::parse_query(r#"unmapped."a.b".sub="ok""#)
        .expect("quoted unmapped segment followed by dotted tail must parse");
    assert!(format!("{q3:?}").contains("unmapped.a.b.sub"));

    // Whitespace before quote (`unmapped.host . " suffix"`) MUST still parse as eval concatenation.
    let q_concat = crate::query::parse_query(r#"* | eval out = unmapped.host . " suffix""#)
        .expect("eval string concat after unmapped field must still parse");
    let dbg_c = format!("{q_concat:?}");
    assert!(
        dbg_c.contains("Concat") && dbg_c.contains("unmapped.host"),
        "expected Concat with unmapped.host, got {dbg_c}"
    );
}

#[test]
fn glued_string_concat_after_unmapped_preserves_concat_and_quoted_paths() {
    use crate::query::{BinaryOperator, EvalExpression};

    // Fable P2 #7: glued concat `unmapped.vendor.":".unmapped.product` MUST parse as
    // Concat(Concat(Field("unmapped.vendor"), Literal(":")), Field("unmapped.product")),
    // NOT a single field `unmapped.vendor.:.unmapped.product`!
    let q_concat = crate::query::parse_query(r#"* | eval key = unmapped.vendor.":".unmapped.product"#)
        .expect("glued concat after unmapped.* must parse");
    match q_concat {
        Query::Piped {
            command: Command::Eval { assignments },
            ..
        } => {
            assert_eq!(assignments.len(), 1);
            assert_eq!(assignments[0].field, "key");
            match &assignments[0].expression {
                EvalExpression::BinaryOp {
                    left,
                    op: BinaryOperator::Concat,
                    right,
                } => {
                    assert_eq!(
                        right.as_ref(),
                        &EvalExpression::Field("unmapped.product".to_string())
                    );
                    match left.as_ref() {
                        EvalExpression::BinaryOp {
                            left: ll,
                            op: BinaryOperator::Concat,
                            right: lr,
                        } => {
                            assert_eq!(
                                ll.as_ref(),
                                &EvalExpression::Field("unmapped.vendor".to_string())
                            );
                            assert_eq!(
                                lr.as_ref(),
                                &EvalExpression::Literal(Value::String(":".to_string()))
                            );
                        }
                        other => panic!("expected nested Concat, got {other:?}"),
                    }
                }
                other => panic!("expected Concat expression, got {other:?}"),
            }
        }
        other => panic!("expected Eval command, got {other:?}"),
    }

    // Also verify chained glued literal concat `unmapped.vendor."x"."y"`.
    let q_chained = crate::query::parse_query(r#"* | eval k = unmapped.vendor."x"."y""#)
        .expect("chained glued concat must parse");
    let dbg_chained = format!("{q_chained:?}");
    assert!(
        dbg_chained.contains("Concat")
            && dbg_chained.contains(r#"Field("unmapped.vendor")"#)
            && dbg_chained.contains(r#"String("x")"#)
            && dbg_chained.contains(r#"String("y")"#),
        "expected chained Concat AST, got {dbg_chained}"
    );

    // Leaf quoted path segments MUST continue to parse as single field names!
    for (npl, expected_field) in [
        (r#"unmapped."foo.bar"="baz""#, "unmapped.foo.bar"),
        (r#"unmapped.vendor."a/b"=1"#, "unmapped.vendor.a/b"),
        (r#"unmapped."a:b"=1"#, "unmapped.a:b"),
    ] {
        match crate::query::parse_query(npl).unwrap_or_else(|e| panic!("{npl} must parse: {e:?}")) {
            Query::Search(SearchExpr::FieldFilter { field, .. }) => {
                assert_eq!(field, expected_field, "query: {npl}");
            }
            other => panic!("{npl}: expected FieldFilter, got {other:?}"),
        }
    }
}

#[test]
fn rc3_ws2_lexer_trailing_backslash_unc_single_quote_regex_flags_and_stats_count_by_count() {
    use crate::query::ast::Comparator;
    use crate::query::parser::split_time_modifiers;

    // 1. Trailing-backslash Windows paths followed by time modifiers or pipes.
    let (cleaned, outer_mods, sub_mods) =
        split_time_modifiers(r#"file.path="C:\Windows\System32\" earliest=-7d"#);
    assert_eq!(cleaned.trim(), r#"file.path="C:\Windows\System32\""#);
    assert_eq!(outer_mods, vec!["earliest=-7d"]);
    assert!(sub_mods.is_empty());

    match crate::query::parse_query(r#"file.path="C:\Windows\System32\" earliest=-7d"#).unwrap() {
        Query::Search(SearchExpr::FieldFilter {
            field,
            value: Value::String(v),
            ..
        }) => {
            assert_eq!(field, "file.path");
            assert_eq!(v, r"C:\Windows\System32\");
        }
        other => panic!("expected single FieldFilter after stripping earliest=-7d, got {other:?}"),
    }

    match crate::query::parse_query(r#"file.path="C:\Windows\System32\" | stats count"#).unwrap() {
        Query::Piped { source, command } => {
            assert!(matches!(command, Command::Stats { .. }));
            match *source {
                Query::Search(SearchExpr::FieldFilter {
                    field,
                    value: Value::String(v),
                    ..
                }) => {
                    assert_eq!(field, "file.path");
                    assert_eq!(v, r"C:\Windows\System32\");
                }
                other => panic!("expected FieldFilter before pipe, got {other:?}"),
            }
        }
        other => panic!("expected Piped, got {other:?}"),
    }

    // Trailing backslash inside subsearch does not break subsearch_depths or outer modifier.
    let (_, outer_sub, inner_sub) = split_time_modifiers(
        r#"src_ip IN [search file.path="C:\Windows\System32\" earliest=-1h | table src_ip] earliest=-7d"#,
    );
    assert_eq!(outer_sub, vec!["earliest=-7d"]);
    assert_eq!(inner_sub, vec!["earliest=-1h"]);

    // 2. Single-quoted strings preserve raw Windows/UNC paths verbatim while round-tripping
    //    backslash-doubled literals emitted by web `nplLiteral` and SOAR `soar/flow/search.rs`.
    match crate::query::parse_query(r#"file.path='C:\Windows\System32\cmd.exe'"#).unwrap() {
        Query::Search(SearchExpr::FieldFilter {
            value: Value::String(v),
            ..
        }) => assert_eq!(v, r"C:\Windows\System32\cmd.exe"),
        other => panic!("expected single-quoted raw Windows path preserved, got {other:?}"),
    }
    match crate::query::parse_query(r#"file.path='\\fileserver\share\payload.dll'"#).unwrap() {
        Query::Search(SearchExpr::FieldFilter {
            value: Value::String(v),
            ..
        }) => assert_eq!(v, r"\\fileserver\share\payload.dll"),
        other => panic!("expected single-quoted raw UNC path preserved, got {other:?}"),
    }
    match crate::query::parse_query(r#"command_line='"C:\\Program Files\\a.exe" -k'"#).unwrap() {
        Query::Search(SearchExpr::FieldFilter {
            value: Value::String(v),
            ..
        }) => assert_eq!(v, r#""C:\Program Files\a.exe" -k"#),
        other => panic!("expected web/SOAR single-quoted doubled literal to round-trip, got {other:?}"),
    }
    match crate::query::parse_query(r#"cmd_line=~'C:\\Windows\\System32'"#).unwrap() {
        Query::Search(SearchExpr::FieldFilter {
            op: Comparator::Regex,
            value: Value::Regex(pat),
            ..
        }) => assert_eq!(pat, r"C:\\Windows\\System32"),
        other => panic!("expected single-quoted regex RHS to stay verbatim, got {other:?}"),
    }

    // 3. Raw UNC path in double quotes preserves `\\server\share\payload.dll`, while
    //    4-slash NAN-1157 UNC path still collapses to `\\server\share`.
    match crate::query::parse_query(r#"file.path="\\fileserver\share\payload.dll""#).unwrap() {
        Query::Search(SearchExpr::FieldFilter {
            value: Value::String(v),
            ..
        }) => assert_eq!(v, r"\\fileserver\share\payload.dll"),
        other => panic!("expected raw UNC path preserved, got {other:?}"),
    }
    match crate::query::parse_query(r#"file.path="\\\\fileserver\share""#).unwrap() {
        Query::Search(SearchExpr::FieldFilter {
            value: Value::String(v),
            ..
        }) => assert_eq!(v, r"\\fileserver\share"),
        other => panic!("expected 4-slash UNC path collapsed, got {other:?}"),
    }

    // 4. Regex RHS (`=~`, `!~`, `| regex`) preserves `\\` verbatim for the regex engine.
    match crate::query::parse_query(r#"cmd_line=~"C:\\Windows\\System32""#).unwrap() {
        Query::Search(SearchExpr::FieldFilter {
            op: Comparator::Regex,
            value: Value::Regex(pat),
            ..
        }) => assert_eq!(pat, r"C:\\Windows\\System32"),
        other => panic!("expected raw regex RHS, got {other:?}"),
    }
    match crate::query::parse_query(r#"* | regex cmd_line="C:\\Windows\\System32""#).unwrap() {
        Query::Piped { command, .. } => match command {
            Command::Where {
                condition:
                    SearchExpr::FieldFilter {
                        op: Comparator::Regex,
                        value: Value::Regex(pattern),
                        ..
                    },
            } => assert_eq!(pattern, r"C:\\Windows\\System32"),
            other => panic!("expected Command::Where regex filter, got {other:?}"),
        },
        other => panic!("expected Piped, got {other:?}"),
    }

    // 5. `/pat/m`, `/pat/s`, `/pat/ims` regex flags preserved as inline flags.
    for (npl, expected_pat) in [
        ("message=/^err/m", "(?m)^err"),
        ("message=/a.*b/s", "(?s)a.*b"),
        ("message=/^a.*b$/ims", "(?ims)^a.*b$"),
    ] {
        match crate::query::parse_query(npl).unwrap() {
            Query::Search(SearchExpr::FieldFilter {
                value: Value::Regex(pat),
                ..
            }) => assert_eq!(pat, expected_pat, "query: {npl}"),
            other => panic!("{npl}: expected regex FieldFilter, got {other:?}"),
        }
    }

    // 6. Empirical RC-10: `stats count by count` disambiguates aggregate alias to `count()`.
    match crate::query::parse_query("* | stats count by count").unwrap() {
        Query::Piped { command, .. } => match command {
            Command::Stats {
                aggregations,
                group_by,
            } => {
                assert_eq!(group_by.as_deref(), Some(&["count".to_string()][..]));
                assert_eq!(aggregations[0].output_alias(), "count()");
            }
            other => panic!("expected Command::Stats, got {other:?}"),
        },
        other => panic!("expected Piped, got {other:?}"),
    }

    // 7. Fable R2 P1-1 regression: single-quoted `| rex` extract & sed patterns carrying BOTH
    //    `"` and `\` round-trip bit-for-bit through `pretty_print` -> `parse_query` (critical for
    //    `enforce_source_scope` and detection rule timestamp injection!).
    use crate::query::pretty_print::PrettyPrint;
    for q in [
        r#"* | rex field=message '"name":"(?<v>\w+)"'"#,
        r#"* | rex mode=sed 's/"\d+"/X/'"#,
        r#"* | rex field=message "(?<v>\\w+)""#,
    ] {
        let ast1 = crate::query::parse_query(q).unwrap();
        let printed = ast1.pretty_print();
        let ast2 = crate::query::parse_query(&printed)
            .unwrap_or_else(|e| panic!("re-parse failed for `{printed}`: {e}"));
        assert_eq!(ast1, ast2, "rex pretty_print round-trip drifted: in=`{q}` printed=`{printed}`");
    }
}

#[test]
fn nan6244_double_quoted_lhs_field_names_parse_identically_to_unquoted() {
    use crate::query::ast::Comparator;
    use crate::query::clickhouse_sql_gen::ClickHouseSqlGenerator;
    use crate::query::pretty_print::PrettyPrint;
    use crate::query::validation::validate_query_fields_with_profile;
    use crate::query::TimeRange;
    use crate::schema::OcsfProfile;

    // Production failure repro + every supported search comparison/membership/regex operator.
    for (quoted, unquoted) in [
        (
            r#"source_type=gcp_audit "actor.user.email_addr"="alice@example.com""#,
            r#"source_type=gcp_audit actor.user.email_addr="alice@example.com""#,
        ),
        (
            r#"class_uid=6003 source_type=gcp_audit "actor.user.name" = "managed-provisioner@nano-rs.iam.gserviceaccount.com" | stats count dc("api.operation") by "actor.user.name""#,
            r#"class_uid=6003 source_type=gcp_audit actor.user.name = "managed-provisioner@nano-rs.iam.gserviceaccount.com" | stats count dc(api.operation) by actor.user.name"#,
        ),
        (
            r#""src_endpoint.ip" IN ("1.2.3.4", "5.6.7.8")"#,
            r#"src_endpoint.ip IN ("1.2.3.4", "5.6.7.8")"#,
        ),
        (
            r#""src_endpoint.ip" NOT IN ("1.2.3.4", "5.6.7.8")"#,
            r#"src_endpoint.ip NOT IN ("1.2.3.4", "5.6.7.8")"#,
        ),
        (
            r#""src_endpoint.ip" IN CIDR("10.0.0.0/8")"#,
            r#"src_endpoint.ip IN CIDR("10.0.0.0/8")"#,
        ),
        (
            r#""actor.user.email_addr" IN [search source_type=gcp_audit | table actor.user.email_addr]"#,
            r#"actor.user.email_addr IN [search source_type=gcp_audit | table actor.user.email_addr]"#,
        ),
        (
            r#""api.operation" CONTAINS "Create""#,
            r#"api.operation CONTAINS "Create""#,
        ),
        (
            r#""api.operation" NOT CONTAINS "Delete""#,
            r#"api.operation NOT CONTAINS "Delete""#,
        ),
        (
            r#""api.operation" STARTSWITH "Create""#,
            r#"api.operation STARTSWITH "Create""#,
        ),
        (
            r#""api.operation" ENDSWITH "Key""#,
            r#"api.operation ENDSWITH "Key""#,
        ),
        (
            r#""api.operation" LIKE "Create%""#,
            r#"api.operation LIKE "Create%""#,
        ),
        (
            r#""actor.user.name"!="unknown""#,
            r#"actor.user.name!="unknown""#,
        ),
        (
            r#""actor.user.name"<>"unknown""#,
            r#"actor.user.name!="unknown""#,
        ),
        (
            r#""actor.user.name" <> /admin|root/ | stats count"#,
            r#"actor.user.name != /admin|root/ | stats count"#,
        ),
        (
            r#""actor.user.name" =~ "^admin""#,
            r#"actor.user.name =~ "^admin""#,
        ),
        (
            r#""actor.user.name" !~ "^admin""#,
            r#"actor.user.name !~ "^admin""#,
        ),
        (
            r#""actor.user.name"=/admin.*/"#,
            r#"actor.user.name=/admin.*/"#,
        ),
        (
            r#""status_id" >= 2"#,
            r#"status_id >= 2"#,
        ),
        (
            r#""status_id" <= 2"#,
            r#"status_id <= 2"#,
        ),
        (
            r#""status_id" > 1"#,
            r#"status_id > 1"#,
        ),
        (
            r#""status_id" < 3"#,
            r#"status_id < 3"#,
        ),
        (
            r#"NOT "actor.user.email_addr"="bob@example.com""#,
            r#"NOT actor.user.email_addr="bob@example.com""#,
        ),
        (
            r#"("actor.user.email_addr"="a@x.com" OR "actor.user.name"="alice")"#,
            r#"(actor.user.email_addr="a@x.com" OR actor.user.name="alice")"#,
        ),
        (
            r#"* | search "actor.user.email_addr"="alice@example.com""#,
            r#"* | search actor.user.email_addr="alice@example.com""#,
        ),
        (
            r#"* | fields "actor.user.email_addr", "api.operation""#,
            r#"* | fields actor.user.email_addr, api.operation"#,
        ),
        (
            r#"* | fields - "actor.user.email_addr""#,
            r#"* | fields - actor.user.email_addr"#,
        ),
        (
            r#"* | fields "unmapped.User Agent", "unmapped.aws:SourceIp""#,
            r#"* | fields "unmapped.User Agent", "unmapped.aws:SourceIp""#,
        ),
        (
            r#"* | where "actor.user.email_addr" CONTAINS "alice""#,
            r#"* | where actor.user.email_addr CONTAINS "alice""#,
        ),
        (
            r#"* | where "status_id" > 1"#,
            r#"* | where status_id > 1"#,
        ),
        (
            r#"* | where "actor.user.email_addr" IN ("a", "b")"#,
            r#"* | where actor.user.email_addr IN ("a", "b")"#,
        ),
        (
            r#"* | where "actor.user.email_addr" =~ "^alice""#,
            r#"* | where actor.user.email_addr =~ "^alice""#,
        ),
    ] {
        let ast_quoted = parse_query(quoted)
            .unwrap_or_else(|e| panic!("quoted query must parse: `{quoted}` -> {e}"));
        let ast_unquoted = parse_query(unquoted)
            .unwrap_or_else(|e| panic!("unquoted query must parse: `{unquoted}` -> {e}"));
        assert_eq!(
            ast_quoted, ast_unquoted,
            "quoted LHS `{quoted}` must parse identically to `{unquoted}`"
        );
        // Pretty-print -> re-parse round trip must preserve exact AST.
        let printed = ast_quoted.pretty_print();
        let reparsed = parse_query(&printed)
            .unwrap_or_else(|e| panic!("pretty-printed `{printed}` must re-parse: {e}"));
        assert_eq!(ast_quoted, reparsed, "round-trip drifted for `{quoted}`");
    }

    // Vendor dotted label paths under `unmapped.` parse, validate under OCSF, generate
    // ClickHouse SQL cleanly, and round-trip through pretty_print.
    let ocsf = std::sync::Arc::new(OcsfProfile::new());
    let sql_gen = ClickHouseSqlGenerator::new().with_profile(ocsf.clone());
    let tr = TimeRange {
        start: "2026-10-08T00:00:00Z".parse().unwrap(),
        end: "2026-10-08T01:00:00Z".parse().unwrap(),
    };
    for (q, expected_field, expected_val) in [
        (
            r#""unmapped.labels.k8s-pod/app"="web""#,
            "unmapped.labels.k8s-pod/app",
            "web",
        ),
        (
            r#""actor.user.email_addr"="alice@example.com""#,
            "actor.user.email_addr",
            "alice@example.com",
        ),
    ] {
        let ast = parse_query(q).unwrap();
        assert_eq!(
            ast,
            Query::Search(SearchExpr::FieldFilter {
                field: expected_field.to_string(),
                op: Comparator::Eq,
                value: Value::String(expected_val.to_string()),
            })
        );
        assert_eq!(parse_query(&ast.pretty_print()).unwrap(), ast);
        let errs = validate_query_fields_with_profile(&ast, Some(ocsf.as_ref()));
        assert!(errs.is_empty(), "validation errors for `{q}`: {errs:?}");
        let sql = sql_gen
            .generate(&ast, &tr)
            .unwrap_or_else(|e| panic!("SQL generation failed for `{q}`: {e}"));
        assert!(
            sql.contains(&expected_val.to_lowercase()),
            "SQL missing value for `{q}`: {sql}"
        );
    }

    // RFC 6901 `~0`/`~1` escaped field names print bare so `* | search "a~1b"="web"` round-trips
    // as a `FieldFilter` (never flipping to `LiteralComparison` via `| where "a~1b"="web"`).
    let esc_ast = parse_query(r#"* | search "a~1b"="web""#).unwrap();
    let esc_printed = esc_ast.pretty_print();
    assert_eq!(esc_printed, r#"* | where a~1b="web""#);
    assert_eq!(parse_query(&esc_printed).unwrap(), esc_ast);

    // Parenthesized search expressions with `<> /.../` regex literals (including `)` inside the
    // regex, proving `parse_paren_search_expr` tracks `in_regex` after `<>`).
    assert!(
        parse_query(r#"* | transaction actor.user.name startswith=("actor.user.name"<>/admin|root/)"#)
            .is_ok()
    );
    assert!(
        parse_query(r#"* | transaction actor.user.name startswith=("actor.user.name"<>/a\)b/)"#)
            .is_ok()
    );

    // Standalone quoted free-text searches MUST remain Keyword searches.
    assert_eq!(
        parse_query(r#""actor.user.email_addr""#).unwrap(),
        Query::Search(SearchExpr::Keyword("actor.user.email_addr".to_string()))
    );
    assert_eq!(
        parse_query(r#""failed login""#).unwrap(),
        Query::Search(SearchExpr::Keyword("failed login".to_string()))
    );
    assert_eq!(
        parse_query(r#""error connecting" AND source_type=gcp_audit"#).unwrap(),
        Query::Search(SearchExpr::And(
            Box::new(SearchExpr::Keyword("error connecting".to_string())),
            Box::new(SearchExpr::FieldFilter {
                field: "source_type".to_string(),
                op: Comparator::Eq,
                value: Value::String("gcp_audit".to_string()),
            }),
        ))
    );
    assert_eq!(
        parse_query(r#""actor.user.email_addr" NOT "bob""#).unwrap(),
        Query::Search(SearchExpr::And(
            Box::new(SearchExpr::Keyword("actor.user.email_addr".to_string())),
            Box::new(SearchExpr::Not(Box::new(SearchExpr::Keyword(
                "bob".to_string()
            )))),
        ))
    );

    // Non-field quoted strings (spaces, `-`/`/` outside `unmapped.`/`ext.`, parameter expansion,
    // empty, single-quoted LHS, digits) MUST NOT silently turn into FieldFilter AND must preserve
    // `LiteralComparison` across `pretty_print` -> `parse_query` round-trips.
    for lit_query in [
        r#""has spaces"="foo""#,
        r#""$user"="*""#,
        r#"""="foo""#,
        r#""123"="456""#,
        r#""alice@example.com"="alice@example.com""#,
        r#""app.us-east-1"="app.us-east-1""#,
        r#""labels.k8s-pod/app"="web""#,
        r#""unmapped..foo"="v""#,
        r#""unmapped.   "="v""#,
        r#"'actor.user.email_addr'="alice@example.com""#,
        r#"'actor.user.email_addr'="actor.user.email_addr""#,
        r#"'unmapped.foo'="bar""#,
    ] {
        let parsed = parse_query(lit_query).unwrap();
        assert!(
            matches!(parsed, Query::Search(SearchExpr::LiteralComparison { .. })),
            "non-field quoted LHS `{lit_query}` must stay LiteralComparison, got {parsed:?}"
        );
        let printed = parsed.pretty_print();
        let reparsed = parse_query(&printed)
            .unwrap_or_else(|e| panic!("pretty-printed `{printed}` must re-parse: {e}"));
        assert_eq!(
            parsed, reparsed,
            "LiteralComparison round-trip drifted for `{lit_query}` -> `{printed}`"
        );
    }
    for invalid_field_query in [
        r#""has spaces"=123"#,
        r#""has spaces" IN ("a", "b")"#,
        r#""has spaces" =~ "foo""#,
    ] {
        assert!(
            parse_query(invalid_field_query).is_err(),
            "invalid quoted LHS `{invalid_field_query}` must not parse as a field filter"
        );
    }
    // `"has spaces" CONTAINS "foo"` falls back to three implicit-AND keywords, NEVER a FieldFilter.
    assert_eq!(
        parse_query(r#""has spaces" CONTAINS "foo""#).unwrap(),
        Query::Search(SearchExpr::And(
            Box::new(SearchExpr::And(
                Box::new(SearchExpr::Keyword("has spaces".to_string())),
                Box::new(SearchExpr::Keyword("CONTAINS".to_string())),
            )),
            Box::new(SearchExpr::Keyword("foo".to_string())),
        ))
    );

    // `| where "a" = "b"`, `| where "status" = "status"`, and `| where 'unmapped.foo'="bar"` keep
    // string-literal comparison semantics (and round-trip cleanly), while quoted derived names in
    // `where` (`| eval "p95 latency"=1 | where "p95 latency" > 1`) still work.
    for where_lit in [
        r#"* | where "a" = "b""#,
        r#"* | where "status" = "status""#,
        r#"* | where 'unmapped.foo'="bar""#,
        r#"* | where 'unmapped.foo\bar'="x""#,
        r#"* | where "unmapped..foo"="x""#,
        r#"* | where "unmapped.foo;DROP"="x""#,
    ] {
        let parsed = parse_query(where_lit).unwrap();
        match &parsed {
            Query::Piped {
                command: Command::Where { condition },
                ..
            } => {
                assert!(
                    matches!(condition, SearchExpr::LiteralComparison { .. }),
                    "`{where_lit}` must stay LiteralComparison, got {condition:?}"
                );
            }
            other => panic!("expected Piped Where for `{where_lit}`, got {other:?}"),
        }
        let printed = parsed.pretty_print();
        let reparsed = parse_query(&printed).unwrap();
        assert_eq!(parsed, reparsed, "where round-trip drifted for `{where_lit}` -> `{printed}`");
    }
    // NAN-2006: `Command::Fields` pretty-prints hostile quoted names as quoted literals so
    // `pretty_print` -> `parse_query` never breaks out into an injected `| append` stage.
    let hostile_fields = parse_query(r#"source_type=nginx | fields "x | append [ source_type=audit ]""#).unwrap();
    let hostile_printed = hostile_fields.pretty_print();
    assert_eq!(
        parse_query(&hostile_printed).unwrap(),
        hostile_fields,
        "hostile `| fields` must round-trip without breakout: {hostile_printed}"
    );
    assert!(parse_query(r#"* | eval "p95 latency"=1 | where "p95 latency" > 1"#).is_ok());
}
