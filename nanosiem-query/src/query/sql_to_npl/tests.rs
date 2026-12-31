// SPDX-License-Identifier: AGPL-3.0-or-later

use chrono::{TimeZone, Utc};

use super::*;
use crate::query::Dataset;
use crate::schema::{profile_for_id, SchemaId};

const W: &str = "timestamp >= {earliest:DateTime64(6, 'UTC')} AND timestamp <= {latest:DateTime64(6, 'UTC')}";

fn udm() -> ConvertContext {
    ConvertContext::new(profile_for_id(SchemaId::Udm))
}

fn ocsf() -> ConvertContext {
    ConvertContext::new(profile_for_id(SchemaId::Ocsf))
}

fn conv(sql: &str, ctx: &ConvertContext) -> SqlToNpl {
    convert_sql_to_npl(sql, ctx)
}

fn exact(sql: &str, ctx: &ConvertContext) -> String {
    let r = conv(sql, ctx);
    assert!(r.unsupported.is_none(), "{sql}: unsupported {:?}", r.unsupported);
    assert!(r.exact, "{sql} → {:?}: {:#?}", r.npl, r.differences);
    r.npl.expect("npl")
}

// (Enterprise `hunts::playbook` placeholder parity test lives in
// `nanosiem-hunts/src/sql_to_npl_compat_tests.rs`.)

#[test]
fn the_window_becomes_the_time_range_not_a_term() {
    let r = conv(&format!("SELECT * FROM logs WHERE {W} AND dest_port = 443"), &udm());
    assert_eq!(r.npl.as_deref(), Some("dest_port=443"));
    assert_eq!(r.earliest, Some(TimeBound::WindowStart));
    assert_eq!(r.latest, Some(TimeBound::WindowEnd));
    assert!(r.exact, "{:?}", r.differences);
}

#[test]
fn literal_time_bounds_are_returned_as_instants() {
    let r = conv(
        "SELECT * FROM logs WHERE timestamp >= '2026-11-01 00:00:00' AND timestamp < toDateTime64('2026-11-02T00:00:00Z', 6) AND dest_port = 22",
        &udm(),
    );
    assert_eq!(r.earliest, Some(TimeBound::At(Utc.with_ymd_and_hms(2026, 11, 1, 0, 0, 0).unwrap())));
    assert_eq!(r.latest, Some(TimeBound::At(Utc.with_ymd_and_hms(2026, 11, 2, 0, 0, 0).unwrap())));
    let (a, b) = (Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(), Utc.with_ymd_and_hms(2026, 1, 2, 0, 0, 0).unwrap());
    assert_eq!(resolve_bound(Some(&TimeBound::WindowStart), Some(a), Some(b)), Some(a));
    assert_eq!(resolve_bound(Some(&TimeBound::WindowEnd), Some(a), Some(b)), Some(b));
}

#[test]
fn the_lane_example_converts_exactly_on_both_profiles() {
    let sql = format!(
        "SELECT `device.hostname` AS host, count() AS n FROM ocsf_logs WHERE {W} AND lower(`actor.process.name`) = 'powershell.exe' GROUP BY host ORDER BY n DESC"
    );
    assert_eq!(
        exact(&sql, &ocsf()),
        "actor.process.name=\"powershell.exe\" | stats count() as n by device.hostname | sort -n"
    );
    let sql = format!(
        "SELECT src_host AS host, count() AS n FROM logs WHERE {W} AND lower(process_name) = 'powershell.exe' GROUP BY host ORDER BY n DESC"
    );
    assert_eq!(exact(&sql, &udm()), "process_name=\"powershell.exe\" | stats count() as n by src_host | sort -n");
}

#[test]
fn case_sensitive_sql_equality_is_reported_as_broader() {
    let r = conv(&format!("SELECT * FROM logs WHERE {W} AND process_name = 'PowerShell.exe'"), &udm());
    assert_eq!(r.npl.as_deref(), Some("process_name=\"PowerShell.exe\""));
    assert!(!r.exact);
    assert!(r.differences.iter().all(|d| d.kind == DifferenceKind::Broader), "{:?}", r.differences);
}

#[test]
fn values_without_letters_compare_exactly() {
    exact(&format!("SELECT * FROM logs WHERE {W} AND src_ip = '10.0.0.5' AND dest_port IN (445, 139)"), &udm());
    exact(&format!("SELECT * FROM logs WHERE {W} AND user != ''"), &udm());
}

#[test]
fn ilike_and_lower_like_become_case_insensitive_substring_forms() {
    assert_eq!(
        exact(&format!("SELECT * FROM logs WHERE {W} AND command_line ILIKE '%-EncodedCommand%'"), &udm()),
        "command_line CONTAINS \"-EncodedCommand\""
    );
    assert_eq!(
        exact(&format!("SELECT * FROM logs WHERE {W} AND lower(command_line) LIKE '%vssadmin delete shadows%'"), &udm()),
        "command_line CONTAINS \"vssadmin delete shadows\""
    );
    assert_eq!(
        exact(&format!("SELECT * FROM logs WHERE {W} AND process_name ILIKE 'power%'"), &udm()),
        "process_name STARTSWITH \"power\""
    );
}

#[test]
fn boolean_structure_survives() {
    exact(
        &format!(
            "SELECT * FROM logs WHERE {W} AND (lower(user) = 'admin' OR lower(user) = 'root') AND NOT (dest_port = 22)"
        ),
        &udm(),
    );
}

#[test]
fn null_checks_go_to_a_where_clause() {
    let npl = exact(&format!("SELECT * FROM logs WHERE {W} AND user IS NULL AND dest_port = 3389"), &udm());
    assert_eq!(npl, "dest_port=3389 | where isnull(user)");
}

#[test]
fn aggregates_group_by_having_order_and_limit() {
    let npl = exact(
        &format!(
            "SELECT src_ip, count() AS n, sum(bytes_out) AS out FROM logs WHERE {W} AND dest_port = 443 \
             GROUP BY src_ip HAVING n > 10 ORDER BY out DESC LIMIT 20"
        ),
        &udm(),
    );
    assert_eq!(
        npl,
        "dest_port=443 | stats count() as n, sum(bytes_out) as out by src_ip | where n>10 | sort -out | head 20"
    );
}

#[test]
fn a_projected_column_list_becomes_table() {
    let npl = exact(&format!("SELECT timestamp, src_host, command_line FROM logs WHERE {W} AND dest_port = 4444 LIMIT 50"), &udm());
    assert_eq!(npl, "dest_port=4444 | head 50 | table timestamp, src_host, command_line");
}

#[test]
fn uniq_exact_reports_the_empty_value_difference() {
    let r = conv(&format!("SELECT src_host, uniqExact(user) AS users FROM logs WHERE {W} GROUP BY src_host"), &udm());
    assert_eq!(r.npl.as_deref(), Some("* | stats dc(user) as users by src_host"));
    assert!(!r.exact);
    assert!(r.differences.iter().any(|d| d.detail.contains("empty")), "{:?}", r.differences);
}

/// NAN-5657: an approximate distinct count converts to estdc, never to the
/// exact dc, and is never reported exact.
#[test]
fn approximate_distinct_counts_convert_to_estdc() {
    for func in ["uniq", "uniqCombined64", "uniqHLL12"] {
        let r = conv(&format!("SELECT src_host, {func}(user) AS users FROM logs WHERE {W} GROUP BY src_host"), &udm());
        assert_eq!(r.npl.as_deref(), Some("* | stats estdc(user) as users by src_host"), "{func}");
        assert!(!r.exact, "{func}: empty values differ");
        assert!(r.differences.iter().any(|d| d.detail.contains("estdc() skips")), "{func}: {:?}", r.differences);
    }
}

#[test]
fn out_of_subset_queries_are_refused_with_a_reason_never_guessed() {
    for (sql, why) in [
        (format!("WITH x AS (SELECT 1) SELECT * FROM logs WHERE {W}"), "WITH"),
        (format!("SELECT * FROM logs l JOIN logs r ON l.id = r.id WHERE {W}"), "JOIN"),
        (format!("SELECT * FROM logs WHERE {W} AND id IN (SELECT id FROM logs WHERE {W} AND dest_port = 1 LIMIT 5)"), "subquery"),
        (format!("SELECT * FROM logs WHERE {W} AND id IN (SELECT matched_log_id FROM signals WHERE {W} GROUP BY matched_log_id HAVING count() > 1)"), "correlates events with signals"),
        (format!("SELECT * FROM system.users WHERE {W}"), "table"),
        (format!("SELECT src_host, count() OVER () FROM logs WHERE {W}"), "window function"),
        (format!("SELECT * FROM logs WHERE {W} AND bitAnd(dest_port, 1) = 1"), "comparison"),
        (format!("SELECT DISTINCT src_host FROM logs WHERE {W}"), "DISTINCT"),
        (format!("SELECT * FROM logs WHERE {W} LIMIT 10 OFFSET 5"), "OFFSET"),
        (format!("SELECT * FROM (SELECT * FROM logs WHERE {W}) WHERE dest_port = 1"), "subquery in FROM"),
        (format!("SELECT arrayJoin(splitByChar(',', user)) AS u, count() FROM logs WHERE {W} GROUP BY u"), "no nPL eval form"),
        ("SELECT * FROM logs WHERE timestamp > now() - INTERVAL 1 DAY".to_string(), "time bound"),
        (format!("SELECT * FROM logs WHERE {W} AND id IN {{ids:Array(UUID)}}"), "parameter"),
    ] {
        let r = conv(&sql, &udm());
        let u = r.unsupported.unwrap_or_else(|| panic!("{sql} converted to {:?}", r.npl));
        assert!(u.reason.contains(why), "{sql}: {}", u.reason);
        assert!(r.npl.is_none() && !r.exact);
    }
}

#[test]
fn unsupported_reasons_carry_a_span_where_the_parser_kept_one() {
    let sql = format!("SELECT * FROM logs WHERE {W} AND bitAnd(dest_port, 1) = 1");
    let u = conv(&sql, &udm()).unsupported.expect("unsupported");
    let span = u.span.expect("span");
    assert_eq!(span.start_line, 1);
    // The placeholders were swapped for same-length identifiers, so columns
    // point into the ORIGINAL text.
    let col = span.start_column as usize - 1;
    assert!(sql[col..].starts_with("bitAnd"), "{}", &sql[col..]);
}

#[test]
fn the_distributed_twin_and_qualified_names_read_as_the_events_table() {
    exact(&format!("SELECT * FROM default.logs_distributed WHERE {W} AND dest_port = 53"), &udm());
    exact(&format!("SELECT * FROM {{events}} WHERE {W} AND dest_port = 53"), &udm());
    exact(&format!("SELECT * FROM logs AS l WHERE {W} AND l.dest_port = 53"), &udm());
}

#[test]
fn the_wrong_profile_table_is_refused() {
    let r = conv(&format!("SELECT * FROM logs WHERE {W}"), &ocsf());
    assert!(r.unsupported.expect("refused").reason.contains("ocsf_logs"));
}

#[test]
fn compare_flags_a_wrong_npl() {
    let sql = format!("SELECT * FROM logs WHERE {W} AND dest_port = 443");
    let diffs = compare_npl_with_sql(&sql, "dest_port=80", &udm()).unwrap();
    assert!(diffs.iter().any(|d| d.kind == DifferenceKind::Different), "{diffs:?}");
    assert!(compare_npl_with_sql(&sql, "dest_port=443", &udm()).unwrap().is_empty());
}

#[test]
fn string_values_with_quotes_and_backslashes_round_trip() {
    exact(&format!(r"SELECT * FROM logs WHERE {W} AND lower(file_path) = 'c:\\windows\\temp\\x.exe'"), &udm());
    exact(&format!("SELECT * FROM logs WHERE {W} AND lower(command_line) LIKE '%\"-enc\"%'"), &udm());
}

#[test]
fn the_runner_row_cap_wrapper_reads_through() {
    // `limit_wrapped`, as the Agent Lane query audit records it.
    let inner = format!("SELECT src_ip, count() AS n FROM logs WHERE {W} GROUP BY src_ip ORDER BY n DESC");
    let npl = exact(&format!("SELECT * FROM ({inner}) LIMIT 51"), &udm());
    assert_eq!(npl, "* | stats count() as n by src_ip | sort -n | head 51");
    let npl = exact(&format!("SELECT * FROM ({inner} LIMIT 10) LIMIT 51"), &udm());
    assert!(npl.ends_with("| head 10"), "{npl}");
}

/// The hunts mock (`nanosiem-web/dev/hunts-mock/mock-plugin.mjs`) serves
/// canned conversions for its SQL trail steps; they must be this converter's
/// real output.
#[test]
fn the_hunts_mock_conversions_are_real() {
    let r = conv(
        &format!("SELECT src_host, count() AS n FROM logs WHERE {W} AND lower(process_name) = 'powershell.exe' AND command_line ILIKE '%-enc%' GROUP BY src_host ORDER BY n DESC LIMIT 20"),
        &udm(),
    );
    assert!(r.exact, "{:?}", r.differences);
    assert_eq!(
        r.npl.as_deref(),
        Some("process_name=\"powershell.exe\" command_line CONTAINS \"-enc\" | stats count() as n by src_host | sort -n | head 20")
    );
    let r = conv(
        &format!("SELECT dest_ip, dest_port, count() AS c FROM logs WHERE {W} AND src_host = 'WKS-FIN-0231' AND dest_port = 443 GROUP BY dest_ip, dest_port ORDER BY c DESC"),
        &udm(),
    );
    assert_eq!(r.npl.as_deref(), Some("src_host=\"WKS-FIN-0231\" dest_port=443 | stats count() as c by dest_ip, dest_port | sort -c"));
    assert_eq!(r.differences.len(), 1);
    assert_eq!(r.differences[0].kind, DifferenceKind::Broader);
}

#[test]
fn a_table_search_cannot_read_is_flagged_so_ai_is_not_offered() {
    let system = conv(&format!("SELECT * FROM system.users WHERE {W}"), &udm());
    assert!(system.unsupported.as_ref().unwrap().no_search_dataset);
    let join = conv(&format!("SELECT * FROM logs l JOIN logs r ON l.id = r.id WHERE {W}"), &udm());
    assert!(!join.unsupported.as_ref().unwrap().no_search_dataset);
    // NAN-5612 / NAN-5614: events correlated with signals other than through
    // a plain `IN (SELECT …)` filter has no nPL form, AI-written or not.
    let mixed = SqlToNplRequest {
        sql: format!("SELECT * FROM logs WHERE {W} AND id IN (SELECT matched_log_id FROM {{signals}} WHERE {W} ORDER BY risk_score DESC LIMIT 10)"),
        window_start: None,
        window_end: None,
    };
    let mixed = convert_request(&mixed, &udm());
    assert!(mixed.no_search_dataset && mixed.npl.is_none(), "{mixed:?}");
    assert!(mixed.unsupported_reason.as_deref().unwrap().contains("correlates events with signals"), "{mixed:?}");
}

// --- NAN-5612: dataset=signals ---

/// SQL over the detections (`{signals}`) converts to nPL on Search's
/// `dataset=signals`, proven exact by the same round trip as events.
#[test]
fn sql_over_the_detections_converts_to_dataset_signals_exactly() {
    for ctx in [ocsf(), udm()] {
        for (sql, npl) in [
            (
                format!("SELECT rule_name, count() AS fires FROM {{signals}} WHERE {W} GROUP BY rule_name ORDER BY fires DESC LIMIT 50"),
                "* | stats count() as fires by rule_name | sort -fires | head 50",
            ),
            (
                format!("SELECT risk_entity, count() AS rules, sum(risk_score) AS total FROM {{signals}} WHERE {W} AND severity IN ('high', 'critical') GROUP BY risk_entity ORDER BY rules DESC"),
                "severity IN (\"high\", \"critical\") | stats count() as rules, sum(risk_score) as total by risk_entity | sort -rules",
            ),
            (
                format!("SELECT * FROM {{signals}} WHERE {W} AND detection_path = 'scheduled' AND risk_score >= 50 ORDER BY timestamp DESC LIMIT 20"),
                "detection_path=\"scheduled\" risk_score>=50 | sort -timestamp | head 20",
            ),
        ] {
            let r = conv(&sql, &ctx);
            assert_eq!(r.dataset, Dataset::Signals, "{sql}");
            assert!(r.unsupported.is_none(), "{sql}: {:?}", r.unsupported);
            assert_eq!(r.npl.as_deref(), Some(npl), "{sql}");
            assert!(r.exact, "{sql} -> {:?}: {:#?}", r.npl, r.differences);
            let req = SqlToNplRequest { sql: sql.clone(), window_start: None, window_end: None };
            assert_eq!(convert_request(&req, &ctx).dataset, "signals");
        }
    }
}

/// The Agent Lane row cap and the `_distributed` twin read the same detections.
#[test]
fn the_row_cap_and_distributed_twin_of_signals_convert_too() {
    let r = conv(&format!("SELECT * FROM (SELECT rule_name, count() AS n FROM {{signals}} WHERE {W} GROUP BY rule_name) LIMIT 10"), &ocsf());
    assert_eq!(r.dataset, Dataset::Signals);
    assert!(r.exact, "{:?}: {:#?}", r.npl, r.differences);
    let r = conv(&format!("SELECT * FROM signals_local WHERE {W}"), &ocsf());
    assert!(r.unsupported.as_ref().unwrap().reason.contains("one shard"), "{:?}", r.unsupported);
}

/// The physical `signals` table holds real-time detections only;
/// `dataset=signals` also reads scheduled ones, so the conversion is honest
/// about being broader instead of claiming exact.
#[test]
fn the_raw_signals_table_converts_but_is_not_called_exact() {
    for table in ["signals", "signals_distributed"] {
        let r = conv(&format!("SELECT rule_name, count() AS n FROM {table} WHERE {W} GROUP BY rule_name"), &ocsf());
        assert_eq!(r.dataset, Dataset::Signals, "{table}");
        assert_eq!(r.npl.as_deref(), Some("* | stats count() as n by rule_name"), "{table}");
        assert!(!r.exact, "{table}");
        assert!(
            r.differences.iter().any(|d| d.kind == DifferenceKind::Broader && d.detail.contains("scheduled")),
            "{table}: {:?}",
            r.differences
        );
    }
}

/// The comparator compiles foreign nPL (the AI path) against the dataset the
/// SQL reads, so a correct signals translation verifies exact and the same
/// nPL against the events SQL does not.
#[test]
fn foreign_npl_is_compared_on_the_sql_dataset() {
    let ctx = ocsf();
    let sql = format!("SELECT rule_name, count() AS n FROM {{signals}} WHERE {W} GROUP BY rule_name");
    assert_eq!(sql_dataset(&sql, &ctx), Dataset::Signals);
    assert!(compare_npl_with_sql(&sql, "* | stats count() as n by rule_name", &ctx).unwrap().is_empty());
    assert_eq!(sql_dataset(&format!("SELECT * FROM ocsf_logs WHERE {W}"), &ctx), Dataset::Logs);
}

/// A refused signals query still reports which dataset it reads.
#[test]
fn an_unsupported_signals_query_still_names_its_dataset() {
    let r = conv(&format!("SELECT rule_name, groupUniqArray(4)(severity) AS s, quantile(0.9)(risk_score) AS q FROM {{signals}} WHERE {W} GROUP BY rule_name"), &ocsf());
    assert!(r.unsupported.is_some());
    assert_eq!(r.dataset, Dataset::Signals);
}

// --- review fixes (PR #9876) ---

#[test]
fn lower_against_an_uppercase_value_is_never_exact() {
    for sql in [
        format!("SELECT * FROM logs WHERE {W} AND lower(user) = 'Admin'"),
        format!("SELECT * FROM logs WHERE {W} AND lower(user) IN ('Admin', 'root')"),
        format!("SELECT * FROM logs WHERE {W} AND lower(command_line) LIKE '%Vssadmin%'"),
    ] {
        let r = conv(&sql, &udm());
        assert!(!r.exact, "{sql}");
        assert!(r.unsupported.as_ref().is_some_and(|u| u.reason.contains("uppercase")), "{sql}: {:?}", r.unsupported);
        // The comparator alone (the AI path) must not call the folded nPL exact.
        let d = compare_npl_with_sql(&sql, &r.npl.clone().unwrap_or_else(|| "user=\"admin\"".into()), &udm()).unwrap();
        assert!(d.iter().any(|d| d.kind == DifferenceKind::Different), "{sql}: {d:?}");
    }
}

#[test]
fn a_self_referencing_cte_is_an_error_not_a_crash() {
    for sql in [
        format!("WITH x AS (SELECT * FROM x) SELECT * FROM x WHERE {W}"),
        format!("WITH a AS (SELECT * FROM b), b AS (SELECT * FROM a) SELECT * FROM a WHERE {W}"),
    ] {
        assert!(compare_npl_with_sql(&sql, "*", &udm()).is_err(), "{sql}");
    }
}

#[test]
fn stage_order_matters_to_the_comparison() {
    let sql = format!("SELECT * FROM logs WHERE {W} AND dest_port = 22 LIMIT 10");
    assert!(compare_npl_with_sql(&sql, "dest_port=22 | head 10", &udm()).unwrap().is_empty());
    assert!(!compare_npl_with_sql(&sql, "* | head 10 | where dest_port=22", &udm()).unwrap().is_empty());
    let sql = format!("SELECT count() AS n FROM logs WHERE {W} LIMIT 10");
    assert!(!compare_npl_with_sql(&sql, "* | head 10 | stats count() as n", &udm()).unwrap().is_empty());
    let sql = format!("SELECT src_ip, count() AS n FROM logs WHERE {W} GROUP BY src_ip");
    assert!(!compare_npl_with_sql(&sql, "* | stats count() as n by src_ip, user | stats count() as n by src_ip", &udm())
        .unwrap()
        .is_empty());
}

#[test]
fn clauses_the_comparison_does_not_model_are_differences() {
    for sql in [
        format!("SELECT * FROM logs WHERE {W} AND dest_port = 22 LIMIT 10 OFFSET 100"),
        format!("SELECT * FROM logs WHERE {W} AND dest_port = 22 LIMIT 1 BY src_ip"),
    ] {
        assert!(!compare_npl_with_sql(&sql, "dest_port=22 | head 10", &udm()).unwrap().is_empty(), "{sql}");
    }
    let sql = format!("SELECT DISTINCT * FROM (SELECT src_host FROM logs WHERE {W} AND dest_port = 22) LIMIT 100");
    assert!(!conv(&sql, &udm()).exact);
    let sql = format!("SELECT src_host, uniqUpTo(5)(user) AS u FROM logs WHERE {W} GROUP BY src_host");
    assert!(conv(&sql, &udm()).unsupported.is_some());
    assert!(!compare_npl_with_sql(&sql, "* | stats dc(user) as u by src_host", &udm()).unwrap().is_empty());
}

/// ClickHouse resolves a SELECT alias inside WHERE: `user` there is the
/// aliased `src_ip`, never the `user` column (NAN-5630: the filter now runs
/// on the aliased column; it used to be refused).
#[test]
fn a_select_alias_used_in_where_filters_the_aliased_column() {
    let r = conv(&format!("SELECT src_ip AS user FROM logs WHERE {W} AND user = '10.0.0.1'"), &udm());
    let npl = r.npl.as_deref().expect("converts");
    assert!(npl.contains("src_ip=\"10.0.0.1\""), "{npl}");
    assert!(!npl.contains("user="), "{npl}");
    assert!(r.exact, "{:?}", r.differences);
}

#[test]
fn negated_case_folding_is_not_called_broader() {
    let r = conv(&format!("SELECT * FROM logs WHERE {W} AND process_name != 'PowerShell.exe'"), &udm());
    assert!(r.differences.iter().any(|d| d.kind == DifferenceKind::Different), "{:?}", r.differences);
}

#[test]
fn signals_with_other_parameters_is_refused_for_the_parameter() {
    let r = conv(&format!("SELECT * FROM {{signals}} WHERE {W} AND rule_id = {{rule:UUID}}"), &udm());
    assert!(r.unsupported.unwrap().reason.contains("parameter"));
    let r = conv(&format!("SELECT * FROM logs_local WHERE {W}"), &udm());
    assert!(r.unsupported.is_some());
    let r = conv(&format!("SELECT * FROM other_db.logs WHERE {W}"), &udm());
    assert!(r.unsupported.is_some());
}

#[test]
fn reversed_placeholders_bind_to_their_own_end() {
    let r = conv("SELECT * FROM logs WHERE timestamp <= {earliest:DateTime64(6, 'UTC')} AND dest_port = 1", &udm());
    assert_eq!(r.latest, Some(TimeBound::WindowStart));
    let r = conv("SELECT * FROM logs WHERE timestamp >= toDateTime('2026-11-01 00:00:00', 'Asia/Tokyo')", &udm());
    assert!(r.unsupported.is_some());
}

// === f045: unbounded expression depth is refused, never a stack overflow ===

/// Run on a deliberately small stack: an unguarded recursive walk over a
/// thousands-deep chain aborts the process here.
fn on_small_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new().stack_size(256 * 1024).spawn(f).unwrap().join().unwrap()
}

#[test]
fn f045_deep_left_nested_chains_are_refused_cleanly() {
    let shapes: Vec<String> = vec![
        // Arithmetic chain in the SELECT list (sqlparser builds it left-deep in a loop).
        format!("SELECT {} AS x FROM {{events}} WHERE {W}", vec!["b"; 2_500].join(" + ")),
        // The deepest tree 16 KiB can hold: two bytes per level, ~8,000 levels.
        {
            let head = format!("SELECT count() FROM {{events}} WHERE {W} AND ");
            let n = (MAX_SQL_BYTES - head.len() - 8) / 2;
            format!("{head}{} = 1", vec!["b"; n].join("+"))
        },
        // OR chain in WHERE.
        format!(
            "SELECT count() FROM {{events}} WHERE {W} AND ({})",
            (0..1_200).map(|i| format!("a = {i}")).collect::<Vec<_>>().join(" OR ")
        ),
        // Inside an aggregate condition.
        format!(
            "SELECT countIf({}) AS c FROM {{events}} WHERE {W}",
            (0..1_200).map(|i| format!("a = {i}")).collect::<Vec<_>>().join(" OR ")
        ),
    ];
    for sql in shapes {
        assert!(sql.len() <= MAX_SQL_BYTES, "{}", sql.len());
        let t = std::time::Instant::now();
        let r = on_small_stack(move || convert_sql_to_npl(&sql, &ocsf()));
        assert!(t.elapsed() < std::time::Duration::from_secs(2), "{:?}", t.elapsed());
        // Refused with a reason, never an abort. Which check refuses it first depends on the
        // shape; the depth-limit message itself is pinned by the test below.
        let u = r.unsupported.expect("a thousands-deep chain must be refused");
        assert!(!u.reason.is_empty());
    }
    // The depth guard is per conversion: a normal query still converts afterwards.
    let ok = on_small_stack(|| convert_sql_to_npl(&format!("SELECT count() FROM {{events}} WHERE {W} AND a = 1"), &ocsf()));
    assert!(ok.unsupported.is_none(), "{:?}", ok.unsupported);
}

#[test]
fn f045_depth_limit_reports_a_specific_reason() {
    // 200 chained ORs: under every byte cap, over MAX_CONVERT_DEPTH.
    let sql = format!(
        "SELECT count() FROM {{events}} WHERE {W} AND ({})",
        (0..200).map(|i| format!("a = {i}")).collect::<Vec<_>>().join(" OR ")
    );
    let r = convert_sql_to_npl(&sql, &ocsf());
    let reason = r.unsupported.map(|u| u.reason).unwrap_or_default();
    assert!(
        reason.contains(&format!("more than {} levels deep", convert::MAX_CONVERT_DEPTH)),
        "{reason}"
    );
    // A short OR list is unaffected.
    let sql = format!("SELECT count() FROM {{events}} WHERE {W} AND (a = 1 OR a = 2 OR a = 3)");
    assert!(convert_sql_to_npl(&sql, &ocsf()).unsupported.is_none());
}

#[test]
fn parenthesized_sentinels_timestamps_and_expressions_keep_exact_equivalence() {
    // 1. Parenthesized window sentinels must remain recognized as WindowStart/WindowEnd
    //    and prove exact (never flagged as unsupported `({earliest})` time bounds).
    let r = conv(
        "SELECT * FROM logs WHERE timestamp >= ({earliest:DateTime64(6, 'UTC')}) \
         AND timestamp <= (({latest:DateTime64(6, 'UTC')})) AND dest_port = 443",
        &udm(),
    );
    assert!(r.unsupported.is_none(), "{:?}", r.unsupported);
    assert_eq!(r.npl.as_deref(), Some("dest_port=443"));
    assert_eq!(r.earliest, Some(TimeBound::WindowStart));
    assert_eq!(r.latest, Some(TimeBound::WindowEnd));
    assert!(r.exact, "parenthesized window sentinels must stay exact: {:#?}", r.differences);

    // 2. Parenthesized timestamp literal preserves exactness and TimeBound::At.
    let r = conv(
        "SELECT * FROM logs WHERE timestamp >= ('2026-11-01 00:00:00') \
         AND timestamp < toDateTime64('2026-11-02T00:00:00Z', 6) AND dest_port = 22",
        &udm(),
    );
    assert!(r.unsupported.is_none(), "{:?}", r.unsupported);
    assert_eq!(r.earliest, Some(TimeBound::At(Utc.with_ymd_and_hms(2026, 11, 1, 0, 0, 0).unwrap())));
    assert_eq!(r.latest, Some(TimeBound::At(Utc.with_ymd_and_hms(2026, 11, 2, 0, 0, 0).unwrap())));
    assert!(r.exact, "parenthesized timestamp literals must stay exact: {:#?}", r.differences);

    // 3. Nested converted timestamps `((toDateTime64(...)))`, arbitrary expressions
    //    `((now()))`, unary minus (`-42`, `-(42)`, `(-(42))`, `((-foo))`, `(-(foo))`),
    //    and multiply-parenthesized identifiers `((some_const))` peel outer `Expr::Nested`
    //    wrappers before canonical comparison (`known_bound` & `canon::compare`).
    let ctx = udm();
    let pre = |s: &str| convert::preprocess(s).unwrap();
    let sig = |s: &str| canon::signature_of_sql(&pre(s), &ctx).unwrap();

    // `compare_npl_with_sql` proves `known_bound` accepts `((toDateTime64(...)))` without
    // emitting an unsupported time-bound shape.
    let nested_ts_sql = "SELECT * FROM logs WHERE timestamp >= ('2026-11-01 00:00:00') \
         AND timestamp < ((toDateTime64('2026-11-02T00:00:00Z', 6))) AND dest_port = 22";
    assert_eq!(
        compare_npl_with_sql(nested_ts_sql, "dest_port=22", &ctx).unwrap(),
        Vec::new(),
        "parenthesized converted timestamp must satisfy known_bound in canonical comparison"
    );
    let s_bare_ts = sig(
        "SELECT * FROM logs WHERE timestamp >= '2026-11-01 00:00:00' \
         AND timestamp < toDateTime64('2026-11-02T00:00:00Z', 6) AND dest_port = 22",
    );
    let s_nest_ts = sig(nested_ts_sql);
    assert_eq!(canon::compare(&s_bare_ts, &s_nest_ts), Vec::new());

    let s_bare_now = sig(&format!("SELECT * FROM logs WHERE {W} AND timestamp > now()"));
    let s_nest_now = sig(&format!("SELECT * FROM logs WHERE {W} AND timestamp > ((now()))"));
    assert_eq!(canon::compare(&s_bare_now, &s_nest_now), Vec::new());

    // In an `IN (...)` list every element goes through `self.literal(v)` directly,
    // verifying `((identifier))` peels all `Expr::Nested` wrappers to `Lit::Expr("identifier")`.
    let s_bare_ident = sig(&format!("SELECT * FROM logs WHERE {W} AND dest_port IN (some_const, other_const)"));
    let s_nest_ident = sig(&format!("SELECT * FROM logs WHERE {W} AND dest_port IN (((some_const)), (other_const))"));
    assert_eq!(canon::compare(&s_bare_ident, &s_nest_ident), Vec::new());

    let s_neg_bare = sig(&format!("SELECT * FROM logs WHERE {W} AND dest_port = -42"));
    let s_neg_inner = sig(&format!("SELECT * FROM logs WHERE {W} AND dest_port = -(42)"));
    let s_neg_outer = sig(&format!("SELECT * FROM logs WHERE {W} AND dest_port = (-(42))"));
    let s_neg_deep = sig(&format!("SELECT * FROM logs WHERE {W} AND dest_port = ((-((42))))"));
    assert_eq!(canon::compare(&s_neg_bare, &s_neg_inner), Vec::new());
    assert_eq!(canon::compare(&s_neg_bare, &s_neg_outer), Vec::new());
    assert_eq!(canon::compare(&s_neg_bare, &s_neg_deep), Vec::new());

    let s_neg_expr = sig(&format!("SELECT * FROM logs WHERE {W} AND dest_port = -foo"));
    let s_neg_expr_inner = sig(&format!("SELECT * FROM logs WHERE {W} AND dest_port = -(foo)"));
    let s_neg_expr_nest = sig(&format!("SELECT * FROM logs WHERE {W} AND dest_port = (-(foo))"));
    let s_neg_expr_outer = sig(&format!("SELECT * FROM logs WHERE {W} AND dest_port = ((-foo))"));
    assert_eq!(canon::compare(&s_neg_expr, &s_neg_expr_outer), Vec::new());
    assert_eq!(canon::compare(&s_neg_expr_inner, &s_neg_expr_nest), Vec::new());
}

// --- NAN-6289: nano/spool OCSF events views (`ocsf_events`, `nanostore_ocsf`, 12 per-class views) ---

#[test]
fn ocsf_events_and_nanostore_ocsf_convert_on_ocsf_profile() {
    for table in ["ocsf_events", "OCSF_EVENTS", "nanostore_ocsf", "NanoStore_Ocsf"] {
        let sql = format!(
            "SELECT \"device.hostname\" AS host, COUNT(*) AS n FROM {table} WHERE {W} \
             AND LOWER(\"actor.process.name\") = 'powershell.exe' GROUP BY host ORDER BY n DESC LIMIT 20"
        );
        let npl = exact(&sql, &ocsf());
        assert_eq!(
            npl,
            "actor.process.name=\"powershell.exe\" | stats count() as n by device.hostname | sort -n | head 20",
            "{table}"
        );
    }
}

#[test]
fn dan_real_kestrel_ocsf_events_query_converts_cleanly() {
    let sql = "SELECT \"src_endpoint.ip\" AS ip, \"http_response.code\" AS code, COUNT(*) AS n, \
               MIN(id) AS example_id FROM ocsf_events \
               WHERE timestamp >= {earliest:DateTime64(6, 'UTC')} AND timestamp <= {latest:DateTime64(6, 'UTC')} \
               AND source_type='nano-platform-api' AND \"http_request.url.url_string\" LIKE '%/api/auth/%' \
               GROUP BY ip, code ORDER BY n DESC LIMIT 40";
    let r = conv(sql, &ocsf());
    assert!(r.unsupported.is_none(), "unsupported: {:?}", r.unsupported);
    assert_eq!(r.dataset, Dataset::Logs);
    assert_eq!(r.earliest, Some(TimeBound::WindowStart));
    assert_eq!(r.latest, Some(TimeBound::WindowEnd));
    assert_eq!(
        r.npl.as_deref(),
        Some(
            "source_type=\"nano-platform-api\" http_request.url.url_string CONTAINS \"/api/auth/\" \
             | stats count() as n, min(id) as example_id by src_endpoint.ip, http_response.code \
             | sort -n | head 40"
        )
    );
    // SQL `=` and `LIKE` without LOWER/ILIKE are case-sensitive while nPL is case-insensitive:
    // every difference must be Broader only, never Different.
    assert!(
        r.differences.iter().all(|d| d.kind == DifferenceKind::Broader),
        "unexpected non-broader differences: {:#?}",
        r.differences
    );

    // Case-insensitive SQL equivalent proves exact: true.
    let sql_ci = "SELECT \"src_endpoint.ip\" AS ip, \"http_response.code\" AS code, COUNT(*) AS n, \
                  MIN(id) AS example_id FROM ocsf_events \
                  WHERE timestamp >= {earliest:DateTime64(6, 'UTC')} AND timestamp <= {latest:DateTime64(6, 'UTC')} \
                  AND LOWER(source_type)='nano-platform-api' AND \"http_request.url.url_string\" ILIKE '%/api/auth/%' \
                  GROUP BY ip, code ORDER BY n DESC LIMIT 40";
    let npl_ci = exact(sql_ci, &ocsf());
    assert_eq!(npl_ci, r.npl.unwrap());
}

#[test]
fn all_twelve_ocsf_class_views_inject_class_uid_and_prove_exact() {
    assert_eq!(OCSF_CLASS_VIEWS.len(), 12);
    for &(view, uid) in OCSF_CLASS_VIEWS {
        // 1. Plain view query without explicit class_uid → injects class_uid=<uid> and proves exact.
        let sql = format!(
            "SELECT \"device.hostname\" AS host, COUNT(*) AS n FROM {view} WHERE {W} \
             AND status_id = 2 GROUP BY host ORDER BY n DESC LIMIT 20"
        );
        let npl = exact(&sql, &ocsf());
        assert_eq!(
            npl,
            format!("class_uid={uid} status_id=2 | stats count() as n by device.hostname | sort -n | head 20"),
            "{view}"
        );

        // 2. View query with NO extra filters → `class_uid=<uid>` (never `*`).
        let bare_sql = format!("SELECT * FROM {view} WHERE {W}");
        assert_eq!(exact(&bare_sql, &ocsf()), format!("class_uid={uid}"), "{view}");

        // 3. Case-insensitive view name.
        let upper_sql = format!("SELECT * FROM {} WHERE {W}", view.to_ascii_uppercase());
        assert_eq!(exact(&upper_sql, &ocsf()), format!("class_uid={uid}"), "{view} upper");

        // 4. SQL already filtering the same class_uid → no duplicate class_uid term, still exact.
        let dup_sql = format!(
            "SELECT * FROM {view} WHERE {W} AND class_uid = {uid} AND status_id = 2"
        );
        let dup_npl = exact(&dup_sql, &ocsf());
        assert_eq!(dup_npl, format!("class_uid={uid} status_id=2"), "{view} dedup");

        // 5. Reversed operand order (`{uid} = class_uid`) also avoids duplicate.
        let rev_sql = format!("SELECT * FROM {view} WHERE {W} AND {uid} = class_uid");
        assert_eq!(exact(&rev_sql, &ocsf()), format!("class_uid={uid}"), "{view} reversed");

        // 6. Foreign nPL missing `class_uid=<uid>` fails canonical comparison against the view.
        let missing_diffs = compare_npl_with_sql(&bare_sql, "*", &ocsf()).unwrap();
        assert!(
            missing_diffs.iter().any(|d| d.kind == DifferenceKind::Different && d.detail.contains("class_uid")),
            "{view}: missing class_uid must be flagged: {missing_diffs:?}"
        );
    }
}

#[test]
fn ocsf_class_view_edge_cases_preserve_exactness() {
    // Contradictory explicit class_uid keeps both (matches view semantics of 0 rows).
    let contra = format!("SELECT * FROM ocsf_authentication WHERE {W} AND class_uid = 1007");
    assert_eq!(exact(&contra, &ocsf()), "class_uid=3002 class_uid=1007");

    // Top-level OR must still be intersected with implicit class_uid=3002 and parenthesized when multi-term.
    let with_or = format!(
        "SELECT * FROM ocsf_authentication WHERE {W} AND (status_id = 2 OR activity_id = 1)"
    );
    let npl = exact(&with_or, &ocsf());
    assert_eq!(npl, "class_uid=3002 (status_id=2 OR activity_id=1)");

    // Where-only filter (`match()`) keeps `class_uid=3002` in the search head (never `*`).
    let with_match = format!(
        "SELECT * FROM ocsf_authentication WHERE {W} AND match(\"user.name\", '^admin')"
    );
    assert_eq!(exact(&with_match, &ocsf()), "class_uid=3002 | where match(user.name, \"^admin\")");

    // Shadowed SELECT alias named `class_uid` must NOT suppress the view's implicit `class_uid=3002`.
    let shadowed = format!(
        "SELECT activity_id AS class_uid FROM ocsf_authentication WHERE {W} AND class_uid = 3002"
    );
    assert_eq!(exact(&shadowed, &ocsf()), "class_uid=3002 | where activity_id=3002 | table activity_id");

    // Mixed-case view name with lowercase table-qualified columns strips the qualifier cleanly.
    let mixed_case = format!(
        "SELECT ocsf_authentication.\"user.name\" FROM OCSF_AUTHENTICATION WHERE {W} \
         AND ocsf_authentication.class_uid = 3002 AND ocsf_authentication.status_id = 2"
    );
    assert_eq!(exact(&mixed_case, &ocsf()), "class_uid=3002 status_id=2 | table user.name");

    let mixed_case_implicit = format!(
        "SELECT ocsf_authentication.\"user.name\" FROM OCSF_AUTHENTICATION WHERE {W} \
         AND ocsf_authentication.status_id = 2"
    );
    assert_eq!(exact(&mixed_case_implicit, &ocsf()), "class_uid=3002 status_id=2 | table user.name");

    let mixed_case_eval = format!(
        "SELECT length(ocsf_authentication.\"user.name\") AS n FROM OCSF_AUTHENTICATION WHERE {W} \
         AND ocsf_authentication.status_id = 2"
    );
    assert_eq!(exact(&mixed_case_eval, &ocsf()), "class_uid=3002 status_id=2 | eval n=len(user.name) | table n");

    // Runner row-cap wrapper around a per-class view.
    let wrapped = format!(
        "SELECT * FROM (SELECT \"user.name\", COUNT(*) AS n FROM ocsf_authentication WHERE {W} AND status_id = 2 GROUP BY \"user.name\" ORDER BY n DESC) LIMIT 51"
    );
    assert_eq!(
        exact(&wrapped, &ocsf()),
        "class_uid=3002 status_id=2 | stats count() as n by user.name | sort -n | head 51"
    );

    // Table-qualified column reference & single-element IN deduplication.
    let qualified = format!(
        "SELECT a.\"user.name\" FROM ocsf_authentication AS a WHERE {W} AND a.class_uid = 3002 AND a.status_id = 2 LIMIT 10"
    );
    assert_eq!(exact(&qualified, &ocsf()), "class_uid=3002 status_id=2 | head 10 | table user.name");

    let in_one = format!("SELECT * FROM ocsf_authentication WHERE {W} AND class_uid IN (3002)");
    assert_eq!(exact(&in_one, &ocsf()), "class_uid IN (3002)");

    // IN (3002, 3003) does NOT imply class_uid = 3002 alone, so class_uid=3002 is injected.
    let in_two = format!("SELECT * FROM ocsf_authentication WHERE {W} AND class_uid IN (3002, 3003)");
    assert_eq!(exact(&in_two, &ocsf()), "class_uid=3002 class_uid IN (3002, 3003)");

    // Per-class view inside an IN (SELECT …) subsearch injects class_uid into the subsearch too.
    let sub_sql = format!(
        "SELECT * FROM ocsf_process_activity WHERE {W} AND \"device.hostname\" IN \
         (SELECT \"device.hostname\" FROM ocsf_authentication WHERE {W} AND status_id = 2)"
    );
    let sub_r = conv(&sub_sql, &ocsf());
    assert!(sub_r.unsupported.is_none(), "{:?}", sub_r.unsupported);
    assert_eq!(
        sub_r.npl.as_deref(),
        Some("class_uid=1007 device.hostname IN [class_uid=3002 status_id=2 | return device.hostname]")
    );
    // Only the nPL subsearch row-cap difference should appear (no missing class_uid!).
    assert!(
        sub_r.differences.iter().all(|d| d.detail.contains("subsearch returns at most")),
        "unexpected subsearch differences: {:#?}",
        sub_r.differences
    );

    // Per-class view inside an IN (SELECT …) subsearch with top-level OR parenthesizes the OR.
    let sub_or_sql = format!(
        "SELECT * FROM ocsf_events WHERE {W} AND \"src_endpoint.ip\" IN \
         (SELECT \"src_endpoint.ip\" FROM ocsf_http_activity WHERE {W} \
          AND (\"http_response.code\" = 403 OR \"http_response.code\" = 404))"
    );
    let sub_or_r = conv(&sub_or_sql, &ocsf());
    assert!(sub_or_r.unsupported.is_none(), "{:?}", sub_or_r.unsupported);
    assert_eq!(
        sub_or_r.npl.as_deref(),
        Some(
            "src_endpoint.ip IN [class_uid=4002 (http_response.code=403 OR http_response.code=404) | return src_endpoint.ip]"
        )
    );
    assert!(
        sub_or_r.differences.iter().all(|d| d.detail.contains("subsearch returns at most")),
        "unexpected subsearch OR differences: {:#?}",
        sub_or_r.differences
    );

    // Shadowed SELECT alias `class_uid` inside an IN (SELECT …) subsearch must NOT suppress
    // the view's implicit class_uid or silently mis-filter the aliased column.
    let sub_shadowed_sql = format!(
        "SELECT * FROM ocsf_process_activity WHERE {W} AND activity_id IN \
         (SELECT activity_id AS class_uid FROM ocsf_authentication WHERE {W} AND class_uid = 3002)"
    );
    let sub_shadowed_r = conv(&sub_shadowed_sql, &ocsf());
    assert!(
        sub_shadowed_r.npl.is_none()
            && sub_shadowed_r
                .unsupported
                .as_ref()
                .is_some_and(|u| u.reason.contains("SELECT alias")),
        "shadowed class_uid in subsearch must be refused, got: {sub_shadowed_r:?}"
    );

    // CTE reading a per-class view propagates its implicit class_uid in canonical comparison.
    let cte_sql = format!("WITH cte AS (SELECT * FROM ocsf_authentication WHERE {W}) SELECT * FROM cte");
    assert_eq!(
        compare_npl_with_sql(&cte_sql, "class_uid=3002", &ocsf()).unwrap(),
        Vec::new(),
        "CTE over ocsf_authentication must match class_uid=3002"
    );
    let cte_missing = compare_npl_with_sql(&cte_sql, "*", &ocsf()).unwrap();
    assert!(
        cte_missing.iter().any(|d| d.kind == DifferenceKind::Different && d.detail.contains("class_uid")),
        "CTE over ocsf_authentication must flag missing class_uid: {cte_missing:?}"
    );
}

#[test]
fn non_ocsf_profiles_reject_ocsf_events_and_per_class_views() {
    for table in OCSF_EVENTS_ALIASES
        .iter()
        .copied()
        .chain(OCSF_CLASS_VIEWS.iter().map(|(name, _)| *name))
    {
        let sql = format!("SELECT * FROM {table} WHERE {W}");
        let r = conv(&sql, &udm());
        let u = r.unsupported.unwrap_or_else(|| panic!("UDM should reject {table}, got {:?}", r.npl));
        assert!(u.no_search_dataset, "UDM rejection of {table} should set no_search_dataset");
        assert!(u.reason.contains("logs"), "{table}: {}", u.reason);
        assert!(r.npl.is_none() && !r.exact);

        // Other non-OCSF profiles also refuse OCSF views.
        let dev_ctx = ConvertContext::new(profile_for_id(SchemaId::Deviations));
        let r_dev = conv(&sql, &dev_ctx);
        assert!(r_dev.unsupported.as_ref().is_some_and(|u| u.no_search_dataset), "Deviations should reject {table}");
    }

    // Qualified views, enrichment-only views, and non-existent `_distributed` / `_local` variants
    // stay refused with `no_search_dataset: true` even on OCSF.
    for bad in [
        "main.ocsf_events",
        "default.ocsf_events",
        "default.ocsf_authentication",
        "default.other_db.ocsf_events",
        "nanostore.ocsf_events",
        "other_db.ocsf_authentication",
        "entity_directory_leases",
        "entity_directory_sensors",
        "ocsf_events_local",
        "ocsf_events_distributed",
        "ocsf_authentication_distributed",
    ] {
        let r = conv(&format!("SELECT * FROM {bad} WHERE {W}"), &ocsf());
        let u = r.unsupported.unwrap_or_else(|| panic!("OCSF should reject {bad}, got {:?}", r.npl));
        assert!(u.no_search_dataset, "{bad} should set no_search_dataset");
    }

    // 3-part default-prefixed physical table is also refused on UDM, while 2-part ClickHouse
    // `default.ocsf_logs` / `default.ocsf_logs_distributed` remain accepted on OCSF.
    let bad_3part_udm = conv(&format!("SELECT * FROM default.other_db.logs WHERE {W}"), &udm());
    assert!(bad_3part_udm.unsupported.as_ref().is_some_and(|u| u.no_search_dataset));
    exact(&format!("SELECT * FROM default.ocsf_logs WHERE {W} AND class_uid = 3002"), &ocsf());
    exact(&format!("SELECT * FROM default.ocsf_logs_distributed WHERE {W} AND class_uid = 3002"), &ocsf());
}
