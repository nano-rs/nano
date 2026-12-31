// SPDX-License-Identifier: AGPL-3.0-or-later

//! Aggregation and join detection for detection rule validation
//!
//! Functions to check whether a parsed query contains aggregations or joins,
//! which determines whether a detection rule can run in real-time mode.

use crate::query::ast::{Command, EvalExpression, Query, SearchExpr};

#[allow(unused_imports)]
use crate::query::pretty_print::PrettyPrint;
use crate::query::searchmatch_search_expr;

/// Check if a query contains aggregations
///
/// Real-time detection rules cannot use aggregations because they operate
/// on individual log events as they arrive, not on batches of events.
///
/// Returns true if the query contains any of:
/// - stats command
/// - timechart command
/// - top command
/// - rare command
/// - transaction command (groups events)
pub fn contains_aggregation(query: &Query) -> bool {
    match query {
        Query::Search(_) => false,
        Query::Piped { source, command } => {
            // Check if this command is an aggregation
            // Audit D34: keep this in lockstep with `is_aggregation_command`
            // below — `Chart` was missing here, so `validate_realtime_rule` gave
            // the wrong error message for a `| chart` rule.
            let is_agg_command = matches!(
                command,
                Command::Stats { .. }
                    | Command::Chart { .. }
                    | Command::Timechart { .. }
                    | Command::Top { .. }
                    | Command::Rare { .. }
                    | Command::Transaction { .. }
            );

            // Recursively check the source query
            is_agg_command || contains_aggregation(source)
        }
    }
}

/// Returns true if a command is an aggregation (collapses rows / loses per-event timestamps).
///
/// Used by `pre_aggregation_subquery` and the rule-test endpoint's bucket
/// histogram, which must compute counts from the pre-aggregation filter.
pub fn is_aggregation_command(command: &Command) -> bool {
    matches!(
        command,
        Command::Stats { .. }
            | Command::Chart { .. }
            | Command::Timechart { .. }
            | Command::Top { .. }
            | Command::Rare { .. }
            | Command::Transaction { .. }
    )
}

/// Return the sub-query before the first aggregation in pipe order, if any.
///
/// `error | where x | stats count` → `Some(error | where x)`
/// `error | where x` → `None` (no aggregation present)
/// `* | stats count` → `Some(*)`
///
/// Used by the rule-test endpoint to compute a meaningful match histogram for
/// aggregated rules: the histogram is based on the row count flowing into the
/// first aggregation, not the (already-collapsed) post-aggregation rows.
pub fn pre_aggregation_subquery(query: &Query) -> Option<&Query> {
    match query {
        Query::Search(_) => None,
        Query::Piped { source, command } => {
            if let Some(deeper) = pre_aggregation_subquery(source) {
                return Some(deeper);
            }
            if is_aggregation_command(command) {
                Some(source)
            } else {
                None
            }
        }
    }
}

/// Check if a query contains a `| risk` command (NAN-1805).
///
/// Rules over `dataset=risk` must not carry `| risk`: a detection rule EMITS
/// findings, and findings are the risk dataset's input — a risk-dataset rule
/// stamping risk scores would feed its own input (feedback loop). Rule
/// validation rejects such queries at save time; execution rejects them again
/// as belt-and-suspenders.
///
/// F-37: this is a COMPLETE recursive AST visitor, not just an outer-spine walk.
/// A `| risk` nested inside a `join`/`append` subsearch, inside a `where … IN
/// [subsearch]`, or inside a `transaction`/`sequence`/`funnel` condition would
/// otherwise persist AND execute, silently bypassing the feedback-loop guard.
/// The `Query::Search(_)` arm therefore walks its expression for `InSubsearch`
/// rather than short-circuiting to `false`, and `risk_in_command` /
/// `risk_in_search_expr` traverse every nesting node. Mirrors the fail-closed
/// `gate_command` / `gate_search_expr` visitor in
/// `search/query_processing/query_manipulation.rs`.
pub fn contains_risk_command(query: &Query) -> bool {
    any_command_in_query(query, &|cmd| matches!(cmd, Command::Risk { .. }))
}

/// Check if a query (or any nested subsearch inside `IN [...]`, `| join`,
/// `| append`, or `transaction`/`sequence`/`funnel` conditions) contains a
/// `| prevalence` stage (NAN-6428).
pub fn contains_prevalence_command(query: &Query) -> bool {
    any_command_in_query(query, &|cmd| matches!(cmd, Command::Prevalence { .. }))
}

/// Exhaustive recursive AST visitor testing whether any `Command` anywhere in
/// `query` (including nested `join`/`append` subsearches, `IN [subsearch]`
/// predicates, and `transaction`/`sequence`/`funnel` conditions) satisfies
/// `pred`.
fn any_command_in_query(query: &Query, pred: &impl Fn(&Command) -> bool) -> bool {
    match query {
        // F-37: a bare `Query::Search` is NOT automatically command-free — a
        // subsearch (`field IN [ … | <cmd> … ]`) can hide a command inside it,
        // so walk the expression instead of returning `false`.
        Query::Search(expr) => any_command_in_search_expr(expr, pred),
        Query::Piped { source, command } => {
            pred(command)
                || any_command_in_nested_command(command, pred)
                || any_command_in_query(source, pred)
        }
    }
}

/// F-37: does anything nested inside `command` satisfy `pred`?
///
/// EXHAUSTIVE match with NO `_` wildcard arm: a future `Command` variant that
/// nests a `Query`/`SearchExpr` becomes a compile error here rather than a
/// silent guard bypass. Structure mirrors `gate_command`.
fn any_command_in_nested_command(command: &Command, pred: &impl Fn(&Command) -> bool) -> bool {
    match command {
        // Subsearch-bearing commands: recurse into the nested `Query`.
        Command::Join { subsearch, .. } | Command::Append { subsearch, .. } => {
            any_command_in_query(subsearch, pred)
        }
        // `SearchExpr`-bearing commands: walk the condition(s) for `IN [subsearch]`.
        Command::Where { condition } => any_command_in_search_expr(condition, pred),
        Command::Transaction {
            startswith,
            endswith,
            ..
        } => {
            startswith
                .as_ref()
                .is_some_and(|e| any_command_in_search_expr(e, pred))
                || endswith
                    .as_ref()
                    .is_some_and(|e| any_command_in_search_expr(e, pred))
        }
        Command::Sequence { conditions, .. } => conditions
            .iter()
            .any(|e| any_command_in_search_expr(e, pred)),
        Command::Funnel { steps, .. } => steps
            .iter()
            .any(|(_, condition)| any_command_in_search_expr(condition, pred)),
        // Commands carrying no nested `Query`/`SearchExpr`. Listed explicitly
        // (no `_` arm) so the fail-closed property above holds.
        Command::Risk { .. }
        | Command::Stats { .. }
        | Command::Chart { .. }
        | Command::StreamStats { .. }
        | Command::Sort { .. }
        | Command::Head { .. }
        | Command::Tail { .. }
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
        | Command::Fillnull { .. }
        | Command::Mvexpand { .. }
        | Command::Spath { .. }
        | Command::Format { .. }
        | Command::Return { .. }
        | Command::Prevalence { .. }
        | Command::Sample { .. }
        | Command::Reverse
        | Command::EventStats { .. }
        | Command::Anomaly { .. }
        | Command::InputLookup { .. }
        | Command::Tree { .. }
        | Command::ResolveIdentity { .. }
        | Command::Asset { .. }
        | Command::Cloud { .. }
        | Command::Lateral { .. }
        | Command::Ai { .. }
        | Command::Output { .. }
        | Command::Services
        | Command::Service { .. }
        | Command::Trace { .. }
        | Command::Metric { .. }
        | Command::Retro { .. }
        | Command::Baseline { .. } => false,
    }
}

/// F-37: does this `SearchExpr` (or any subsearch nested inside it) carry a
/// command satisfying `pred`?
///
/// EXHAUSTIVE match with NO `_` wildcard arm — same fail-closed rationale as
/// `any_command_in_nested_command`. Structure mirrors `gate_search_expr`.
/// `EvalExpression` (carried by the function/boolean-function leaves) holds no
/// `Query`/`SearchExpr`, so those are genuine leaves here.
fn any_command_in_search_expr(expr: &SearchExpr, pred: &impl Fn(&Command) -> bool) -> bool {
    match expr {
        // The nesting node: `field IN [ <subsearch> ]` — walk the subsearch.
        SearchExpr::InSubsearch { subsearch, .. } => any_command_in_query(subsearch, pred),
        SearchExpr::And(left, right) | SearchExpr::Or(left, right) => {
            any_command_in_search_expr(left, pred) || any_command_in_search_expr(right, pred)
        }
        SearchExpr::Not(inner) | SearchExpr::Group(inner) => {
            any_command_in_search_expr(inner, pred)
        }
        // Leaves — carry no nested `Query`. Listed explicitly (no `_` arm).
        SearchExpr::Keyword(_)
        | SearchExpr::FieldFilter { .. }
        | SearchExpr::FunctionFilter { .. }
        | SearchExpr::FieldFunctionFilter { .. }
        | SearchExpr::InList { .. }
        | SearchExpr::BooleanFunction(_)
        | SearchExpr::EvalPredicate(_)
        | SearchExpr::LiteralComparison { .. }
        | SearchExpr::IocMatch { .. } => false,
    }
}

/// Check if a query contains joins
///
/// Real-time detection rules cannot use joins because they require
/// correlating multiple events, which is not possible in a per-event
/// materialized view.
///
/// Returns true if the query contains any of:
/// - lookup command (enrichment joins)
/// - append command (union/join with subsearch)
/// - transaction command (implicit join by grouping)
pub fn contains_join(query: &Query) -> bool {
    match query {
        Query::Search(_) => false,
        Query::Piped { source, command } => {
            // Check if this command is a join
            let is_join_command = matches!(
                command,
                Command::Lookup { .. }
                    | Command::Append { .. }
                    | Command::Join { .. }
                    | Command::Transaction { .. }
            );

            // Recursively check the source query
            is_join_command || contains_join(source)
        }
    }
}

/// Returns `true` ONLY when `query` evaluates each event completely
/// independently — zero cross-event, ordering, limiting, aggregation,
/// windowing, enrichment/lookup, row-expansion, or subsearch stages.
///
/// Used by the interactive rule tester (both NanoStore and ClickHouse) to
/// safely evaluate stateless single-event rules in a single pass across the
/// union of stepped windows instead of fanning out thousands of sequential
/// per-window scans.
///
/// Exhaustive match with NO `_` wildcard arms on `Query`, `Command`,
/// `SearchExpr`, or `EvalExpression`: any future AST variant becomes a compile
/// error here rather than silently mis-classifying a stateful command. When in
/// doubt, returns `false` so callers fall back to stepped per-window
/// evaluation.
pub fn is_stateless_single_event_query(query: &Query) -> bool {
    match query {
        Query::Search(expr) => search_expr_is_stateless(expr),
        Query::Piped { source, command } => {
            is_stateless_single_event_query(source) && command_is_stateless(command)
        }
    }
}

/// Returns `true` when `query` is stateless AND preserves each matched event's
/// original timestamp and row identity untouched so single-pass execution can
/// attribute every returned row to its exact earliest stepped window.
pub fn preserves_event_timestamp(query: &Query) -> bool {
    match query {
        Query::Search(_) => true,
        Query::Piped { source, command } => {
            preserves_event_timestamp(source) && command_preserves_event_timestamp(command)
        }
    }
}

fn command_is_stateless(command: &Command) -> bool {
    match command {
        // Strictly row-local filter / projection / transform commands.
        Command::Where { condition } => search_expr_is_stateless(condition),
        Command::Eval { assignments } => assignments
            .iter()
            .all(|a| eval_expr_is_stateless(&a.expression)),
        Command::Fields { .. }
        | Command::Rename { .. }
        | Command::Rex { .. }
        | Command::Table { .. } => true,

        // Everything else — aggregations, cross-event / windowing / ordering /
        // limiting / row-expanding / external-lookup / subsearch / special views
        // — MUST return `false` and fall back to stepped windows.
        Command::Stats { .. }
        | Command::Chart { .. }
        | Command::StreamStats { .. }
        | Command::Sort { .. }
        | Command::Head { .. }
        | Command::Tail { .. }
        | Command::Timechart { .. }
        | Command::Lookup { .. }
        | Command::Dedup { .. }
        | Command::Bin { .. }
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
        | Command::Prevalence { .. }
        | Command::Sample { .. }
        | Command::Reverse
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
        | Command::Services
        | Command::Service { .. }
        | Command::Trace { .. }
        | Command::Metric { .. }
        | Command::Retro { .. }
        | Command::Baseline { .. } => false,
    }
}

fn search_expr_is_stateless(expr: &SearchExpr) -> bool {
    match expr {
        // Subsearches may depend on the per-window time bounds.
        SearchExpr::InSubsearch { .. } => false,
        // Feed / lookup-backed IOC matches consult external state; only pure
        // literal indicator lists are strictly stateless.
        SearchExpr::IocMatch { feed, lookup, .. } => feed.is_none() && lookup.is_none(),
        SearchExpr::And(left, right) | SearchExpr::Or(left, right) => {
            search_expr_is_stateless(left) && search_expr_is_stateless(right)
        }
        SearchExpr::Not(inner) | SearchExpr::Group(inner) => search_expr_is_stateless(inner),
        SearchExpr::FunctionFilter { function, .. }
        | SearchExpr::FieldFunctionFilter { function, .. }
        | SearchExpr::BooleanFunction(function)
        | SearchExpr::EvalPredicate(function) => eval_expr_is_stateless(function),
        SearchExpr::Keyword(_)
        | SearchExpr::FieldFilter { .. }
        | SearchExpr::InList { .. }
        | SearchExpr::LiteralComparison { .. } => true,
    }
}

fn eval_expr_is_stateless(expr: &EvalExpression) -> bool {
    match expr {
        EvalExpression::Field(_) | EvalExpression::Literal(_) => true,
        EvalExpression::BinaryOp { left, right, .. } => {
            eval_expr_is_stateless(left) && eval_expr_is_stateless(right)
        }
        EvalExpression::FunctionCall { name, args } => {
            if is_stateful_or_agg_eval_function(name) {
                return false;
            }
            if name.eq_ignore_ascii_case("searchmatch") {
                return searchmatch_search_expr(expr)
                    .is_some_and(|inner| search_expr_is_stateless(&inner));
            }
            args.iter().all(eval_expr_is_stateless)
        }
    }
}

fn is_stateful_or_agg_eval_function(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "count"
            | "sum"
            | "avg"
            | "mean"
            | "min"
            | "max"
            | "dc"
            | "distinct_count"
            | "values"
            | "list"
            | "first"
            | "last"
            | "earliest"
            | "latest"
            | "median"
            | "percentile"
            | "perc"
            | "p50"
            | "p90"
            | "p95"
            | "p99"
            | "stdev"
            | "stddev"
            | "var"
            | "variance"
            | "range"
            | "rate"
            | "eventcount"
            | "rand"
            | "random"
    ) || lower.starts_with("perc") && lower[4..].chars().all(|c| c.is_ascii_digit())
}

fn is_event_time_field(field: &str) -> bool {
    matches!(
        field.trim().to_ascii_lowercase().as_str(),
        "timestamp" | "time" | "_time" | "event_time_ms"
    )
}

fn is_event_time_or_id_field(field: &str) -> bool {
    is_event_time_field(field)
        || matches!(
            field.trim().to_ascii_lowercase().as_str(),
            "id" | "_id" | "log_id" | "metadata.uid"
        )
}

fn rex_pattern_captures_reserved_field(pattern: &str) -> bool {
    let bytes = pattern.as_bytes();
    let mut i = 0;
    while i + 3 < bytes.len() {
        if bytes[i] == b'(' && bytes[i + 1] == b'?' {
            let name_start = if bytes[i + 2] == b'<' {
                Some(i + 3)
            } else if i + 4 < bytes.len() && bytes[i + 2] == b'P' && bytes[i + 3] == b'<' {
                Some(i + 4)
            } else {
                None
            };
            if let Some(start) = name_start {
                if let Some(rel_end) = pattern[start..].find('>') {
                    let name = &pattern[start..start + rel_end];
                    if is_event_time_or_id_field(name) {
                        return true;
                    }
                    i = start + rel_end + 1;
                    continue;
                }
            }
        }
        i += 1;
    }
    false
}

fn has_glob_wildcard(field: &str) -> bool {
    field.contains('*') || field.contains('?')
}

fn command_preserves_event_timestamp(command: &Command) -> bool {
    match command {
        Command::Where { .. } => true,
        Command::Eval { assignments } => assignments
            .iter()
            .all(|a| !is_event_time_or_id_field(&a.field)),
        Command::Fields { fields, keep } => {
            if *keep {
                fields
                    .iter()
                    .any(|f| !has_glob_wildcard(f) && is_event_time_field(f))
            } else {
                fields
                    .iter()
                    .all(|f| !has_glob_wildcard(f) && !is_event_time_or_id_field(f))
            }
        }
        Command::Rename { mappings } => mappings.iter().all(|m| {
            !has_glob_wildcard(&m.from)
                && !has_glob_wildcard(&m.to)
                && !is_event_time_or_id_field(&m.from)
                && !is_event_time_or_id_field(&m.to)
        }),
        Command::Rex {
            field,
            pattern,
            mode,
        } => {
            let sed_touches_reserved = matches!(mode, crate::query::ast::RexMode::Sed { .. })
                && field.as_deref().is_some_and(is_event_time_or_id_field);
            !sed_touches_reserved && !rex_pattern_captures_reserved_field(pattern)
        }
        Command::Table { fields } => {
            let keeps_time = fields.iter().any(|f| {
                is_event_time_field(&f.name)
                    && f.alias.as_deref().is_none_or(is_event_time_field)
            });
            let clobbers_reserved = fields.iter().any(|f| {
                f.alias
                    .as_deref()
                    .is_some_and(|a| is_event_time_or_id_field(a) && !is_event_time_field(&f.name))
            });
            keeps_time && !clobbers_reserved
        }
        Command::Stats { .. }
        | Command::Chart { .. }
        | Command::StreamStats { .. }
        | Command::Sort { .. }
        | Command::Head { .. }
        | Command::Tail { .. }
        | Command::Timechart { .. }
        | Command::Lookup { .. }
        | Command::Dedup { .. }
        | Command::Bin { .. }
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
        | Command::Prevalence { .. }
        | Command::Sample { .. }
        | Command::Reverse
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
        | Command::Services
        | Command::Service { .. }
        | Command::Trace { .. }
        | Command::Metric { .. }
        | Command::Retro { .. }
        | Command::Baseline { .. } => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::query::parse_query;

    #[test]
    fn test_contains_aggregation_simple_search() {
        let query = parse_query("error").unwrap();
        assert!(!contains_aggregation(&query));
    }

    #[test]
    fn test_contains_aggregation_with_stats() {
        let query = parse_query("error | stats count() by src_ip").unwrap();
        assert!(contains_aggregation(&query));
    }

    #[test]
    fn test_contains_aggregation_with_timechart() {
        let query = parse_query("error | timechart span=1h count()").unwrap();
        assert!(contains_aggregation(&query));
    }

    #[test]
    fn test_contains_aggregation_with_top() {
        let query = parse_query("error | top src_ip").unwrap();
        assert!(contains_aggregation(&query));
    }

    #[test]
    fn test_contains_aggregation_with_rare() {
        let query = parse_query("error | rare src_ip").unwrap();
        assert!(contains_aggregation(&query));
    }

    #[test]
    fn test_contains_aggregation_with_where() {
        let query = parse_query("error | where status=500").unwrap();
        assert!(!contains_aggregation(&query));
    }

    #[test]
    fn test_contains_join_simple_search() {
        let query = parse_query("error").unwrap();
        assert!(!contains_join(&query));
    }

    #[test]
    fn test_contains_join_with_lookup() {
        let query = parse_query("error | lookup assets src_ip").unwrap();
        assert!(contains_join(&query));
    }

    #[test]
    fn test_contains_join_with_transaction() {
        let query = parse_query("error | transaction user").unwrap();
        assert!(contains_join(&query));
    }

    #[test]
    fn test_contains_join_with_where() {
        let query = parse_query("error | where status=500").unwrap();
        assert!(!contains_join(&query));
    }

    #[test]
    fn test_complex_query_with_aggregation() {
        let query = parse_query("error | where status=500 | stats count() by src_ip").unwrap();
        assert!(contains_aggregation(&query));
        assert!(!contains_join(&query));
    }

    #[test]
    fn test_complex_query_with_join() {
        let query = parse_query("error | where status=500 | lookup assets src_ip").unwrap();
        assert!(!contains_aggregation(&query));
        assert!(contains_join(&query));
    }

    #[test]
    fn test_pre_aggregation_subquery_no_agg() {
        let query = parse_query("error | where status=500").unwrap();
        assert!(pre_aggregation_subquery(&query).is_none());
    }

    #[test]
    fn test_pre_aggregation_subquery_stats() {
        let query = parse_query("error | where status=500 | stats count by src_ip").unwrap();
        let base = pre_aggregation_subquery(&query).expect("expected base filter");
        // Base filter should be everything before the stats command.
        assert_eq!(
            crate::query::PrettyPrint::pretty_print(base),
            "error | where status=500"
        );
    }

    #[test]
    fn test_pre_aggregation_subquery_timechart() {
        let query = parse_query("error | timechart span=1h count").unwrap();
        let base = pre_aggregation_subquery(&query).expect("expected base filter");
        assert_eq!(crate::query::PrettyPrint::pretty_print(base), "error");
    }

    #[test]
    fn test_pre_aggregation_subquery_after_stats() {
        // First aggregation wins — commands after stats stay collapsed.
        let query = parse_query("error | stats count by src_ip | where count > 10").unwrap();
        let base = pre_aggregation_subquery(&query).expect("expected base filter");
        assert_eq!(crate::query::PrettyPrint::pretty_print(base), "error");
    }

    #[test]
    fn test_contains_risk_command() {
        // NAN-1805: the feedback-loop guard's `| risk` detector.
        let with_risk = parse_query("error | risk score=50 entity=src_ip").unwrap();
        assert!(contains_risk_command(&with_risk));

        // Buried mid-pipeline still detected.
        let buried =
            parse_query("error | risk score=50 entity=src_ip | where status=500").unwrap();
        assert!(contains_risk_command(&buried));

        // The risk-notable rule shape carries no `| risk`.
        let notable =
            parse_query("* | where score_24h > 500 or score_7d > 1000 | table entity, score_24h")
                .unwrap();
        assert!(!contains_risk_command(&notable));

        // A field merely NAMED risk_score is not the command.
        let field_ref = parse_query("* | where risk_score > 10").unwrap();
        assert!(!contains_risk_command(&field_ref));
    }

    #[test]
    fn test_contains_risk_command_nested_subsearches() {
        // F-37: `| risk` hidden inside a nested subsearch must NOT bypass the
        // feedback-loop guard. The old outer-spine-only walk returned false for
        // every one of these, so the rule persisted and even executed.

        // Buried inside a `join` subsearch.
        let joined =
            parse_query("* | join entity [* | risk score=50 entity=entity]").unwrap();
        assert!(contains_risk_command(&joined));

        // Buried inside an `append` subsearch.
        let appended =
            parse_query("* | append [* | risk score=50 entity=src_ip]").unwrap();
        assert!(contains_risk_command(&appended));

        // Buried inside a `where … IN [subsearch]`.
        let where_in =
            parse_query("* | where src_ip IN [* | risk score=50 entity=src_ip]").unwrap();
        assert!(contains_risk_command(&where_in));

        // Root, non-piped `field IN [subsearch]` — the `Query::Search` arm must
        // walk the expression, not short-circuit to false.
        let root_in =
            parse_query("src_ip IN [* | risk score=50 entity=src_ip]").unwrap();
        assert!(contains_risk_command(&root_in));

        // Two levels of subsearch nesting.
        let two_level =
            parse_query("* | join entity [* | append [* | risk score=50 entity=src_ip]]")
                .unwrap();
        assert!(contains_risk_command(&two_level));
    }

    #[test]
    fn test_contains_risk_command_nested_negative_controls() {
        // F-37: the recursive visitor must stay FALSE for benign nested shapes.

        // A subsearch that merely references a field named `risk_score`.
        let nested_field_ref =
            parse_query("* | where src_ip IN [* | where risk_score > 10 | return src_ip]")
                .unwrap();
        assert!(!contains_risk_command(&nested_field_ref));

        // A join subsearch with no `| risk` anywhere.
        let benign_join =
            parse_query("* | join src_ip [* | stats count by src_ip]").unwrap();
        assert!(!contains_risk_command(&benign_join));

        // A plain aggregation.
        let plain = parse_query("* | stats count").unwrap();
        assert!(!contains_risk_command(&plain));
    }

    #[test]
    fn test_is_stateless_single_event_query_positive_cases() {
        let cases = [
            // Pure OCSF filters (including Cloudflare real-time rule shape).
            r#"metadata.log_source="cf_audit" class_uid=6003"#,
            r#"metadata.log_source="cf_audit" class_uid=6003 AND (api.operation CONTAINS "delete" OR api.operation CONTAINS "revoke") AND NOT actor.user.name="terraform""#,
            r#"class_uid=1007 process.name="rundll32.exe""#,
            r#"class_uid IN (3002, 3003) status_id=2"#,
            // Strictly row-local pipes.
            r#"class_uid=4001 | where traffic.bytes_out > traffic.bytes_in * 2"#,
            r#"class_uid=6003 | eval ratio=traffic.bytes_out / 1024 | where ratio > 10"#,
            r#"class_uid=1007 | fields timestamp, actor.user.name, process.name"#,
            r#"class_uid=1007 | fields - message"#,
            r#"class_uid=1007 | rename process.name as proc"#,
            r#"class_uid=1007 | rex field=process.cmd_line "(?<flag>--enc\S+)" | where isnotnull(flag)"#,
            r#"class_uid=6003 | table timestamp, actor.user.name, api.operation"#,
            r#"class_uid=1007 | where searchmatch("process.name=powershell.exe")"#,
        ];

        for q in cases {
            let parsed = parse_query(q).unwrap_or_else(|e| panic!("failed to parse `{q}`: {e}"));
            assert!(
                is_stateless_single_event_query(&parsed),
                "expected stateless=true for `{q}`"
            );
            assert!(
                preserves_event_timestamp(&parsed),
                "expected preserves_event_timestamp=true for `{q}`"
            );
        }
    }

    #[test]
    fn test_is_stateless_single_event_query_rejects_stateful_and_limiting_stages() {
        let stateful_cases = [
            r#"class_uid=3002 | stats count by user.name | where count > 5"#,
            r#"class_uid=3002 | chart count by user.name"#,
            r#"class_uid=3002 | timechart span=5m count"#,
            r#"class_uid=3002 | transaction user.name maxspan=5m"#,
            r#"class_uid=3002 | join user.name [class_uid=6003 | fields user.name]"#,
            r#"class_uid=3002 | append [class_uid=6003]"#,
            r#"class_uid=3002 | dedup user.name"#,
            r#"class_uid=1007 | prevalence enrich=true"#,
            r#"class_uid=1007 | rare process.name"#,
            r#"class_uid=1007 | top process.name"#,
            r#"class_uid=3002 | eventstats count() by user.name | where count > 3"#,
            r#"class_uid=3002 | streamstats count() by user.name"#,
            r#"class_uid=3002 | head 100"#,
            r#"class_uid=3002 | tail 50"#,
            r#"class_uid=3002 | sort -timestamp"#,
            r#"class_uid=3002 | reverse"#,
            r#"class_uid=3002 | bin span=5m"#,
            r#"class_uid=1007 | mvexpand unmapped.tags"#,
            r#"class_uid=3002 | risk score=50 entity=user.name"#,
            r#"class_uid=4001 | anomaly traffic.bytes_out by src_endpoint.ip"#,
            r#"class_uid=3002 | lookup assets src_endpoint.ip"#,
            r#"class_uid=3002 | sample 100"#,
            r#"class_uid=3002 | sequence by user.name maxspan=5m [status_id=2] [status_id=1]"#,
            r#"class_uid=3002 | resolve_identity field=src_endpoint.ip"#,
            // Subsearch in base filter or `| where`
            r#"user.name IN [class_uid=6003 | return user.name]"#,
            r#"class_uid=3002 | where user.name IN [class_uid=6003 | return user.name]"#,
            // Aggregation / nondeterministic function inside eval/where
            r#"class_uid=3002 | eval c=count()"#,
            r#"class_uid=3002 | where count() > 5"#,
            r#"class_uid=3002 | eval r=rand()"#,
        ];

        for q in stateful_cases {
            let parsed = parse_query(q).unwrap_or_else(|e| panic!("failed to parse `{q}`: {e}"));
            assert!(
                !is_stateless_single_event_query(&parsed),
                "expected stateless=false for `{q}`"
            );
        }
    }

    #[test]
    fn test_preserves_event_timestamp_guards_time_and_id_mutations() {
        let non_preserving = [
            // Drops timestamp via projection
            r#"class_uid=6003 | table actor.user.name, api.operation"#,
            r#"class_uid=6003 | fields actor.user.name, api.operation"#,
            r#"class_uid=6003 | fields - timestamp"#,
            r#"class_uid=6003 | fields - id"#,
            // Glob exclusions / renames could drop or rewrite timestamp or id
            r#"class_uid=6003 | fields - *time*"#,
            r#"class_uid=6003 | fields - *_id"#,
            r#"class_uid=6003 | fields - *"#,
            r#"class_uid=6003 | rename "*time*" as ts"#,
            r#"class_uid=6003 | rename "actor.*" as "user.*""#,
            // Mutates or renames timestamp / id
            r#"class_uid=6003 | eval timestamp="2026-01-01T00:00:00Z""#,
            r#"class_uid=6003 | eval id="fixed""#,
            r#"class_uid=6003 | rename timestamp as ts"#,
            r#"class_uid=6003 | rename actor.user.name as id"#,
            r#"class_uid=6003 | rex field=message "(?<timestamp>\d+)""#,
            r#"class_uid=6003 | table timestamp as ts, actor.user.name"#,
        ];

        for q in non_preserving {
            let parsed = parse_query(q).unwrap_or_else(|e| panic!("failed to parse `{q}`: {e}"));
            assert!(
                is_stateless_single_event_query(&parsed),
                "row-local stage should still classify as stateless: `{q}`"
            );
            assert!(
                !preserves_event_timestamp(&parsed),
                "expected preserves_event_timestamp=false for `{q}`"
            );
        }
    }

    #[test]
    fn test_contains_prevalence_command_across_top_level_nested_and_negative_cases() {
        let positive = [
            // Top-level forms (filtered, enrich, positional, bare, piped)
            r#"class_uid=4003 | prevalence registered_domain_first_seen > now()-65m"#,
            r#"class_uid=1007 | prevalence hash_prevalence < 5 window=24h"#,
            r#"class_uid=4003 | prevalence enrich=true"#,
            r#"class_uid=4003 | prevalence src_endpoint.ip"#,
            r#"class_uid=4003 | prevalence"#,
            r#"class_uid=4003 | prevalence | where is_rare=true"#,
            // Nested inside subsearch-bearing commands
            r#"class_uid=1007 | join device.hostname [class_uid=4003 | prevalence registered_domain_prevalence < 3]"#,
            r#"class_uid=1007 | append [class_uid=4003 | prevalence]"#,
            // Nested inside SearchExpr `IN [subsearch]` (base search and `| where`)
            r#"src_endpoint.ip IN [class_uid=4003 | prevalence domain_first_seen > now()-24h | table src_endpoint.ip]"#,
            r#"class_uid=1007 | where src_endpoint.ip IN [class_uid=4003 | prevalence | table src_endpoint.ip]"#,
            // Nested inside `transaction`, `sequence`, and `funnel` SearchExpr conditions
            r#"class_uid=1007 | transaction device.hostname startswith=(src_endpoint.ip IN [class_uid=4003 | prevalence | table src_endpoint.ip]) maxspan=5m"#,
            r#"class_uid=1007 | transaction device.hostname endswith=(src_endpoint.ip IN [class_uid=4003 | prevalence domain_prevalence < 5 | table src_endpoint.ip]) maxspan=5m"#,
            r#"class_uid=1007 | sequence by device.hostname maxspan=5m [class_uid=1007] [src_endpoint.ip IN [class_uid=4003 | prevalence | table src_endpoint.ip]]"#,
            r#"class_uid=1007 | funnel by device.hostname maxspan=5m step1=(class_uid=1007) step2=(src_endpoint.ip IN [class_uid=4003 | prevalence | table src_endpoint.ip])"#,
        ];

        for q in positive {
            let parsed = parse_query(q).unwrap_or_else(|e| panic!("failed to parse `{q}`: {e}"));
            assert!(
                contains_prevalence_command(&parsed),
                "expected contains_prevalence_command=true for `{q}`"
            );
        }

        let negative = [
            r#"class_uid=4003"#,
            r#"class_uid=4003 | stats count by device.hostname"#,
            r#"class_uid=4003 | where query.hostname="prevalence.example.com""#,
            r#"class_uid=4003 | where message="| prevalence registered_domain_first_seen > now()-65m""#,
            r#"// | prevalence registered_domain_first_seen > now()-65m
class_uid=4003"#,
            r#"/* | prevalence hash_prevalence < 5 */ class_uid=4003 | table device.hostname"#,
            r#"class_uid=1007 | eval prevalence_flag="prevalence" | table device.hostname, prevalence_flag"#,
            r#"class_uid=1007 | join device.hostname [class_uid=4003 | where query.hostname="prevalence.test"]"#,
            r#"class_uid=1007 | where src_endpoint.ip IN [class_uid=4003 | table src_endpoint.ip]"#,
        ];

        for q in negative {
            let parsed = parse_query(q).unwrap_or_else(|e| panic!("failed to parse `{q}`: {e}"));
            assert!(
                !contains_prevalence_command(&parsed),
                "expected contains_prevalence_command=false for `{q}`"
            );
        }
    }
}
