// SPDX-License-Identifier: AGPL-3.0-or-later

//! Structural OOM-risk AST analysis for nPL queries (NAN-224, NAN-1648, NAN-5620, NAN-5635, NAN-5660).
//!
//! Pure AST inspection shared between `sql_to_npl` (refusing unsearchable nPL)
//! and `nanosiem-core::search::query_processing`.

use crate::query::{
    AggFunc, BinaryOperator, Command, Comparator, EvalExpression, Query, SearchExpr, Value,
};

/// Describes why a query poses an OOM risk, enabling specific error messages.
#[derive(Debug, Clone, PartialEq)]
pub enum OomRisk {
    /// eventstats/streamstats without filters
    UnboundedWindowFunction,
    /// dedup without filters — materializes full dataset to deduplicate
    UnboundedDedup,
    /// reverse without a preceding head/tail — loads entire result set
    UnboundedReverse,
    /// transaction without filters — holds all events in memory
    UnboundedTransaction,
    /// anomaly without filters — scores every row in the window (NAN-1648)
    UnboundedAnomaly,
    /// values()/list() aggregation without filters — collects unbounded arrays
    UnboundedCollectAggregation,
    /// GROUP BY on a high-cardinality string field without filters
    HighCardinalityGroupBy { field: String },
    /// enrich-only prevalence without filters whose pushdown sorts the newest
    /// 1M full-width rows (no result window to push, no projection) (NAN-5660)
    UnboundedPrevalenceScan,
}

impl OomRisk {
    /// Human-readable error message for this risk.
    pub fn message(&self) -> String {
        match self {
            OomRisk::UnboundedWindowFunction => {
                "eventstats/streamstats requires search filters to avoid unbounded memory usage. \
                 Add a source_type filter or other search terms before the command."
                    .to_string()
            }
            OomRisk::UnboundedDedup => "dedup on an unfiltered search can exhaust memory (OOM). \
                 Add a source_type filter, search terms, or a | head before | dedup."
                .to_string(),
            OomRisk::UnboundedReverse => {
                "reverse on an unfiltered search loads the entire result set into memory. \
                 Add a | head or search filters before | reverse."
                    .to_string()
            }
            OomRisk::UnboundedTransaction => {
                "transaction on an unfiltered search can exhaust memory (OOM). \
                 Add a source_type filter or other search terms before | transaction."
                    .to_string()
            }
            OomRisk::UnboundedAnomaly => {
                "anomaly on an unfiltered search scores every event in the time range. \
                 Add a source_type filter or other search terms before | anomaly."
                    .to_string()
            }
            OomRisk::UnboundedCollectAggregation => {
                "values()/list() on an unfiltered search collects unbounded data per group. \
                 Add search filters or use dc() (distinct count) instead."
                    .to_string()
            }
            OomRisk::UnboundedPrevalenceScan => {
                "prevalence on an unfiltered search that cannot stop at the page (a where, sort or \
                 dedup after it, or a sort before it) buffers the newest events at full width and \
                 can exhaust memory (OOM). Add a source_type filter, search terms, or a | head \
                 before | prevalence, or end the search with | table <fields>."
                    .to_string()
            }
            OomRisk::HighCardinalityGroupBy { field } => {
                format!(
                    "stats ... by {field} on an unfiltered search groups by a high-cardinality field, \
                     causing unbounded memory usage. Add search filters or group by a lower-cardinality field."
                )
            }
        }
    }
}

/// Known high-cardinality fields that are essentially unique per row.
/// GROUP BY on these without filters causes unbounded memory.
const HIGH_CARDINALITY_FIELDS: &[&str] = &[
    "message",
    "command_line",
    "parent_command_line",
    "id",
    "process",
    "url",
    "file_path",
    "raw",
];

/// Detect OOM risks in a query. Returns the first risk found, or None if safe.
pub fn detect_oom_risk(query: &Query) -> Option<OomRisk> {
    oom_risk_sites(query).into_iter().next().map(|site| site.risk)
}

/// One structural OOM candidate: the risk, the command that raised it, the
/// (sub)query whose search stage feeds that command, and the command's index
/// in that (sub)query's pipeline (NAN-5635).
#[derive(Debug, Clone)]
pub struct OomRiskSite<'a> {
    pub risk: OomRisk,
    pub command: &'a Command,
    /// The pipeline the command belongs to: the top-level query or an
    /// append/join/IN subsearch.
    pub scope: &'a Query,
    /// Index of `command` in `scope`'s commands, in pipeline order.
    pub command_index: usize,
    /// The scope is (inside) a subsearch that reads another dataset than the
    /// request (`[dataset=… search …]`).
    pub foreign_dataset: bool,
}

/// NAN-5660: the structural candidate for the prevalence pushdown's newest-1M
/// scan.
pub fn prevalence_scan_site(query: &Query) -> Option<OomRiskSite<'_>> {
    let mut commands = Vec::new();
    collect_commands_in_order(query, &mut commands);
    let index = commands
        .iter()
        .position(|cmd| matches!(cmd, Command::Prevalence { .. }))?;
    let has_limit_before = commands[..index].iter().any(|cmd| {
        matches!(
            cmd,
            Command::Head { .. } | Command::Tail { .. } | Command::Sample { .. }
        )
    });
    if search_has_meaningful_filter(query) || has_limit_before {
        return None;
    }
    Some(OomRiskSite {
        risk: OomRisk::UnboundedPrevalenceScan,
        command: commands[index],
        scope: query,
        command_index: index,
        foreign_dataset: false,
    })
}

/// Every structural OOM candidate in the query, in the order
/// [`detect_oom_risk`] reports them (the first one is its answer).
pub fn oom_risk_sites(query: &Query) -> Vec<OomRiskSite<'_>> {
    let mut out = Vec::new();
    collect_oom_risk_sites(query, false, &mut out);
    out
}

fn collect_oom_risk_sites<'a>(
    query: &'a Query,
    foreign_dataset: bool,
    out: &mut Vec<OomRiskSite<'a>>,
) {
    let mut commands = Vec::new();
    collect_commands_in_order(query, &mut commands);

    let has_filter = search_has_meaningful_filter(query);

    let has_limit_before = |target_idx: usize| -> bool {
        commands[..target_idx].iter().any(|cmd| {
            matches!(
                cmd,
                Command::Head { .. } | Command::Tail { .. } | Command::Sample { .. }
            )
        })
    };
    let mut push = |risk: OomRisk, command: &'a Command, command_index: usize| {
        out.push(OomRiskSite {
            risk,
            command,
            scope: query,
            command_index,
            foreign_dataset,
        });
    };

    for (i, &cmd) in commands.iter().enumerate() {
        match cmd {
            Command::EventStats { .. } | Command::StreamStats { .. } => {
                if !has_filter && !has_limit_before(i) {
                    push(OomRisk::UnboundedWindowFunction, cmd, i);
                }
            }
            Command::Dedup { .. } => {
                if !has_filter && !has_limit_before(i) {
                    push(OomRisk::UnboundedDedup, cmd, i);
                }
            }
            Command::Reverse => {
                if !has_filter && !has_limit_before(i) {
                    push(OomRisk::UnboundedReverse, cmd, i);
                }
            }
            Command::Transaction { .. } => {
                if !has_filter && !has_limit_before(i) {
                    push(OomRisk::UnboundedTransaction, cmd, i);
                }
            }
            Command::Anomaly { .. } => {
                let has_agg_before = commands[..i].iter().any(|c| {
                    matches!(
                        c,
                        Command::Stats { .. } | Command::Chart { .. } | Command::Timechart { .. }
                    )
                });
                if !has_filter && !has_limit_before(i) && !has_agg_before {
                    push(OomRisk::UnboundedAnomaly, cmd, i);
                }
            }
            Command::Stats {
                aggregations,
                group_by,
            }
            | Command::Chart {
                aggregations,
                group_by,
            } => {
                if !has_filter && !has_limit_before(i) {
                    let has_collect = aggregations
                        .iter()
                        .any(|agg| matches!(agg.func, AggFunc::Values | AggFunc::List));
                    let high_cardinality = group_by.iter().flatten().find(|field| {
                        let lower = field.to_lowercase();
                        HIGH_CARDINALITY_FIELDS.iter().any(|&hc| hc == lower)
                    });
                    if has_collect {
                        push(OomRisk::UnboundedCollectAggregation, cmd, i);
                    } else if let Some(field) = high_cardinality {
                        push(
                            OomRisk::HighCardinalityGroupBy {
                                field: field.clone(),
                            },
                            cmd,
                            i,
                        );
                    }
                }
            }
            _ => {}
        }
    }

    for &cmd in &commands {
        match cmd {
            Command::Append { subsearch, .. } => {
                collect_oom_risk_sites(subsearch, foreign_dataset, out)
            }
            Command::Join {
                subsearch,
                subsearch_dataset,
                ..
            } => collect_oom_risk_sites(
                subsearch,
                foreign_dataset || subsearch_dataset.is_some(),
                out,
            ),
            _ => {}
        }
    }
    let mut in_subsearches = Vec::new();
    collect_in_subsearches_of_query(query, &mut in_subsearches);
    for (subsearch, own_dataset) in in_subsearches {
        collect_oom_risk_sites(subsearch, foreign_dataset || own_dataset, out);
    }
}

fn collect_in_subsearches_of_query<'a>(query: &'a Query, out: &mut Vec<(&'a Query, bool)>) {
    fn walk<'a>(expr: &'a SearchExpr, out: &mut Vec<(&'a Query, bool)>) {
        match expr {
            SearchExpr::InSubsearch {
                subsearch,
                subsearch_dataset,
                ..
            } => out.push((subsearch, subsearch_dataset.is_some())),
            SearchExpr::And(l, r) | SearchExpr::Or(l, r) => {
                walk(l, out);
                walk(r, out);
            }
            SearchExpr::Not(e) | SearchExpr::Group(e) => walk(e, out),
            _ => {}
        }
    }
    match query {
        Query::Search(expr) => walk(expr, out),
        Query::Piped { source, command } => {
            collect_in_subsearches_of_query(source, out);
            match command {
                Command::Where { condition } => walk(condition, out),
                Command::Transaction {
                    startswith,
                    endswith,
                    ..
                } => startswith
                    .iter()
                    .chain(endswith.iter())
                    .for_each(|e| walk(e, out)),
                Command::Sequence { conditions, .. } => {
                    conditions.iter().for_each(|e| walk(e, out))
                }
                Command::Funnel { steps, .. } => steps.iter().for_each(|(_, e)| walk(e, out)),
                _ => {}
            }
        }
    }
}

fn search_has_meaningful_filter(query: &Query) -> bool {
    match query {
        Query::Search(expr) => search_expr_has_filter(expr),
        Query::Piped { source, .. } => search_has_meaningful_filter(source),
    }
}

fn search_expr_has_filter(expr: &SearchExpr) -> bool {
    match expr {
        SearchExpr::Keyword(kw) => kw != "*",
        SearchExpr::FieldFilter { op, .. } => !matches!(
            op,
            Comparator::Ne
                | Comparator::NotRegex
                | Comparator::NotLike
                | Comparator::NotContains
                | Comparator::NotStartsWith
                | Comparator::NotEndsWith
        ),
        SearchExpr::And(left, right) => {
            search_expr_has_filter(left) || search_expr_has_filter(right)
        }
        SearchExpr::Or(left, right) => {
            search_expr_has_filter(left) && search_expr_has_filter(right)
        }
        SearchExpr::Not(_) => false,
        SearchExpr::Group(inner) => search_expr_has_filter(inner),
        SearchExpr::BooleanFunction { .. } => true,
        SearchExpr::EvalPredicate(expression) => eval_predicate_has_filter(expression),
        _ => false,
    }
}

fn eval_predicate_has_filter(expression: &EvalExpression) -> bool {
    let EvalExpression::BinaryOp { left, op, right } = expression else {
        return false;
    };
    if !matches!(
        op,
        BinaryOperator::Gt | BinaryOperator::Lt | BinaryOperator::Gte | BinaryOperator::Lte
    ) {
        return false;
    }

    (distinct_field_difference(left) && finite_numeric_literal(right))
        || (finite_numeric_literal(left) && distinct_field_difference(right))
}

fn distinct_field_difference(expression: &EvalExpression) -> bool {
    matches!(
        expression,
        EvalExpression::BinaryOp {
            left,
            op: BinaryOperator::Sub,
            right,
        } if matches!(
            (&**left, &**right),
            (EvalExpression::Field(left), EvalExpression::Field(right))
                if crate::query::normalize_field_name(left)
                    != crate::query::normalize_field_name(right)
        )
    )
}

fn finite_numeric_literal(expression: &EvalExpression) -> bool {
    matches!(expression, EvalExpression::Literal(Value::Number(value)) if value.is_finite())
}

/// NAN-1635 (finding 2.3): does the query's WHERE carry per-row filters beyond
/// the time bounds and the injected `source_type != "<internal>"` exclusion?
pub fn query_has_per_row_filters(query: &Query) -> bool {
    fn is_match_all_baseline(expr: &SearchExpr) -> bool {
        match expr {
            SearchExpr::Keyword(kw) => kw == "*",
            SearchExpr::Group(inner) => is_match_all_baseline(inner),
            SearchExpr::And(left, right) => {
                is_match_all_baseline(left) && is_match_all_baseline(right)
            }
            SearchExpr::FieldFilter {
                field,
                op: Comparator::Ne,
                ..
            } => field == "source_type" || field == "sourcetype",
            _ => false,
        }
    }
    match query {
        Query::Search(expr) => !is_match_all_baseline(expr),
        Query::Piped { source, command } => {
            query_has_per_row_filters(source)
                || matches!(
                    command,
                    Command::Where { .. } | Command::Dedup { .. } | Command::Sample { .. }
                )
        }
    }
}

fn collect_commands_in_order<'a>(query: &'a Query, commands: &mut Vec<&'a Command>) {
    match query {
        Query::Search(_) => {}
        Query::Piped { source, command } => {
            collect_commands_in_order(source, commands);
            commands.push(command);
        }
    }
}
