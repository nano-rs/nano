// SPDX-License-Identifier: AGPL-3.0-or-later

//! Parse a detection rule's nPL query into a flat predicate list + pipe stages.
//!
//! NAN-501 — surfaces the structured AST so the Matches detail pane can render
//! "Rule conditions" as one row per predicate (field / op / value) instead of
//! the raw query string.
//!
//! The output is intentionally **lossy**: complex nested expressions
//! (And/Or trees, sub-searches, function-filters) are flattened into a flat
//! list of leaf predicates. We tag each predicate with `negated` (set when the
//! leaf is wrapped in a `NOT`) and a `connector` field describing how the
//! predicate joins to its neighbour ("AND" / "OR" / "NOT"). UI gets enough
//! signal to render meaningfully without us shipping the full AST.

use axum::{
    extract::{Path, State},
    Extension, Json,
};
use nanosiem_core::auth::permissions;
use nanosiem_core::query::{
    parse_query, Aggregation, Command, EvalExpression, PrettyPrint, Query, SearchExpr, Value,
};
use nanosiem_core::typeid::TypeIdParam;
use serde::Serialize;
use utoipa::ToSchema;

use crate::middleware::{ensure_permission, AuthContext};
use crate::{
    error::{ApiError, ErrorResponse},
    state::AppState,
};

/// Flattened nPL parse result for the Rule conditions card.
#[derive(Debug, Serialize, ToSchema)]
pub struct RulePredicatesResponse {
    /// Original raw query (echoed back so the UI can show a "raw" toggle).
    pub raw_query: String,
    /// Whether the parser succeeded. If false, only `raw_query` and `parse_error` are populated.
    pub parsed: bool,
    /// Parser error message if parsing failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parse_error: Option<String>,
    /// Leaf predicates from the search-term root, in source order.
    pub predicates: Vec<Predicate>,
    /// Pipe stages downstream of the search term (stats, where, sort, etc.).
    pub pipe_stages: Vec<PipeStage>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Predicate {
    /// Predicate kind. Determines which other fields are populated.
    pub kind: PredicateKind,
    /// Field name (when applicable). May be empty for keyword searches.
    pub field: Option<String>,
    /// Comparison operator string (e.g. "=", "!=", ">=", "LIKE", "IN").
    pub operator: Option<String>,
    /// Value rendered as a string (quoted if it would have been quoted in source).
    pub value: Option<String>,
    /// Multi-valued operands for IN-list and similar.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<String>,
    /// Whether the predicate is negated (e.g. inside a NOT).
    pub negated: bool,
    /// How this predicate joins to the previous one: "AND", "OR" — or null if first.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connector: Option<String>,
    /// Boolean nesting depth of this leaf: `None` at the top level, `1` inside
    /// one parenthesised / mixed AND-OR group, and so on. Lets the UI keep
    /// `(a OR b) AND c` grouped instead of reading it as `a OR b AND c`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_depth: Option<u32>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PredicateKind {
    /// Free-text keyword search (BM25).
    Keyword,
    /// `field op value` simple comparison.
    FieldFilter,
    /// `field IN (a, b, c)`.
    InList,
    /// `field IN [search ...]` subsearch — the subsearch isn't expanded here.
    InSubsearch,
    /// `function(args) op value` or `field op function(args)`.
    Function,
    /// Boolean function predicate (e.g. `isnull(field)`, `cidrmatch(...)`).
    BooleanFunction,
    /// Literal-vs-literal comparison (parameter expansion checks).
    Literal,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PipeStage {
    /// Command name for chip display ("stats", "where", "sort", etc.).
    pub command: String,
    /// Brief one-line argument summary (group-by fields, sort field, etc.).
    pub args: String,
}

/// Parse a detection rule's query into structured predicates + pipe stages.
#[utoipa::path(
    get,
    path = "/api/rules/{id}/predicates",
    tag = "detections",
    params(("id" = String, Path, description = "Detection rule ID")),
    responses(
        (status = 200, description = "Parsed predicate tree", body = RulePredicatesResponse),
        (status = 403, description = "Missing permission: detections:view", body = ErrorResponse),
        (status = 404, description = "Rule not found", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_rule_predicates(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<Json<RulePredicatesResponse>, ApiError> {
    ensure_permission(&auth, permissions::DETECTIONS_VIEW)?;

    super::crud::ensure_rule_visible(&state.pool, &auth, *id).await?;
    let rule = state.detection_service.get_rule(*id).await?;

    // Try to parse. If parsing fails, return the raw query with a parse_error
    // so the UI can fall back to showing the raw text without breaking.
    let parsed_query = match parse_query(&rule.query) {
        Ok(q) => q,
        Err(err) => {
            return Ok(Json(RulePredicatesResponse {
                raw_query: rule.query,
                parsed: false,
                parse_error: Some(err.to_string()),
                predicates: vec![],
                pipe_stages: vec![],
            }));
        }
    };

    let mut predicates: Vec<Predicate> = Vec::new();
    let mut pipe_stages: Vec<PipeStage> = Vec::new();
    walk_query(&parsed_query, &mut predicates, &mut pipe_stages, false, None);

    Ok(Json(RulePredicatesResponse {
        raw_query: rule.query,
        parsed: true,
        parse_error: None,
        predicates,
        pipe_stages,
    }))
}

/// Walk a query AST, appending search predicates and pipe stages in source order.
fn walk_query(
    q: &Query,
    predicates: &mut Vec<Predicate>,
    pipe_stages: &mut Vec<PipeStage>,
    negated: bool,
    connector: Option<&str>,
) {
    match q {
        Query::Search(expr) => {
            walk_search_expr(
                expr,
                predicates,
                WalkCtx {
                    negated,
                    connector,
                    depth: 0,
                    parent: None,
                },
            );
        }
        Query::Piped { source, command } => {
            walk_query(source, predicates, pipe_stages, negated, connector);
            pipe_stages.push(summarise_command(command));
        }
    }
}

/// Enclosing boolean connector of a sub-expression.
#[derive(Clone, Copy, PartialEq, Eq)]
enum BoolOp {
    And,
    Or,
}

/// Per-leaf context threaded through [`walk_search_expr`].
#[derive(Clone, Copy)]
struct WalkCtx<'a> {
    negated: bool,
    connector: Option<&'a str>,
    /// Boolean nesting depth (0 = top level).
    depth: u32,
    /// Connector of the enclosing And/Or, `None` at the top or just inside a
    /// group (so a group's own operator does not count twice).
    parent: Option<BoolOp>,
}

impl<'a> WalkCtx<'a> {
    /// Context for the children of an `op` node: entering an operator that
    /// differs from the enclosing one (an OR under an AND, or vice versa) is
    /// one level of grouping even when the source had no explicit parens.
    fn enter(self, op: BoolOp) -> Self {
        let depth = match self.parent {
            Some(parent) if parent != op => self.depth + 1,
            _ => self.depth,
        };
        Self {
            depth,
            parent: Some(op),
            ..self
        }
    }

    fn with_connector(self, connector: Option<&'a str>) -> Self {
        Self { connector, ..self }
    }
}

/// Walk a search expression, appending leaf predicates with appropriate connector tags.
fn walk_search_expr(expr: &SearchExpr, out: &mut Vec<Predicate>, ctx: WalkCtx<'_>) {
    let leaf = |kind: PredicateKind,
                field: Option<String>,
                operator: Option<String>,
                value: Option<String>,
                values: Vec<String>| Predicate {
        kind,
        field,
        operator,
        value,
        values,
        negated: ctx.negated,
        connector: ctx.connector.map(String::from),
        group_depth: (ctx.depth > 0).then_some(ctx.depth),
    };
    match expr {
        SearchExpr::And(a, b) => {
            let inner = ctx.enter(BoolOp::And);
            walk_search_expr(a, out, inner);
            walk_search_expr(b, out, inner.with_connector(Some("AND")));
        }
        SearchExpr::Or(a, b) => {
            let inner = ctx.enter(BoolOp::Or);
            walk_search_expr(a, out, inner);
            walk_search_expr(b, out, inner.with_connector(Some("OR")));
        }
        SearchExpr::Not(inner) => {
            // Flip negation; preserve the connector this NOT was joined with.
            walk_search_expr(
                inner,
                out,
                WalkCtx {
                    negated: !ctx.negated,
                    ..ctx
                },
            );
        }
        SearchExpr::Group(inner) => {
            // An explicit group under a connector is one level deeper; a
            // redundant top-level `( … )` is not. Either way the group's own
            // operator starts fresh.
            let depth = if ctx.parent.is_some() {
                ctx.depth + 1
            } else {
                ctx.depth
            };
            walk_search_expr(
                inner,
                out,
                WalkCtx {
                    depth,
                    parent: None,
                    ..ctx
                },
            );
        }
        SearchExpr::Keyword(kw) => out.push(leaf(
            PredicateKind::Keyword,
            None,
            None,
            Some(kw.clone()),
            vec![],
        )),
        SearchExpr::FieldFilter { field, op, value } => out.push(leaf(
            PredicateKind::FieldFilter,
            Some(field.clone()),
            Some(op.as_str().to_string()),
            Some(format_value(value)),
            vec![],
        )),
        // `lower(http_request.url.path) = "/admin"` — the function call is
        // the left-hand side, rendered as canonical nPL.
        SearchExpr::FunctionFilter {
            function,
            op,
            value,
        } => out.push(leaf(
            PredicateKind::Function,
            Some(format_eval_expr(function)),
            Some(op.as_str().to_string()),
            Some(format_value(value)),
            vec![],
        )),
        SearchExpr::FieldFunctionFilter {
            field,
            op,
            function,
        } => out.push(leaf(
            PredicateKind::Function,
            Some(field.clone()),
            Some(op.as_str().to_string()),
            Some(format_eval_expr(function)),
            vec![],
        )),
        SearchExpr::InList {
            field,
            values,
            negated: list_negated,
        } => out.push(leaf(
            PredicateKind::InList,
            Some(field.clone()),
            Some(if *list_negated { "NOT IN" } else { "IN" }.to_string()),
            None,
            values.iter().map(format_value).collect(),
        )),
        SearchExpr::InSubsearch {
            field,
            negated: sub_negated,
            ..
        } => out.push(leaf(
            PredicateKind::InSubsearch,
            Some(field.clone()),
            Some(if *sub_negated { "NOT IN" } else { "IN" }.to_string()),
            Some("[subsearch]".to_string()),
            vec![],
        )),
        // `cidr_match(src_endpoint.ip, "10.0.0.0/8")`, `(bytes_out > 10 * bytes_in)`.
        SearchExpr::BooleanFunction(function) | SearchExpr::EvalPredicate(function) => out.push(
            leaf(
                PredicateKind::BooleanFunction,
                None,
                None,
                Some(format_eval_expr(function)),
                vec![],
            ),
        ),
        SearchExpr::LiteralComparison { left, op, right } => out.push(leaf(
            PredicateKind::Literal,
            Some(left.clone()),
            Some(op.as_str().to_string()),
            Some(format_value(right)),
            vec![],
        )),
        // NAN-1580: IOC observable-anywhere term — summarized as an `ioc`
        // pseudo-field matching the literal value set (or the feed source).
        SearchExpr::IocMatch {
            values,
            feed,
            lookup,
        } => out.push(leaf(
            PredicateKind::InList,
            Some("ioc".to_string()),
            Some("MATCHES".to_string()),
            feed.as_ref()
                .map(|f| format!("{}(\"{}\")", f.name, f.arg))
                .or_else(|| lookup.as_ref().map(|l| format!("lookup(\"{}\")", l.table))),
            values.iter().map(format_value).collect(),
        )),
    }
}

/// Canonical one-line nPL for an eval expression / function call
/// (`lower(http_request.url.path)`, `cidr_match(src_endpoint.ip, "10.0.0.0/8")`).
fn format_eval_expr(expr: &EvalExpression) -> String {
    expr.pretty_print()
}

/// One-line summary of a pipe command for chip display.
fn summarise_command(cmd: &Command) -> PipeStage {
    match cmd {
        Command::Stats {
            aggregations,
            group_by,
        } => PipeStage {
            command: "stats".to_string(),
            args: stats_args(aggregations, group_by),
        },
        Command::Chart {
            aggregations,
            group_by,
        } => PipeStage {
            command: "chart".to_string(),
            args: stats_args(aggregations, group_by),
        },
        Command::StreamStats {
            aggregations,
            group_by,
            ..
        } => PipeStage {
            command: "streamstats".to_string(),
            args: stats_args(aggregations, group_by),
        },
        Command::Where { condition } => PipeStage {
            command: "where".to_string(),
            args: where_args(condition),
        },
        Command::Head { count } => PipeStage {
            command: "head".to_string(),
            args: count.to_string(),
        },
        Command::Tail { count } => PipeStage {
            command: "tail".to_string(),
            args: count.to_string(),
        },
        Command::Timechart { span, bins, .. } => PipeStage {
            command: "timechart".to_string(),
            args: match bins {
                Some(n) => format!("bins={n}"),
                None => format!("span={}s", span.as_secs()),
            },
        },
        Command::Table { fields } => PipeStage {
            command: "table".to_string(),
            args: fields
                .iter()
                .map(|f| f.name.clone())
                .collect::<Vec<_>>()
                .join(", "),
        },
        Command::Rename { mappings } => PipeStage {
            command: "rename".to_string(),
            args: mappings
                .iter()
                .map(|m| format!("{} → {}", m.from, m.to))
                .collect::<Vec<_>>()
                .join(", "),
        },
        // Everything else (eval, risk, lookup, sort, dedup, bin, rex,
        // prevalence, fields, fillnull, top, rare, …): the canonical nPL
        // rendering minus the leading verb, so no chip renders empty.
        other => {
            let command = command_name(other);
            PipeStage {
                args: pretty_command_args(other, &command),
                command,
            }
        }
    }
}

/// Longest `where` pill text; longer conditions end in `…`.
const WHERE_ARGS_MAX_CHARS: usize = 240;

/// Args of a command from its canonical nPL rendering: the verb is dropped
/// (it is already the chip label) and the rest capped like a `where` pill.
fn pretty_command_args(cmd: &Command, command: &str) -> String {
    let full = cmd.pretty_print();
    let rest = full
        .strip_prefix(command)
        .filter(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace))
        .unwrap_or(&full)
        .trim();
    cap_pill(rest)
}

fn cap_pill(full: &str) -> String {
    if full.chars().count() <= WHERE_ARGS_MAX_CHARS {
        return full.to_string();
    }
    let mut cut: String = full.chars().take(WHERE_ARGS_MAX_CHARS - 1).collect();
    cut.truncate(cut.trim_end().len());
    cut.push('…');
    cut
}

/// One-line `where` condition for the Pipeline pill: explicit `AND` / `OR`
/// connectors, parentheses only where precedence (AND binds tighter than OR)
/// or the source's own grouping needs them, capped at
/// [`WHERE_ARGS_MAX_CHARS`].
fn where_args(condition: &SearchExpr) -> String {
    cap_pill(&where_expr(condition, 0))
}

/// `parent` is the binding strength of the enclosing connector:
/// 0 = top level / inside parens, 1 = OR, 2 = AND, 3 = NOT.
fn where_expr(expr: &SearchExpr, parent: u8) -> String {
    let (strength, body) = match expr {
        SearchExpr::Or(l, r) => (1, format!("{} OR {}", where_expr(l, 1), where_expr(r, 1))),
        SearchExpr::And(l, r) => (2, format!("{} AND {}", where_expr(l, 2), where_expr(r, 2))),
        SearchExpr::Not(inner) => (3, format!("NOT {}", where_expr(inner, 3))),
        SearchExpr::Group(inner) => return format!("({})", where_expr(inner, 0)),
        leaf => return where_leaf(leaf),
    };
    if strength < parent {
        format!("({body})")
    } else {
        body
    }
}

fn where_leaf(expr: &SearchExpr) -> String {
    match expr {
        SearchExpr::FieldFilter { field, op, value } => {
            format!("{} {} {}", field, op.as_str(), where_value(value))
        }
        SearchExpr::InList {
            field,
            values,
            negated,
        } => format!(
            "{} {}IN ({})",
            field,
            if *negated { "NOT " } else { "" },
            values
                .iter()
                .map(where_value)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        SearchExpr::EvalPredicate(expr) | SearchExpr::BooleanFunction(expr) => {
            format_eval_expr(expr)
        }
        // Function filters, sub-searches, …: the canonical nPL rendering is
        // already a readable single line.
        other => other.pretty_print(),
    }
}

/// Strings are quoted so `status = "403"` and `status = 403` stay distinct.
fn where_value(v: &Value) -> String {
    match v {
        Value::String(s) => format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")),
        other => format_value(other),
    }
}

fn stats_args(aggs: &[Aggregation], group_by: &Option<Vec<String>>) -> String {
    let agg_names: Vec<String> = aggs
        .iter()
        .map(|a| {
            a.alias.clone().unwrap_or_else(|| {
                // `count()` reads as `count` on a chip; `dc(user.name)` keeps its arg.
                let agg = a.pretty_print();
                agg.strip_suffix("()").map(str::to_string).unwrap_or(agg)
            })
        })
        .collect();
    let mut s = agg_names.join(", ");
    if let Some(g) = group_by {
        if !g.is_empty() {
            s.push_str(" by ");
            s.push_str(&g.join(", "));
        }
    }
    s
}

/// Human-readable command name for the chip label.
///
/// Covers the common verbs analysts care about; everything else falls back to
/// a lowercased Debug-derived name (e.g. `Command::Mvexpand` → "mvexpand").
fn command_name(cmd: &Command) -> String {
    let s = match cmd {
        Command::Stats { .. } => "stats",
        Command::Chart { .. } => "chart",
        Command::StreamStats { .. } => "streamstats",
        Command::Where { .. } => "where",
        Command::Sort { .. } => "sort",
        Command::Head { .. } => "head",
        Command::Tail { .. } => "tail",
        Command::Timechart { .. } => "timechart",
        Command::Table { .. } => "table",
        Command::Rename { .. } => "rename",
        Command::Eval { .. } => "eval",
        Command::Lookup { .. } => "lookup",
        Command::InputLookup { .. } => "inputlookup",
        Command::Dedup { .. } => "dedup",
        Command::Fields { .. } => "fields",
        Command::Bin { .. } => "bin",
        Command::Top { .. } => "top",
        Command::Rare { .. } => "rare",
        Command::Rex { .. } => "rex",
        Command::Spath { .. } => "spath",
        Command::Asset { .. } => "asset",
        Command::Cloud { .. } => "cloud",
        Command::Risk { .. } => "risk",
        Command::Lateral { .. } => "lateral",
        Command::Prevalence { .. } => "prevalence",
        Command::Append { .. } => "append",
        Command::Join { .. } => "join",
        Command::Fillnull { .. } => "fillnull",
        Command::Reverse => "reverse",
        // Catch-all: lower-case the variant name. This covers Mvexpand, Sample,
        // EventStats, Sequence, Funnel, Anomaly, Format, Return, Transaction,
        // Tree, ResolveIdentity, Ai, Output, ZScore, Mad, etc.
        other => return format!("{:?}", other)
            .split_whitespace()
            .next()
            .unwrap_or("command")
            .to_lowercase(),
    };
    s.to_string()
}

/// Format a Value into a UI-friendly string (preserves quoting hints).
fn format_value(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => {
            if n.fract() == 0.0 {
                format!("{}", *n as i64)
            } else {
                format!("{}", n)
            }
        }
        Value::Bool(b) => b.to_string(),
        Value::Ip(ip) => ip.to_string(),
        Value::Regex(p) => format!("/{}/", p),
        Value::Interval(d, _) => format!("{}s", d.as_secs()),
    }
}

#[cfg(test)]
mod where_args_tests {
    use super::*;

    fn where_pill(query: &str) -> String {
        let parsed = parse_query(query).expect("query parses");
        let mut stages = Vec::new();
        let mut q = &parsed;
        while let Query::Piped { source, command } = q {
            stages.push(summarise_command(command));
            q = source;
        }
        let stage = stages
            .into_iter()
            .find(|s| s.command == "where")
            .expect("a where stage");
        stage.args
    }

    #[test]
    fn single_comparison() {
        assert_eq!(
            where_pill("class_uid=4002 | stats count as probe_hits by src_endpoint.ip | where probe_hits >= 4"),
            "probe_hits >= 4"
        );
    }

    #[test]
    fn compound_and_or() {
        assert_eq!(
            where_pill("* | stats count as denied_ops, dc(api.operation) as unique_ops by actor.user.name | where denied_ops >= 10 AND unique_ops >= 3"),
            "denied_ops >= 10 AND unique_ops >= 3"
        );
        assert_eq!(
            where_pill("* | stats count by src_endpoint.ip | where count > 100 OR count < 2"),
            "count > 100 OR count < 2"
        );
        assert_eq!(
            where_pill("* | stats count, dc(user.name) as users by src_endpoint.ip | where (count > 100 OR users > 5) AND count < 1000"),
            "(count > 100 OR users > 5) AND count < 1000"
        );
    }

    #[test]
    fn not_and_in() {
        assert_eq!(
            where_pill("* | where NOT status_id = 1"),
            "NOT status_id = 1"
        );
        assert_eq!(
            where_pill("* | where http_response.code IN (\"403\", \"404\")"),
            "http_response.code IN (\"403\", \"404\")"
        );
    }

    #[test]
    fn precedence_parens_for_synthetic_trees() {
        let leaf = |f: &str| SearchExpr::FieldFilter {
            field: f.to_string(),
            op: nanosiem_core::query::Comparator::Gte,
            value: Value::Number(1.0),
        };
        let or = SearchExpr::Or(Box::new(leaf("a")), Box::new(leaf("b")));
        let and = SearchExpr::And(Box::new(or.clone()), Box::new(leaf("c")));
        assert_eq!(where_args(&and), "(a >= 1 OR b >= 1) AND c >= 1");
        assert_eq!(
            where_args(&SearchExpr::Not(Box::new(and))),
            "NOT ((a >= 1 OR b >= 1) AND c >= 1)"
        );
        assert_eq!(
            where_args(&SearchExpr::Not(Box::new(leaf("a")))),
            "NOT a >= 1"
        );
    }

    #[test]
    fn long_conditions_are_capped() {
        let values: Vec<String> = (0..200).map(|i| format!("\"host-{i:04}\"")).collect();
        let pill = where_pill(&format!(
            "* | where device.hostname IN ({})",
            values.join(", ")
        ));
        assert_eq!(pill.chars().count(), WHERE_ARGS_MAX_CHARS);
        assert!(pill.starts_with("device.hostname IN (\"host-0000\""));
        assert!(pill.ends_with('…'));
    }
}

#[cfg(test)]
mod pass3_tests {
    use super::*;

    fn walk(query: &str) -> (Vec<Predicate>, Vec<PipeStage>) {
        let parsed = parse_query(query).expect("query parses");
        let mut predicates = Vec::new();
        let mut stages = Vec::new();
        walk_query(&parsed, &mut predicates, &mut stages, false, None);
        (predicates, stages)
    }

    fn stage(query: &str, command: &str) -> String {
        let (_, stages) = walk(query);
        stages
            .into_iter()
            .find(|s| s.command == command)
            .unwrap_or_else(|| panic!("no {command} stage in {query}"))
            .args
    }

    fn no_debug(s: &str) {
        for marker in ["FunctionCall", "Field(", "Literal(", "BinaryOp", "{ name"] {
            assert!(!s.contains(marker), "Rust Debug leaked into {s:?}");
        }
    }

    #[test]
    fn function_filters_render_as_npl() {
        let (preds, _) = walk(r#"class_uid=4002 lower(http_request.url.path)="/admin""#);
        let f = preds
            .iter()
            .find(|p| matches!(p.kind, PredicateKind::Function))
            .expect("function predicate");
        assert_eq!(f.field.as_deref(), Some("lower(http_request.url.path)"));
        assert_eq!(f.operator.as_deref(), Some("="));
        assert_eq!(f.value.as_deref(), Some("/admin"));

        let (preds, _) = walk(r#"cidr_match(src_endpoint.ip, "10.0.0.0/8")"#);
        let b = &preds[0];
        assert!(matches!(b.kind, PredicateKind::BooleanFunction));
        assert_eq!(
            b.value.as_deref(),
            Some(r#"cidr_match(src_endpoint.ip, "10.0.0.0/8")"#)
        );
        for p in &preds {
            no_debug(p.value.as_deref().unwrap_or_default());
            no_debug(p.field.as_deref().unwrap_or_default());
        }
    }

    #[test]
    fn synthetic_function_nodes_never_use_debug() {
        let call = EvalExpression::FunctionCall {
            name: "lower".into(),
            args: vec![EvalExpression::Field("http_request.url.path".into())],
        };
        let mut out = Vec::new();
        let ctx = WalkCtx {
            negated: false,
            connector: None,
            depth: 0,
            parent: None,
        };
        walk_search_expr(
            &SearchExpr::FieldFunctionFilter {
                field: "user.name".into(),
                op: nanosiem_core::query::Comparator::Eq,
                function: call.clone(),
            },
            &mut out,
            ctx,
        );
        walk_search_expr(&SearchExpr::EvalPredicate(call), &mut out, ctx);
        assert_eq!(out[0].value.as_deref(), Some("lower(http_request.url.path)"));
        assert_eq!(out[1].value.as_deref(), Some("lower(http_request.url.path)"));
        assert!(out.iter().all(|p| p.group_depth.is_none()));
    }

    #[test]
    fn grouped_or_inside_and_keeps_depth() {
        let (preds, _) = walk(r#"(status_id=1 OR status_id=2) AND class_uid=3002"#);
        assert_eq!(preds.len(), 3);
        assert_eq!(preds[0].group_depth, Some(1));
        assert_eq!(preds[1].group_depth, Some(1));
        assert_eq!(preds[1].connector.as_deref(), Some("OR"));
        assert_eq!(preds[2].group_depth, None);
        assert_eq!(preds[2].connector.as_deref(), Some("AND"));

        // Flat expressions and a redundant outer group stay at the top level.
        let (preds, _) = walk("class_uid=3002 status_id=2");
        assert!(preds.iter().all(|p| p.group_depth.is_none()));
        let (preds, _) = walk("(status_id=1 OR status_id=2)");
        assert!(preds.iter().all(|p| p.group_depth.is_none()));
    }

    #[test]
    fn synthetic_mixed_tree_without_parens_gets_depth() {
        let leaf = |f: &str| SearchExpr::FieldFilter {
            field: f.to_string(),
            op: nanosiem_core::query::Comparator::Eq,
            value: Value::Number(1.0),
        };
        let tree = SearchExpr::And(
            Box::new(SearchExpr::Or(Box::new(leaf("a")), Box::new(leaf("b")))),
            Box::new(leaf("c")),
        );
        let mut out = Vec::new();
        walk_search_expr(
            &tree,
            &mut out,
            WalkCtx {
                negated: false,
                connector: None,
                depth: 0,
                parent: None,
            },
        );
        let depths: Vec<_> = out.iter().map(|p| p.group_depth).collect();
        assert_eq!(depths, vec![Some(1), Some(1), None]);
    }

    #[test]
    fn group_depth_is_omitted_from_json_at_top_level() {
        let (preds, _) = walk("class_uid=3002");
        let json = serde_json::to_value(&preds[0]).unwrap();
        assert!(json.get("group_depth").is_none());
    }

    #[test]
    fn pipeline_stages_all_have_args() {
        let q = r#"class_uid=3002 status_id=2
            | eval host=lower(device.hostname)
            | where count > 5
            | stats count, dc(user.name) as users by src_endpoint.ip
            | sort -count
            | head 10
            | table src_endpoint.ip, count, users"#;
        let (_, stages) = walk(q);
        for s in &stages {
            assert!(!s.args.is_empty(), "empty args for {}", s.command);
            no_debug(&s.args);
        }
        assert_eq!(stage(q, "eval"), "host = lower(device.hostname)");
        assert_eq!(stage(q, "where"), "count > 5");
        assert_eq!(stage(q, "stats"), "count, users by src_endpoint.ip");
        assert_eq!(stage(q, "sort"), "-count");
        assert_eq!(stage(q, "head"), "10");
        assert_eq!(stage(q, "table"), "src_endpoint.ip, count, users");
    }

    #[test]
    fn risk_and_lookup_stages_have_args() {
        let risk = stage(
            "class_uid=3002 | stats count by user.name | risk score=40 entity=user.name",
            "risk",
        );
        assert_eq!(risk, "score=40 entity=user.name");
        no_debug(&risk);

        let lookup = stage(
            "class_uid=4001 | lookup threat_intel ip AS dst_endpoint.ip OUTPUT verdict",
            "lookup",
        );
        assert!(lookup.contains("threat_intel"), "{lookup}");
        no_debug(&lookup);
    }

    #[test]
    fn long_tail_commands_render_args() {
        for (q, cmd) in [
            ("* | dedup src_endpoint.ip", "dedup"),
            ("* | fields src_endpoint.ip, user.name", "fields"),
            ("* | top 5 process.name", "top"),
            ("* | rare process.name", "rare"),
            ("* | fillnull value=0 count", "fillnull"),
            ("* | tail 3", "tail"),
            ("* | rename user.name as account", "rename"),
            ("* | timechart span=1h count", "timechart"),
        ] {
            let args = stage(q, cmd);
            assert!(!args.is_empty(), "{q}");
            no_debug(&args);
        }
    }
}
