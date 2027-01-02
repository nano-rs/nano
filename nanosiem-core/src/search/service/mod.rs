// SPDX-License-Identifier: AGPL-3.0-or-later

//! Search execution service
//!
//! This module provides the SearchService which:
//! - Executes piped queries by parsing and generating SQL
//! - Executes raw SQL queries (SELECT only)
//! - Calculates field statistics from results
//! - Supports UDM field querying across sources
//! - Enriches results with lookup table data
//! - Executes log search on ClickHouse (PostgreSQL is metadata-only)
//! - Supports prevalence filtering and enrichment

use std::time::Instant;
use tracing::{debug, info, instrument, warn};

use crate::db::dual_pool::TableNames;
use crate::db::DualPool;
use crate::extensions::{AiClient, CloudRiskProvider, NoopAiClient, NoopCloudRiskProvider};
use crate::lookup::LookupService;
use crate::prevalence::{PrevalenceData, PrevalenceService, TimeWindow as PrevalenceTimeWindow};
use crate::query::{
    analyze_query_cost, parse_query, AggFunc, BinSpan, ClickHouseSqlGenerator, Command, ParseError,
    PrevalenceField, PrevalenceOperator, PrevalenceThreshold,
    PrevalenceTimeWindow as AstTimeWindow, Query, TimeRange, WarningSeverity, WindowType,
};
use crate::udm::UdmField;

use super::config::{SearchBackend, SearchConfig};
use super::evaluator::helpers::{escape_like_pattern, escape_sql_string};
use super::execution::{
    escape_question_marks_in_strings, validate_duckdb_sql_query, validate_sql_query,
    ClickHouseExecutor, SqlExecutor,
};
use super::processing::{
    apply_inputlookup_enrichment, apply_lookup_enrichment, apply_post_prevalence_commands,
    apply_post_prevalence_commands_with_limit, validate_lookup_tables,
};
use super::query_processing::{
    apply_auto_sort, extract_ai_command, extract_asset_command,
    extract_baseline_command, extract_asset_identifier_from_query, extract_base_query,
    extract_cloud_command,
    extract_inputlookup_commands, extract_lateral_command, extract_lookup_commands,
    extract_post_ai_commands, extract_post_inputlookup_commands, extract_post_lateral_commands,
    extract_funnel_command, extract_post_prevalence_commands, extract_prevalence_commands,
    extract_tree_command, has_aggregation_before_prevalence,
    has_only_simple_post_prevalence_commands, query_has_aggregation, query_has_per_row_filters,
    strip_ai_and_after, strip_inputlookup_and_after, strip_lateral_and_after,
    strip_post_prevalence_commands,
    strip_prevalence_and_after, AssetCommandInfo, CloudCommandInfo, FunnelCommandInfo,
    InputLookupCommandInfo, LookupCommandInfo, PrevalenceCommandInfo, TreeCommandInfo,
};
use super::types::*;
use crate::inputlookup::InputLookupService;

// Re-export parent sibling modules so submodules can access them via `super::`
// Note: `streaming` is not re-exported here because it conflicts with our local `streaming` submodule.
// Submodules that need search::streaming types should use `crate::search::streaming::*` directly.
pub(super) use super::admission;
pub(super) use super::execution;
pub(super) use super::jobs;

mod ai_pipe_guard;
mod asset;
pub use asset::{
    host_matches_family, is_builtin_service_account, is_non_routable_asset_ip,
    is_placeholder_asset_value, user_matches_principal, DimensionFirst, EntityActivityBucket,
};
mod baseline;
pub mod asset_dossier;
mod cloud;
pub mod cloud_dossier;
pub mod cloud_overview;
mod core_search;
mod field_queries;
pub use field_queries::{
    dynamic_field_names_for_predicate, queryable_table_columns, DynamicFieldBucket,
    DynamicFieldInventory, FieldStatsOutcome, InventoryGap,
};
mod funnel_view;
pub mod deep_scan;

/// NAN-1506: row cap for the bulk field-stats scan (shared by the standalone
/// `/api/search/field-stats` companion and the inline parallel companion in
/// `core_search`). topK/uniq over many columns is a full-window scan otherwise
/// (Saturn: 12.6s for 20 columns over a 24h / 22M-row window; timeout for the
/// full inventory). 100k rows brings it to ~0.1s. Windows with ≤ this many
/// matching rows are byte-identical (the LIMIT doesn't truncate), so tight
/// searches stay exact; larger windows become a fast PK-order sample. Per-field
/// drill-in (`get_field_values`) stays exact and unbounded.
pub(crate) const FIELD_STATS_ROW_CAP: usize = 100_000;

/// Hard ceiling for rows produced by an SQL aggregation before caller-facing
/// pagination. This is deliberately separate from `SearchRequest.limit`: the
/// former bounds high-cardinality grouped output, while the latter selects a
/// page from within that bounded output.
pub(super) const AGGREGATE_OUTPUT_CAP: usize = 1_000_000;
mod histogram;
#[cfg(test)]
mod histogram_tests;
mod ioc_lookup_resolve;
mod lateral;
mod metrics_routing;
mod oom_admission;
mod lateral_graph;
mod otel;
mod prevalence_join;
mod prevalence_page_rescue;
mod prevalence_processing;
mod prevalence_scan;
mod retro;
mod risk_origins;
mod sql_execution;
pub use sql_execution::RawSqlAuditAccess;
#[doc(hidden)]
pub use prevalence_join::prevalence_where_sql;
mod streaming;
#[cfg(test)]
mod regex_numeric_field_tests;
mod timechart;
mod tree_view;
mod window_clamp;

/// Crate-public re-exports of the source-scope predicate builders (NAN-1801,
/// P3; NAN-5793). Hand-built ClickHouse "side-door" SQL in other crates
/// (identity API, prevalence, telemetry, AI) renders a caller's deny-set with
/// [`source_scope_bound_predicate`] and binds it with [`bind_source_scope`]:
/// the denied names travel as a server-side `Array(String)` parameter, never
/// SQL text. [`source_scope_literal_predicate`] is only for PostgreSQL and
/// nPL-generated SQL (see its docs).
pub use lateral::{
    bind_source_scope, source_scope_bound_predicate, source_scope_param_predicate,
    source_scope_param_values, source_scope_literal_predicate, SourceScopedClient,
    SOURCE_SCOPE_DENY_PARAM,
};

/// Determine the display type for a query based on its commands
///
/// This inspects the AST to determine the appropriate display type:
/// - Visualization commands (timechart, top, rare, etc.) set their specific type
/// - Aggregation commands (stats, chart) result in Table display
/// - Formatting commands (sort, head, tail) after aggregation still show Table
/// - Raw event queries show Events display
fn determine_display_type(query: &Query) -> DisplayType {
    // First, find the "semantic" terminal command - the command that determines
    // what kind of data we're displaying, ignoring formatting commands like sort/head/tail
    let semantic_command = get_semantic_terminal_command(query);

    match semantic_command {
        Some(Command::Timechart { .. }) => DisplayType::Timechart,
        Some(Command::Top { .. }) | Some(Command::Rare { .. }) => DisplayType::RankedBar,
        Some(Command::Transaction { .. }) => DisplayType::Transaction,
        Some(Command::Sequence { .. }) | Some(Command::Funnel { .. }) => DisplayType::Flow,
        Some(Command::Tree { .. }) => DisplayType::Tree,
        Some(Command::Asset { .. }) => DisplayType::Asset,
        Some(Command::Cloud { .. }) => DisplayType::Cloud,
        Some(Command::Lateral { .. }) => DisplayType::Lateral,
        Some(Command::Services) => DisplayType::Services,
        Some(Command::Service { .. }) => DisplayType::Service,
        Some(Command::Trace { .. }) => DisplayType::Trace,
        Some(Command::Metric { .. }) => DisplayType::Metric,
        Some(Command::Retro { .. }) => DisplayType::Retro,
        Some(Command::Baseline { .. }) => DisplayType::Baseline,
        Some(Command::Stats { .. })
        | Some(Command::Chart { .. })
        | Some(Command::EventStats { .. })
        | Some(Command::Anomaly { .. }) => DisplayType::Table,
        Some(Command::Table { .. }) => {
            // `| table` explicitly requests tabular display regardless of aggregation
            DisplayType::Table
        }
        _ => {
            // Check if there's any aggregation in the query - if so, show as Table
            // This handles cases like `| stats ... | sort ...` where terminal is sort
            if has_aggregation_in_query(query) {
                DisplayType::Table
            } else {
                DisplayType::Events
            }
        }
    }
}

/// The search kill set (NAN-1428). Every derived companion id is built from
/// `CompanionQuery` in `search::companion_query_id` (NAN-5723).
pub(crate) use crate::search::companion_query_id::all_query_ids;

/// Whether the UI renders the histogram timeline for this display type
/// (NAN-1429).
///
/// Mirrors the gate in `nanosiem-web/src/pages/Search.tsx` (the
/// `<TimelineVisualization>` render condition): tree, asset, cloud, and
/// lateral views ship their own visualizations; timechart / ranked_bar / flow
/// render their own charts. For those, the histogram companion's full-window
/// scan was computed and then discarded — so the backend skips it entirely.
/// Events, Table (trailing `stats`), and Transaction DO render the timeline.
fn display_type_renders_timeline(display_type: DisplayType) -> bool {
    matches!(
        display_type,
        DisplayType::Events | DisplayType::Table | DisplayType::Transaction
    )
}

/// Page directives that emit a synthetic single-row marker (no ClickHouse scan)
/// and let the frontend fetch detail from a companion endpoint. This is the ONE
/// list — referenced by both the `core_search` short-circuit (which builds the
/// marker) and the streaming router (which keeps these off the incremental-row
/// path). Add a new marker page here only.
///
/// NAN-1580: `retro` originally slipped through the streaming path because these
/// two sites hand-rolled this list independently and only one was updated.
/// (Asset/cloud/lateral/tree are deliberately NOT here — they render richer
/// dossier fast-paths, detected via their own `extract_*_command` flags.)
pub(super) fn is_command_page_marker(display_type: DisplayType) -> bool {
    matches!(
        display_type,
        DisplayType::Services
            | DisplayType::Service
            | DisplayType::Trace
            | DisplayType::Metric
            | DisplayType::Retro
    )
}

/// Whether a search request can touch the derived `risk` dataset (NAN-1798
/// P2) — directly (`dataset=risk`) or through a `[dataset=risk …]` subsearch
/// bracket. The bracket check is a cheap textual pre-filter (the parser only
/// accepts the literal `dataset=` token form); a false positive — e.g. the
/// text inside a quoted string — only costs an optimization (prevalence
/// pushdown skip / an unused risk config attach), never correctness.
/// Does this request read the derived `signals` dataset (NAN-5612)? Decided
/// from the request's dataset, the query's leading `dataset=` selector (as
/// the service resolves it when the request names none), and the PARSED query:
/// any subsearch whose own dataset is `signals`, at any depth. A field filter
/// that merely contains the text (`event.dataset=signalsciences.waf`,
/// `dataset=signal_sciences`) is not a dataset selector and does not count.
/// An unparseable query falls back to a token-boundary text match (fail
/// closed: the caller gets a parse error from the search anyway).
pub fn touches_signals_dataset(dataset: Option<&str>, raw_query: &str) -> bool {
    touches_signals_dataset_parsed(dataset, raw_query, crate::query::parse_query(raw_query).ok().as_ref())
}

/// Like [`touches_signals_dataset`] but reuses an already-parsed nPL AST (`CP-12`)
/// instead of re-running `parse_query` on the hot search path.
pub fn touches_signals_dataset_parsed(
    dataset: Option<&str>,
    raw_query: &str,
    parsed: Option<&crate::query::Query>,
) -> bool {
    use crate::query::Dataset;
    let explicit = dataset.map(str::trim).filter(|d| !d.is_empty());
    if explicit.and_then(|d| Dataset::from_selector(d).ok()) == Some(Dataset::Signals) {
        return true;
    }
    if explicit.is_none() {
        if let Ok((_, Some(d))) =
            crate::search::query_processing::resolve_dataset_selector(raw_query, None)
        {
            if Dataset::from_selector(&d).ok() == Some(Dataset::Signals) {
                return true;
            }
        }
    }
    match parsed {
        Some(ast) => query_selects_dataset(ast, Dataset::Signals),
        None => signals_token_in_text(raw_query),
    }
}

/// A `dataset=signal[s]` token at a token boundary (start, whitespace, `[`,
/// `|` or `(` before it; not part of a longer word after it).
fn signals_token_in_text(raw: &str) -> bool {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| regex::Regex::new(r"(?i)(^|[\s\[|(])dataset=signals?($|[\s\]|)])").expect("static regex"))
        .is_match(raw)
}

/// Does any subsearch in `query` (at any depth) select `target`?
#[doc(hidden)]
pub fn query_selects_dataset(query: &crate::query::Query, target: crate::query::Dataset) -> bool {
    use crate::query::{Command, Query, SearchExpr};
    fn expr(e: &SearchExpr, t: crate::query::Dataset) -> bool {
        match e {
            SearchExpr::InSubsearch { subsearch, subsearch_dataset, .. } => {
                *subsearch_dataset == Some(t) || query_selects_dataset(subsearch, t)
            }
            SearchExpr::And(l, r) | SearchExpr::Or(l, r) => expr(l, t) || expr(r, t),
            SearchExpr::Not(i) | SearchExpr::Group(i) => expr(i, t),
            _ => false,
        }
    }
    match query {
        Query::Search(e) => expr(e, target),
        Query::Piped { source, command } => {
            query_selects_dataset(source, target)
                || match command {
                    Command::Join { subsearch, subsearch_dataset, .. } => {
                        *subsearch_dataset == Some(target) || query_selects_dataset(subsearch, target)
                    }
                    Command::Append { subsearch, .. } => query_selects_dataset(subsearch, target),
                    Command::Where { condition } => expr(condition, target),
                    Command::Transaction { startswith, endswith, .. } => {
                        startswith.as_ref().is_some_and(|e| expr(e, target))
                            || endswith.as_ref().is_some_and(|e| expr(e, target))
                    }
                    Command::Sequence { conditions, .. } => conditions.iter().any(|c| expr(c, target)),
                    Command::Funnel { steps, .. } => steps.iter().any(|(_, c)| expr(c, target)),
                    _ => false,
                }
        }
    }
}

/// Test-only: a `SearchService` that renders SQL but never connects (the
/// golden-corpus constructor), for tests outside this module.
#[cfg(test)]
pub(crate) fn sql_only_service_for_tests(profile: &str) -> SearchService {
    npl_golden_corpus_tests::sql_only_service(profile)
}

/// NAN-5612: THE detections-dataset permission check. Every nPL path of the
/// search service runs it next to the source gate
/// ([`enforce_viewer_scope`](crate::search::query_processing::enforce_viewer_scope)),
/// so every caller (Search, dashboards, saved searches, reports, AI tools)
/// gets it whether or not its handler checks too.
pub fn check_dataset_access(
    scope: &crate::auth::ScopeSet,
    dataset: Option<&str>,
    raw_query: &str,
) -> Result<(), SearchError> {
    if scope.signals_denied() && touches_signals_dataset(dataset, raw_query) {
        return Err(SearchError::Forbidden(SIGNALS_FORBIDDEN.to_string()));
    }
    Ok(())
}

/// The message a caller without `detections:view` gets for `dataset=signals`.
pub const SIGNALS_FORBIDDEN: &str =
    "Searching dataset=signals (detections that fired) requires the detections:view permission";

pub(super) fn touches_risk_dataset(dataset: Option<&str>, raw_query: &str) -> bool {
    crate::query::Dataset::parse_optional(dataset).ok() == Some(crate::query::Dataset::Risk)
        || raw_query.to_ascii_lowercase().contains("dataset=risk")
}

/// Input-side field-name validation for the nPL request path (NAN-1354).
///
/// Runs after parse and before SQL generation so a malformed or typo'd field
/// reference is rejected with guidance instead of reaching codegen (which escapes
/// it anyway) or ClickHouse (which fails opaquely). This is the second line of
/// defense behind the generators' escaping — a defense-in-depth gate, not the
/// sole protection.
///
/// Permissive by design: unknown ext-JSON fields and OCSF-dotted names pass;
/// only names that closely resemble a UDM field (likely typos) or that fail the
/// safe-format check are rejected. Output aliases (eval/rename/spath targets) are
/// not format-checked here — codegen escaping owns their safety.
///
/// Profile-aware (NAN-1380): the active schema profile is consulted so a real
/// column of the active schema (e.g. a promoted OCSF dotted column one edit
/// away from a UDM name, `user.name` vs `user_name`) is never flagged as a typo.
pub(crate) fn validate_query_field_names(
    query: &Query,
    profile: &dyn crate::schema::SchemaProfile,
) -> Result<(), SearchError> {
    // NAN-2019: reject a zero timechart span / bin span / bin hop here — this runs
    // on every search path (core_search / streaming / explain), so all paths get a
    // clean 400 instead of the SQL-pushdown path emitting `INTERVAL 0` and coming
    // back as a ClickHouse 500. The bin-hop codegen guard (NAN-2010/F22) and the
    // timechart in-memory guard (F28) stay as defense-in-depth for non-search
    // codegen paths (saved rules, dashboards).
    validate_time_spans(query)?;

    if let Some(err) =
        crate::query::validation::validate_query_fields_with_profile(query, Some(profile))
            .into_iter()
            .next()
    {
        return Err(SearchError::FieldNotFound {
            field: err.field_name,
            suggestions: err.suggestions,
            message: err.message,
        });
    }
    Ok(())
}

/// NAN-5634: an unknown-field error for a UDM-semantic name the active schema
/// spells differently (`bytes_in` on OCSF is `traffic.bytes_in`) suggests the
/// native name. ClickHouse reports what the generated SQL referenced, so its
/// own suggestions (if any) never know the schema's spelling; a name the
/// schema already spells that way, or one it has no column for, is unchanged.
pub(crate) fn suggest_native_field(
    error: SearchError,
    profile: &dyn crate::schema::SchemaProfile,
) -> SearchError {
    let SearchError::FieldNotFound { field, mut suggestions, message } = error else {
        return error;
    };
    let native = profile
        .display_field_name(&field)
        .filter(|native| !native.eq_ignore_ascii_case(&field));
    let Some(native) = native else {
        return SearchError::FieldNotFound { field, suggestions, message };
    };
    suggestions.retain(|s| !s.eq_ignore_ascii_case(&native));
    suggestions.insert(0, native);
    let message = match message.strip_suffix(" does not exist in the data.") {
        Some(head) => format!("{head} does not exist in the data"),
        None => message,
    };
    SearchError::FieldNotFound { field, suggestions, message }
}

/// Reject non-positive `timechart` / `bin` spans and `bin` hop advances before
/// they reach SQL generation or ClickHouse (NAN-2019). A zero span becomes
/// `INTERVAL 0` / a divide-by-zero — a clean validation error is far better than
/// a ClickHouse 500 or a panic. Walks the piped command chain.
fn validate_time_spans(query: &Query) -> Result<(), SearchError> {
    let err = |m: &str| Err(SearchError::SqlValidationError(m.to_string()));
    let mut node = query;
    while let Query::Piped { source, command } = node {
        match command {
            Command::Timechart { span, .. } if span.is_zero() => {
                return err("timechart span must be greater than 0");
            }
            Command::Bin {
                span, window_type, ..
            } => {
                match span {
                    BinSpan::Time(d) if d.is_zero() => return err("bin span must be greater than 0"),
                    BinSpan::Numeric(n) if *n <= 0.0 => {
                        return err("bin span must be greater than 0")
                    }
                    BinSpan::Bins(0) => {
                        return err("bin bins must be greater than 0");
                    }
                    _ => {}
                }
                if let WindowType::Hop { advance } = window_type {
                    if advance.is_zero() {
                        return err("bin hop must be greater than 0");
                    }
                }
            }
            _ => {}
        }
        node = source;
    }
    Ok(())
}

/// Get the semantic terminal command, skipping formatting commands like sort/head/tail
/// This finds the command that determines what kind of data we're displaying
pub(super) fn get_semantic_terminal_command(query: &Query) -> Option<&Command> {
    match query {
        Query::Search(_) => None,
        Query::Piped { command, source } => {
            // If the terminal command is a formatting command, look at the source
            if is_formatting_command(command) {
                get_semantic_terminal_command(source)
            } else {
                Some(command)
            }
        }
    }
}

/// Check if a command is a "formatting" command that doesn't change the data type
/// These commands modify display/order but don't change whether we're showing
/// events, aggregated table, chart, etc.
fn is_formatting_command(command: &Command) -> bool {
    matches!(
        command,
        Command::Sort { .. } |
        Command::Head { .. } |
        Command::Tail { .. } |
        Command::Reverse |
        Command::Dedup { .. } |
        Command::Rename { .. } |
        Command::Fields { .. } |
        Command::Where { .. } |  // Row filtering doesn't change display type
        Command::Eval { .. } |   // Adding computed columns doesn't change display type
        Command::Ai { .. } // AI enrichment doesn't change display type
    )
}

/// Normalize field name for column order (matches clickhouse_sql_gen::normalize_field_name)
fn normalize_column_name(field: &str) -> &str {
    match field {
        "_time" => "timestamp",
        "sourcetype" => "source_type",
        _ => field,
    }
}

/// Extract column order from the table command if present
fn get_column_order(query: &Query) -> Option<Vec<String>> {
    // Walk the full pipeline to collect columns from stats + eval + table commands
    let mut columns: Vec<String> = Vec::new();
    collect_column_order_recursive(query, &mut columns);

    if columns.is_empty() {
        return None;
    }
    Some(columns)
}

/// Recursively collect column order from the query pipeline.
/// Stats/Chart produce group_by fields + aggregation aliases.
/// Eval adds computed fields. Table overrides everything.
fn collect_column_order_recursive(query: &Query, columns: &mut Vec<String>) {
    match query {
        Query::Search(_) => {}
        Query::Piped { source, command } => {
            collect_column_order_recursive(source, columns);
            match command {
                Command::Table { fields } => {
                    // Table overrides all previous columns
                    columns.clear();
                    columns.extend(fields.iter().map(|f| {
                        f.alias
                            .clone()
                            .unwrap_or_else(|| normalize_column_name(&f.name).to_string())
                    }));
                }
                Command::Stats { aggregations, group_by }
                | Command::Chart { aggregations, group_by } => {
                    // Stats resets columns to: group_by fields + aggregation result names
                    columns.clear();
                    if let Some(gb) = group_by {
                        columns.extend(gb.iter().cloned());
                    }
                    for agg in aggregations {
                        let name = if let Some(a) = agg.alias.as_ref() {
                            a.clone()
                        } else if agg.field.is_none() && agg.func == AggFunc::Count {
                            "count".to_string()
                        } else if matches!(agg.func, AggFunc::Values | AggFunc::List) {
                            if let Some(field) = agg.field.as_ref() {
                                format!("{}_{}", agg.func.as_str(), field)
                            } else {
                                agg.func.as_str().to_string()
                            }
                        } else {
                            agg.func.as_str().to_string()
                        };
                        columns.push(name);
                    }
                }
                Command::Eval { assignments } => {
                    // Eval adds new computed columns (if not already present)
                    for assignment in assignments {
                        if !columns.contains(&assignment.field) {
                            columns.push(assignment.field.clone());
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

/// Whether the query's result rows are grouped buckets — one row per distinct
/// value of the grouping dimensions, as produced by `stats`/`chart`/`timechart`
/// `by …`, or by `top`/`rare`.
///
/// Those dimension columns carry each row's identity, so they must survive
/// result serialization even when empty. The executor otherwise prunes empty
/// columns to keep payloads small, which is right for a raw event — most of the
/// 75+ UDM columns are empty on any given event — but on a grouped row it
/// deletes the group-by key itself. The "no user" bucket of `stats count by
/// user` arrives as a bare `{"count": 634}`, indistinguishable from a grand
/// total; and grouping by a field that exists nowhere yields exactly one such
/// bucket, so a meaningless query answers with a confident number and no error
/// (NAN-1848).
///
/// Deliberately an AST question, not a SQL-text one. `eventstats … by user`
/// groups in a subquery but returns wide raw events through it, and `dedup`
/// likewise — sniffing the generated SQL for `GROUP BY` would stop pruning
/// those, bloating every row with all 75+ mostly-empty UDM columns.
///
/// True as soon as *any* command in the pipeline groups, not just the terminal
/// one: nothing downstream can un-aggregate those buckets back into raw events,
/// so `stats count by user | table user, count` and `… | rename user as who`
/// still deliver buckets, and their keys must survive. Because this only decides
/// whether to prune — never what to name anything — it needs no knowledge of how
/// a later command reshapes the columns.
pub(super) fn query_produces_grouped_rows(query: &Query) -> bool {
    match query {
        Query::Search(_) => false,
        Query::Piped { source, command } => {
            command_groups_rows(command) || query_produces_grouped_rows(source)
        }
    }
}

/// NAN-5634: `| cloud` builds the cloud investigation view over the events of
/// the search in front of it, so it must end the search. A command after it
/// (`| cloud service | stats count() by cloud_service`) became part of the
/// view's base query, and the view then read event columns from the stats
/// output: an opaque 400 "Field 'cloud.provider' does not exist in the data".
pub(super) fn cloud_view_is_last(query: &Query) -> Result<(), SearchError> {
    let Query::Piped { source, command } = query else {
        return Ok(());
    };
    if matches!(command, Command::Cloud { .. }) {
        return Ok(());
    }
    let mut node = source.as_ref();
    while let Query::Piped { source, command } = node {
        if matches!(command, Command::Cloud { .. }) {
            return Err(SearchError::SqlValidationError(
                "`| cloud` builds the cloud investigation view and must be the last command of \
                 the search. Remove the commands after it, or drop `| cloud` to run them over \
                 the events directly (for example `* | stats count() by cloud_service`)."
                    .to_string(),
            ));
        }
        node = source;
    }
    Ok(())
}

/// NAN-5634: whether `query` is a `join` pipeline whose main side still hands
/// on raw event rows: a `join` plus only row filters, limits, orderings and
/// per-row enrichers (allowlist). The subsearch may aggregate; the joined
/// output is still one row per matching event, so the executor must page it
/// as raw rows (see `ClickHouseExecutor::with_aggregation`).
pub(super) fn join_returns_raw_rows(query: &Query) -> bool {
    let mut node = query;
    let mut has_join = false;
    while let Query::Piped { source, command } = node {
        match command {
            Command::Join { .. } => has_join = true,
            Command::Where { .. }
            | Command::Head { .. }
            | Command::Sort { .. }
            | Command::Eval { .. }
            | Command::Rename { .. }
            | Command::Rex { .. }
            | Command::Table { .. }
            | Command::Fields { .. } => {}
            _ => return false,
        }
        node = source;
    }
    has_join
}

/// Whether this single command turns rows into buckets keyed by a dimension.
/// See [`query_produces_grouped_rows`], which is this over a whole pipeline —
/// and the prevalence-join path, which pushes a *slice* of post-prevalence
/// commands into SQL and so must ask the question per command.
pub(super) fn command_groups_rows(command: &Command) -> bool {
    matches!(
        command,
        Command::Stats { .. }
            | Command::Chart { .. }
            | Command::Timechart { .. }
            | Command::Top { .. }
            | Command::Rare { .. }
    )
}

/// Check if the query has any aggregation command before the terminal command
fn has_aggregation_in_query(query: &Query) -> bool {
    match query {
        Query::Search(_) => false,
        Query::Piped { source, command } => {
            // Check if current command is an aggregation
            let is_agg = matches!(
                command,
                Command::Stats { .. }
                    | Command::Chart { .. }
                    | Command::Timechart { .. }
                    | Command::Top { .. }
                    | Command::Rare { .. }
                    | Command::EventStats { .. }
                    | Command::Transaction { .. }
            );
            is_agg || has_aggregation_in_query(source)
        }
    }
}

/// Convert a ParseError to a SearchError with structured information
fn convert_parse_error(parse_error: ParseError) -> SearchError {
    SearchError::StructuredParseError {
        message: parse_error.message.clone(),
        position: parse_error.position,
        line: parse_error.line,
        column: parse_error.column,
        token: parse_error.token.clone(),
        expected: parse_error.expected.clone(),
        suggestions: parse_error
            .suggestions
            .iter()
            .map(|s| ErrorSuggestion {
                description: s.description.clone(),
                replacement: s.replacement.clone(),
            })
            .collect(),
        formatted: format!("{}", parse_error),
    }
}

/// Split `earliest=`/`latest=` modifiers out of the query and resolve them to
/// absolute UTC bounds (NAN-3340).
///
/// Uses the parser's quote-aware scanner, so a modifier-looking substring in a
/// quoted value is left alone, and resolves the WHOLE token, including UTC
/// snaps (`-7d@d`, `@w1`, `@mon`). The old regex matched only the `-7d`
/// prefix and left `@d` behind as a search term. A malformed modifier is now
/// a validation error instead of a silently wrong window.
pub(crate) type TimeBounds = (
    String,
    Option<chrono::DateTime<chrono::Utc>>,
    Option<chrono::DateTime<chrono::Utc>>,
);

fn extract_time_bounds(query: &str) -> Result<TimeBounds, SearchError> {
    extract_time_bounds_at(query, chrono::Utc::now())
}

pub(crate) fn extract_time_bounds_at(
    query: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<TimeBounds, SearchError> {
    // NAN-3377: strip comments FIRST, with the parser's own quote-aware
    // `strip_comments` (so `url="http://x"` survives). The whitespace tidy
    // below flattens newlines, and a `//` comment ends at a newline:
    // flattening first turned `base\n// note\n| where x=1` into one line whose
    // comment swallowed the `| where`. Stripping first also means an
    // `earliest=` written inside a comment no longer sets the search range —
    // exactly what the parser sees, since it strips comments before anything.
    let without_comments = crate::query::strip_comments(query);
    let (cleaned, tokens, _subsearch) = crate::query::split_time_modifiers(&without_comments);
    let mut earliest = None;
    let mut latest = None;
    for token in tokens {
        let bound = crate::query::time_modifiers::resolve(&token, now)
            .map_err(SearchError::SqlValidationError)?;
        if token
            .get(..9)
            .is_some_and(|s| s.eq_ignore_ascii_case("earliest="))
        {
            earliest = Some(bound);
        } else {
            latest = Some(bound);
        }
    }
    Ok((
        normalize_whitespace_outside_literals(&cleaned),
        earliest,
        latest,
    ))
}

/// True when `out` ends with a dot attached to an `unmapped` field path
/// (e.g. `unmapped.` or `unmapped.labels.`), where `values.rs` parses a glued
/// `."..."` segment with backslash escapes.
fn is_glued_unmapped_dot(out: &str) -> bool {
    let Some(before_dot) = out.strip_suffix('.') else {
        return false;
    };
    let token_start = before_dot
        .rfind(|c: char| c.is_whitespace() || matches!(c, '(' | '[' | ',' | '|'))
        .map_or(0, |idx| idx + 1);
    let token = &before_dot[token_start..];
    token == "unmapped" || token.starts_with("unmapped.")
}

/// Peek ahead from just after an opening `/` (after `=` / `!=`) to confirm it
/// closes as a `/regex/` literal rather than a bare Unix path like `/var/log`.
fn has_closing_regex_slash(rest: &str) -> bool {
    let mut chars = rest.char_indices().peekable();
    while let Some((idx, c)) = chars.next() {
        match c {
            '\n' | '\r' => return false,
            '\\' => {
                // Skip escaped character inside regex (`\/`, `\\`, etc.).
                let _ = chars.next();
            }
            '/' => {
                let after_slash = &rest[idx + c.len_utf8()..];
                let after_flags = after_slash.trim_start_matches(['i', 'g', 'm', 's', 'u', 'y']);
                return after_flags.is_empty()
                    || after_flags.starts_with(|ch: char| {
                        ch.is_whitespace() || matches!(ch, '|' | ')' | ']')
                    });
            }
            _ => {}
        }
    }
    false
}

/// Collapse runs of whitespace outside quoted strings (`"..."`, `'...'`) and
/// `/regex/` literals while preserving every character verbatim inside them.
///
/// Mirrors NAN-1157 (`strip_comments` / `values.rs`): inside ordinary string
/// literals a backslash is literal and never escapes the closing quote so
/// Windows paths like `"C:\Windows\System32\"` stay intact. Glued
/// `unmapped."..."` key segments retain backslash escapes.
pub(crate) fn normalize_whitespace_outside_literals(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.char_indices().peekable();
    let mut quote: Option<char> = None;
    let mut in_glued_unmapped_quote = false;
    let mut in_regex = false;
    let mut pending_space = false;

    while let Some((idx, c)) = chars.next() {
        if let Some(q) = quote {
            out.push(c);
            if in_glued_unmapped_quote && c == '\\' {
                if let Some((_, esc)) = chars.next() {
                    out.push(esc);
                }
            } else if c == q {
                quote = None;
                in_glued_unmapped_quote = false;
            }
            continue;
        }

        if in_regex {
            out.push(c);
            if c == '\\' {
                if let Some((_, esc)) = chars.next() {
                    out.push(esc);
                }
            } else if c == '/' {
                in_regex = false;
            }
            continue;
        }

        if c.is_whitespace() {
            if !out.is_empty() {
                pending_space = true;
            }
            continue;
        }

        if c == '"' || c == '\'' {
            if pending_space {
                out.push(' ');
                pending_space = false;
            }
            in_glued_unmapped_quote = c == '"' && is_glued_unmapped_dot(&out);
            quote = Some(c);
            out.push(c);
            continue;
        }

        if c == '/' {
            let trimmed_out = out.trim_end();
            let after_eq = trimmed_out.ends_with('=') || trimmed_out.ends_with("<>");
            if pending_space {
                out.push(' ');
                pending_space = false;
            }
            let next_pos = idx + c.len_utf8();
            if after_eq && has_closing_regex_slash(&input[next_pos..]) {
                in_regex = true;
            }
            out.push(c);
            continue;
        }

        if pending_space {
            out.push(' ');
            pending_space = false;
        }
        out.push(c);
    }

    out
}

/// Apply in-query `earliest=` / `latest=` to the requested window (NAN-4288).
///
/// `earliest=` overrides only the start and `latest=` only the end; the
/// caller's other bound always stands (scheduled and catch-up detection
/// windows are contiguous `[start, end)`, so moving an end to "now" would
/// overlap the next window and duplicate alerts). A range the tokens leave
/// empty or inverted -- a past picker window plus `earliest=-1h` -- is a 400
/// naming the tokens; it used to run as an inverted window that silently
/// matched nothing.
pub(crate) fn apply_time_bounds(
    range: &TimeRangeInput,
    earliest: Option<chrono::DateTime<chrono::Utc>>,
    latest: Option<chrono::DateTime<chrono::Utc>>,
) -> Result<TimeRangeInput, SearchError> {
    let mut adjusted = range.clone();
    if let Some(start) = earliest {
        adjusted.start = start;
    }
    if let Some(end) = latest {
        adjusted.end = end;
    }
    if (earliest.is_some() || latest.is_some()) && adjusted.start >= adjusted.end {
        return Err(SearchError::SqlValidationError(format!(
            "earliest=/latest= in the query select an empty time range ({} to {}). earliest= \
             replaces the start and latest= the end of the selected time range; adjust the \
             time range or remove the tokens",
            adjusted.start.to_rfc3339(),
            adjusted.end.to_rfc3339(),
        )));
    }
    // NAN-5026: `earliest=-100000y` resolves (chrono is checked) to a year far
    // outside anything storable; the request's own range was validated, the
    // token-adjusted one must be too.
    crate::search::types::check_storable_bounds(adjusted.start, adjusted.end)?;
    Ok(adjusted)
}

/// NAN-4288: strip in-query `earliest=` / `latest=` from `query` and apply
/// them to `range` (see [`apply_time_bounds`]), resolved against `now`.
/// Callers that canonicalize the query text before searching (detection
/// execution) must do this FIRST: `parse_query` drops the tokens, so the
/// search would otherwise never see them.
#[doc(hidden)]
pub fn apply_query_time_bounds_at(
    query: &str,
    range: &TimeRangeInput,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<(String, TimeRangeInput), SearchError> {
    let (cleaned, earliest, latest) = extract_time_bounds_at(query, now)?;
    if earliest.is_none() && latest.is_none() {
        return Ok((query.to_string(), range.clone()));
    }
    Ok((cleaned, apply_time_bounds(range, earliest, latest)?))
}

/// Test shim: the old offset-in-seconds shape, so existing assertions keep
/// their meaning.
#[cfg(test)]
fn extract_time_modifiers(query: &str) -> Result<(String, Option<i64>, Option<i64>), SearchError> {
    let now = chrono::Utc::now();
    let (query, earliest, latest) = extract_time_bounds_at(query, now)?;
    Ok((
        query,
        earliest.map(|t| (t - now).num_seconds()),
        latest.map(|t| (t - now).num_seconds()),
    ))
}

/// Convert an AST time window to the prevalence-service time window.
///
/// Rejects `window=1h` on EVERY prevalence path (audit P2). The JOIN builder
/// already errored on `OneHour`, but the dict-fallback path silently coerced it
/// to 24h — so the same `| prevalence window=1h` returned different truth
/// depending on which path the query shape selected. 1h prevalence isn't
/// meaningful (the dictionaries refresh every 5–10min), so both paths now
/// reject it identically. Threading this through the single converter both
/// search paths call keeps the contract path-independent.
fn ast_to_prevalence_time_window(
    ast_tw: Option<&AstTimeWindow>,
) -> Result<PrevalenceTimeWindow, SearchError> {
    match ast_tw {
        // NAN-1689: SqlValidationError (not PrevalenceError) so this
        // user-actionable guidance surfaces as a clean 400 carrying the real
        // message. PrevalenceError also wraps operational ClickHouse failures
        // (prevalence_processing.rs) that must stay masked as 500 — so it can't
        // be blanket-mapped to 400.
        Some(AstTimeWindow::OneHour) => Err(SearchError::SqlValidationError(
            "prevalence window=1h is not supported; use 24h, 7d, or 30d".to_string(),
        )),
        Some(AstTimeWindow::TwentyFourHours) => Ok(PrevalenceTimeWindow::TwentyFourHours),
        Some(AstTimeWindow::SevenDays) => Ok(PrevalenceTimeWindow::SevenDays),
        Some(AstTimeWindow::ThirtyDays) => Ok(PrevalenceTimeWindow::ThirtyDays),
        None => Ok(PrevalenceTimeWindow::ThirtyDays), // Default: match dictionary 30-day window
    }
}

/// Partition post-prevalence commands into SQL-pushable and remaining.
///
/// Scans the command list for an aggregation command (Stats, Top, Rare, Timechart).
/// Once found, that command and all subsequent commands that can be chained in SQL
/// (Sort, Head, Tail, Table, Fields, Rename, Dedup) are collected as SQL-pushable.
///
/// Returns (sql_pushable_commands, total_count_of_commands_consumed).
/// `total_count_of_commands_consumed` includes WHERE and EVAL commands that are
/// handled inline in the prevalence SQL, plus the SQL-pushable aggregation chain.
/// The caller uses this count to skip those commands in Rust post-processing.
fn partition_sql_pushable_commands(commands: &[Command]) -> (Vec<Command>, usize) {
    // Find the index of the first aggregation command
    let agg_index = commands.iter().position(|cmd| {
        matches!(
            cmd,
            Command::Stats { .. }
                | Command::Top { .. }
                | Command::Rare { .. }
                | Command::Timechart { .. }
        )
    });

    let Some(agg_idx) = agg_index else {
        return (Vec::new(), 0);
    };

    // Collect the aggregation command and all following SQL-chainable commands
    let mut sql_pushable = vec![commands[agg_idx].clone()];
    let mut end_idx = agg_idx + 1;

    for cmd in &commands[agg_idx + 1..] {
        if matches!(
            cmd,
            Command::Sort { .. }
                | Command::Head { .. }
                | Command::Tail { .. }
                | Command::Table { .. }
                | Command::Fields { .. }
                | Command::Rename { .. }
                | Command::Dedup { .. }
        ) {
            sql_pushable.push(cmd.clone());
            end_idx += 1;
        } else {
            break;
        }
    }

    // The number of commands consumed = everything from the start through end_idx.
    // Commands before the aggregation (WHERE, EVAL) are handled inline in prevalence SQL,
    // so we consume the entire range.
    (sql_pushable, end_idx)
}

/// Extract just the base search expression from a query, stripping ALL pipeline commands.
/// Used by field-values endpoint which needs access to all raw columns.
/// Stats, table, fields, etc. all restrict columns making field-values fail.
/// The base search expression already contains the key filters (source_type, src_ip, etc.)
/// so the field-values results remain properly scoped.
fn extract_base_search(query: &Query) -> Query {
    match query {
        Query::Search(_) => query.clone(),
        Query::Piped { source, .. } => extract_base_search(source),
    }
}

/// Strip internal lookup fields from search results
///
/// These fields (_domain_lookup, _hash_lookup, _ip_lookup) are used internally
/// for efficient SQL JOINs during prevalence enrichment and should not be
/// exposed to users.
fn strip_internal_lookup_fields(results: &mut Vec<serde_json::Value>) {
    const INTERNAL_FIELDS: &[&str] = &[
        "_domain_lookup",
        "_hash_lookup",
        "_ip_lookup",
        // NAN-362 dict-lookup scratch columns used in prevalence SQL
        "_dp_host_count",
        "_dp_first_seen",
        "_dp_last_seen",
        "_dp_total_occurrences",
        "_ip_host_count",
        "_ip_first_seen",
        "_ip_last_seen",
        "_ip_total_occurrences",
        "_hp_host_count",
        "_hp_first_seen",
        "_hp_last_seen",
        "_hp_total_occurrences",
    ];

    for row in results.iter_mut() {
        if let Some(obj) = row.as_object_mut() {
            for field in INTERNAL_FIELDS {
                obj.remove(*field);
            }
        }
    }
}

/// Search execution service
///
/// Supports both PostgreSQL and ClickHouse backends for log queries.
/// PostgreSQL is always used for lookup table enrichment.
#[derive(Clone)]
pub struct SearchService {
    /// ClickHouse client (for log queries)
    ch_client: Option<clickhouse::Client>,
    /// Service configuration
    config: SearchConfig,
    /// ClickHouse SQL generator TEMPLATE (table, profile, cluster routing).
    /// NAN-5793 review: never read directly; every generation goes through
    /// [`Self::sql_generator`], which clones it under a scope decision
    /// (`generator_scope_guard_tests` pins this).
    ch_sql_generator_base: ClickHouseSqlGenerator,
    /// Lookup service for enrichment (uses PostgreSQL)
    lookup_service: Option<LookupService>,
    /// Prevalence service for filtering and enrichment (uses ClickHouse)
    prevalence_service: Option<PrevalenceService>,
    /// InputLookup service for URL-based enrichment
    inputlookup_service: Option<InputLookupService>,
    /// Backend to use for log queries
    backend: SearchBackend,
    /// ClickHouse executor (if configured)
    ch_executor: Option<ClickHouseExecutor>,
    /// NAN-2001: raw-SQL executors backed by the two dedicated ClickHouse
    /// feature identities. `search_sql` selects between them by the caller's
    /// `RawSqlAuditAccess` so the table allowlist + audit-row hiding are enforced
    /// by ClickHouse (grants + row policy), not by the retired AST walk. Kept
    /// distinct from `ch_executor` (the broad `nanosiem` account) — raw SQL never
    /// runs on the broad account.
    ch_executor_rawsql: Option<ClickHouseExecutor>,
    ch_executor_rawsql_noaudit: Option<ClickHouseExecutor>,
    /// Query tracker for cancellation support (local instance monitoring)
    query_tracker: super::query_tracking::QueryTracker,
    /// Job store for async search support (pluggable: in-memory or Redis)
    job_store: std::sync::Arc<dyn super::jobs::SearchJobStore>,
    /// Admission controller for search query concurrency limits
    admission_controller: Option<std::sync::Arc<super::admission::AdmissionController>>,
    /// Per-query ClickHouse settings (set by admission-controlled path, consumed by execute)
    active_ch_settings: Option<super::admission::ClickHouseQuerySettings>,
    /// Whether a terminal timechart should be converted from canonical long
    /// rows into the wide/dense shape consumed by analyst-facing views.
    /// Internal execution (detections, signals, scheduled rules) leaves this
    /// false so split keys and injected activity bounds remain first-class.
    timechart_presentation: bool,
    /// Deployment-sized ceiling for per-query ClickHouse memory overrides.
    /// Priority tiers may ask for less, but never more than this value.
    query_memory_ceiling_bytes: Option<u64>,
    /// Internal server-side output limits for unattended execution. Presence
    /// also suppresses the interactive count companion when the caller does
    /// not consume `total_count`.
    active_execution_limits: Option<super::types::SearchExecutionLimits>,
    /// Internal opt-in flag set ONLY by `search_background_attempt` when a
    /// durable background search job requests `deep_scan: Some(true)` (NAN-6510).
    /// Synchronous paths leave this `false`, ensuring interactive caps can never
    /// be lifted on sync HTTP/SSE calls.
    allow_deep_scan: bool,
    /// AI client for inline LLM classification in queries (`| ai` pipe).
    /// Open-core builds wire `NoopAiClient`; enterprise builds inject the
    /// `AiPipeAgent`-backed implementation via `set_ai_client`.
    ai_client: std::sync::Arc<dyn AiClient>,
    /// Cloud risk analytics provider for cloud_overview / cloud_dossier risk
    /// fan-out. Open-core builds wire `NoopCloudRiskProvider`; enterprise
    /// builds inject the `RiskAnalyticsService`-backed implementation via
    /// `set_cloud_risk`.
    cloud_risk: std::sync::Arc<dyn CloudRiskProvider>,
    /// Table name resolver for clustered/standalone ClickHouse deployments
    table_names: TableNames,
    /// Hot-reloadable query safety limits (read at query time, updated by config polling)
    query_limits: std::sync::Arc<tokio::sync::RwLock<crate::settings::SearchQueryLimitsConfig>>,
    /// Active schema profile (OCSF Phase 3a, NAN-1241). Defaults to
    /// [`UdmProfile`](crate::schema::UdmProfile); an OCSF deployment injects an
    /// `OcsfProfile` via [`with_profile`](SearchService::with_profile). It is
    /// passed to the SQL generator at construction so default-view projection,
    /// field resolution, and the FROM table follow the active schema.
    active_profile: std::sync::Arc<dyn crate::schema::SchemaProfile>,
    /// Cached decay-factor + cleared-boundary provider for the derived
    /// `dataset=risk` base source (NAN-1798 P2). Resolves the SAME values the
    /// enterprise `RiskRepository` binds (60s cache; open-core schema degrades
    /// to the shipped defaults) so risk-dataset scores equal the Risk page /
    /// leaderboard numbers.
    risk_query_config: std::sync::Arc<crate::risk::config_provider::RiskQueryConfigProvider>,
    /// Process-lifetime memo of the baseline-agg MV activation watermark
    /// (`baseline_agg_meta.active_since`, NAN-1895). Migration 167 writes it
    /// ONCE and it never changes, so it is read lazily on the first `| baseline`
    /// query and cached for the life of the service. A CH read ERROR is NOT
    /// cached (the next query retries); a missing row caches `None` (the agg
    /// fast path stays off — fail-safe to the raw scan). Shared across clones
    /// via `Arc` so the memo survives the per-request service clones.
    baseline_agg_active_since:
        std::sync::Arc<tokio::sync::OnceCell<Option<chrono::DateTime<chrono::Utc>>>>,
    /// Optional pluggable external search executor (for example, stateless
    /// `NanoOcsfBackend` in `nanosiem-api` / `nanosiem-jobs`). When set,
    /// `SearchService` dispatches log search, field stats/values, explain,
    /// row fetch, dynamic inventory, histogram, and raw SQL directly to this
    /// executor instead of ClickHouse.
    external_executor: Option<std::sync::Arc<dyn super::ExternalSearchExecutor>>,
}

impl SearchService {
    /// The tenant-aware `table_names` registry key for the active profile's logs
    /// table. UDM → `"logs"` (byte-identical to today); OCSF → `"ocsf_logs"`.
    ///
    /// Derived from the profile's fully-qualified `table_name()` by stripping the
    /// `nanosiem.` database prefix, so cluster/tenant prefixing still flows
    /// through the same registry (`ocsf_logs` is registered in
    /// `DISTRIBUTED_TABLE_SET`) rather than being hardcoded here.
    fn logs_table_key(profile: &dyn crate::schema::SchemaProfile) -> &'static str {
        match profile.id() {
            crate::schema::SchemaId::Ocsf | crate::schema::SchemaId::Deviations => "ocsf_logs",
            crate::schema::SchemaId::Udm
            | crate::schema::SchemaId::Spans
            | crate::schema::SchemaId::Metrics
            | crate::schema::SchemaId::Risk
            | crate::schema::SchemaId::Signals => "logs",
        }
    }

    /// Registry key for the active profile's `| baseline` first-seen day agg
    /// (NAN-1888). TWIN tables, one per schema lane, keyed exactly like
    /// [`logs_table_key`](Self::logs_table_key): the agg-served
    /// `entity_dimension_firsts` must see precisely what the profile's raw scan
    /// over its logs table would see — a shared target (the
    /// `entity_time_range_agg` pattern) would double-count every event under
    /// Vector's transitional dual-write and break raw/agg parity.
    fn dimension_agg_table_key(profile: &dyn crate::schema::SchemaProfile) -> &'static str {
        match profile.id() {
            crate::schema::SchemaId::Ocsf | crate::schema::SchemaId::Deviations => "ocsf_entity_dimension_day_agg",
            crate::schema::SchemaId::Udm
            | crate::schema::SchemaId::Spans
            | crate::schema::SchemaId::Metrics
            | crate::schema::SchemaId::Risk
            | crate::schema::SchemaId::Signals => "entity_dimension_day_agg",
        }
    }

    /// The active profile's lane label in
    /// `entity_dimension_day_agg_backfill_progress` (`'udm'` | `'ocsf'`,
    /// NAN-1895). Matches the `lane` the backfill script writes; used by the
    /// baseline agg's backfill-extension gate to check pre-activation days.
    fn dimension_agg_lane(profile: &dyn crate::schema::SchemaProfile) -> &'static str {
        match profile.id() {
            crate::schema::SchemaId::Ocsf | crate::schema::SchemaId::Deviations => "ocsf",
            crate::schema::SchemaId::Udm
            | crate::schema::SchemaId::Spans
            | crate::schema::SchemaId::Metrics
            | crate::schema::SchemaId::Risk
            | crate::schema::SchemaId::Signals => "udm",
        }
    }

    /// Resolve the per-query DATASET profile (NAN-1559). Spans/Metrics carry their
    /// own field universe and physical table (`otel_spans`/`otel_metrics`); Logs
    /// keeps the active tenant profile (UDM/OCSF) unchanged. Used by the
    /// field-stats / field-values companions to scope column enumeration and field
    /// resolution to the dataset the search actually targets — otherwise an
    /// `otel_spans` base SQL is wrapped with the UDM column list and ClickHouse
    /// 47's `Unknown expression identifier 'action'`.
    fn dataset_profile(
        &self,
        dataset: Option<&str>,
    ) -> std::sync::Arc<dyn crate::schema::SchemaProfile> {
        match crate::query::Dataset::parse_optional(dataset).unwrap_or(crate::query::Dataset::Logs) {
            crate::query::Dataset::Spans => {
                crate::schema::profile_for_id(crate::schema::SchemaId::Spans)
            }
            crate::query::Dataset::Metrics => {
                crate::schema::profile_for_id(crate::schema::SchemaId::Metrics)
            }
            // NAN-1798 P2: the derived risk grain's 15-column profile.
            crate::query::Dataset::Risk => {
                crate::schema::profile_for_id(crate::schema::SchemaId::Risk)
            }
            // NAN-5612: the derived detections source's ten columns.
            crate::query::Dataset::Signals => {
                crate::schema::profile_for_id(crate::schema::SchemaId::Signals)
            }
            crate::query::Dataset::Deviations => {
                crate::schema::profile_for_id(crate::schema::SchemaId::Deviations)
            }
            crate::query::Dataset::Logs => {
                self.active_profile.clone()
            }
        }
    }

    /// Clone the SQL generator and retarget it to the per-query dataset's OTLP
    /// table (NAN-1559). `Dataset::Logs` is left UNTOUCHED so the generator keeps
    /// the tenant-aware logs table resolved by `with_table` (UDM `logs` / OCSF
    /// `ocsf_logs` / tenant-prefixed) — mirrors the data-query path in
    /// `core_search`; applying `with_dataset(Logs)` would clobber it to the
    /// literal `"logs"`.
    /// Async since NAN-1798 P2: when the request can touch the risk dataset —
    /// `dataset=risk`, or a LOGS query carrying a `[dataset=risk …]` bracket
    /// (judged from `raw_query`) — the cached decay/cleared config is resolved
    /// and attached BEFORE any dataset swap, so the derived base source (and
    /// therefore explain / field-values SQL) matches the executed data path.
    async fn dataset_generator(
        &self,
        dataset: Option<&str>,
        raw_query: &str,
        scope: &crate::auth::ScopeSet,
    ) -> ClickHouseSqlGenerator {
        let ds = crate::query::Dataset::parse_optional(dataset).unwrap_or(crate::query::Dataset::Logs);
        // NAN-2009 (F20/F21): carry the caller's source-scope deny-set so the
        // resolve_identity ASOF join to identity_observations (reached via the
        // explain and field-values paths, which build their generator here)
        // filters its build side. Empty deny-set = byte-identical SQL.
        let mut generator =
            self.sql_generator(crate::query::GeneratorScope::deny_set(scope.deny_set()));
        if touches_risk_dataset(dataset, raw_query) {
            generator = generator.with_risk_config(self.risk_query_config.resolve_for_scope(scope).await);
        }
        match ds {
            crate::query::Dataset::Logs => generator,
            _ => generator.with_dataset(ds),
        }
    }

    /// Fallback field-stats column inventory used ONLY when `system.columns`
    /// introspection fails (NAN-1559). It must be dataset-correct: a hardcoded
    /// UDM list wrapped around an `otel_spans`/`otel_metrics` base SQL reintroduces
    /// the exact ClickHouse 47 `Unknown expression identifier` this fix removes.
    /// For spans/metrics the dataset's promoted columns are the safe minimum (they
    /// are guaranteed to exist on the table); logs keep the curated high-value UDM
    /// subset. Associated fn (no `self`) — depends only on the selector.
    fn field_stats_fallback_columns(dataset: Option<&str>) -> Vec<String> {
        let ds = crate::query::Dataset::parse_optional(dataset).unwrap_or(crate::query::Dataset::Logs);
        match ds {
            crate::query::Dataset::Spans
            | crate::query::Dataset::Metrics
            // NAN-1798 P2: the risk dataset's columns ARE its derived
            // projection — the guaranteed-correct inventory.
            | crate::query::Dataset::Risk
            | crate::query::Dataset::Signals
            | crate::query::Dataset::Deviations => {
                ds.columns().iter().map(|c| c.to_string()).collect()
            }
            crate::query::Dataset::Logs => [
                "user",
                "src_ip",
                "dest_ip",
                "src_host",
                "dest_host",
                // NAN-2208: canonical name, matching what `get_table_columns`
                // now returns. The physical column is still `action`; the alias
                // resolves in every scope the stats query runs in.
                "event_type",
                "status",
                "source_type",
                "process_name",
                "file_name",
                "protocol",
                "auth_type",
                "auth_result",
                "category",
                "duration",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        }
    }

    /// Build a ClickHouse SQL generator using the appropriate table from DualPool
    /// and the active schema profile. The generator's FROM table is resolved
    /// through the tenant-aware `table_names` registry for the profile's logs
    /// table key, and the profile is injected so resolution/typing/default-view
    /// projection follow the active schema.
    ///
    /// NAN-5285: public so every surface that turns nPL into a logs filter
    /// outside the search service (the Rarity view's query-artifacts) builds it
    /// exactly as search does. A bare `ClickHouseSqlGenerator::with_table` is
    /// UDM-only and emits `ext.<field>` for every OCSF path.
    ///
    /// NAN-5793 review: built under `scope`; a request passes its viewer's
    /// deny-set.
    pub fn ch_generator_for_pool(
        dual_pool: &DualPool,
        profile: std::sync::Arc<dyn crate::schema::SchemaProfile>,
        scope: crate::query::GeneratorScope<'_>,
    ) -> ClickHouseSqlGenerator {
        let table = dual_pool
            .table_names()
            .read_bare(Self::logs_table_key(profile.as_ref()));
        // NAN-1728: propagate cluster mode so non-logs dataset lanes (otel spans/
        // metrics, identity ASOF join) route their FROM to the `_distributed`
        // wrapper too — the logs lane is already routed via `read_bare` above.
        // No-op on single-shard (flag false → bare local table names).
        ClickHouseSqlGenerator::scoped_with_table(table, scope)
            .with_profile(profile)
            .with_cluster_routing(dual_pool.table_names().is_clustered())
    }

    /// NAN-5793 review: THE way the search service gets a SQL generator. A
    /// fresh clone of the template (generation state is per generation),
    /// carrying the caller's source-scope deny-set, so the reads the nPL AST
    /// gate cannot reach (`| resolve_identity`'s `identity_observations`
    /// build side, a `[dataset=risk …]` subsearch's origin manifest) are
    /// scoped. Pass [`crate::query::GeneratorScope::unrestricted`] only for a
    /// path with no viewer.
    pub(crate) fn sql_generator(&self, scope: crate::query::GeneratorScope<'_>) -> ClickHouseSqlGenerator {
        // The template itself is unscoped; the clone takes the decision.
        self.ch_sql_generator_base.clone().apply_scope(scope)
    }

    /// Create a new search service with DualPool (ClickHouse for logs, PostgreSQL
    /// for lookups). Uses the default [`UdmProfile`](crate::schema::UdmProfile),
    /// so behavior is unchanged for existing call sites.
    pub fn with_dual_pool(dual_pool: &DualPool) -> Self {
        Self::with_dual_pool_and_profile(
            dual_pool,
            std::sync::Arc::new(crate::schema::UdmProfile::new()),
        )
    }

    /// Create a new search service with DualPool and an explicit active schema
    /// profile. The profile selects the FROM logs table (UDM `logs` vs OCSF
    /// `ocsf_logs`, both through the tenant-aware registry) and is injected into
    /// the SQL generator so resolution / default-view projection follow it.
    pub fn with_dual_pool_and_profile(
        dual_pool: &DualPool,
        profile: std::sync::Arc<dyn crate::schema::SchemaProfile>,
    ) -> Self {
        let ch_executor = Some(ClickHouseExecutor::new(dual_pool.clickhouse().clone()));
        // NAN-2001: raw-SQL executors on the two dedicated feature identities.
        let ch_executor_rawsql =
            Some(ClickHouseExecutor::new(dual_pool.clickhouse_rawsql().clone()));
        let ch_executor_rawsql_noaudit =
            Some(ClickHouseExecutor::new(dual_pool.clickhouse_rawsql_noaudit().clone()));
        Self {
            ch_client: Some(dual_pool.clickhouse().clone()),
            config: SearchConfig::default(),
            // The template is unscoped; every use re-scopes it (`sql_generator`).
            ch_sql_generator_base: Self::ch_generator_for_pool(
                dual_pool,
                profile.clone(),
                crate::query::GeneratorScope::unrestricted(),
            ),
            lookup_service: None,
            prevalence_service: None,
            inputlookup_service: None,
            backend: SearchBackend::ClickHouse,
            ch_executor,
            ch_executor_rawsql,
            ch_executor_rawsql_noaudit,
            query_tracker: super::query_tracking::QueryTracker::new(),
            job_store: std::sync::Arc::new(super::jobs::InMemoryJobStore::new()),
            admission_controller: None,
            active_ch_settings: None,
            timechart_presentation: false,
            // NAN-4957: explicit env ceiling, else a share of the server limit.
            query_memory_ceiling_bytes: dual_pool.query_memory_ceiling_bytes(),
            active_execution_limits: None,
            allow_deep_scan: false,
            ai_client: std::sync::Arc::new(NoopAiClient),
            cloud_risk: std::sync::Arc::new(NoopCloudRiskProvider),
            table_names: dual_pool.table_names(),
            query_limits: std::sync::Arc::new(tokio::sync::RwLock::new(
                crate::settings::SearchQueryLimitsConfig::default(),
            )),
            active_profile: profile,
            risk_query_config: std::sync::Arc::new(
                crate::risk::config_provider::RiskQueryConfigProvider::new(
                    dual_pool.postgres().clone(),
                ),
            ),
            baseline_agg_active_since: std::sync::Arc::new(tokio::sync::OnceCell::new()),
            external_executor: None,
        }
    }
    /// Create a new search service with DualPool, lookup, and prevalence support.
    /// Uses the default [`UdmProfile`](crate::schema::UdmProfile) — existing call
    /// sites keep today's behavior unchanged.
    pub fn with_dual_pool_lookup_and_prevalence(
        dual_pool: &DualPool,
        lookup_service: LookupService,
        prevalence_service: PrevalenceService,
    ) -> Self {
        Self::with_dual_pool_lookup_and_prevalence_and_profile(
            dual_pool,
            lookup_service,
            prevalence_service,
            std::sync::Arc::new(crate::schema::UdmProfile::new()),
        )
    }

    /// Profile-aware variant of [`with_dual_pool_lookup_and_prevalence`]. The
    /// active schema profile selects the FROM logs table (UDM `logs` vs OCSF
    /// `ocsf_logs`, both through the tenant-aware registry) and is injected into
    /// the SQL generator so resolution / default-view projection follow it. App
    /// boot passes the profile resolved from `NANO_SCHEMA_PROFILE`.
    ///
    /// [`with_dual_pool_lookup_and_prevalence`]: SearchService::with_dual_pool_lookup_and_prevalence
    /// NAN-5470: this service with its event-query client replaced by
    /// `client` (the interactive search identity, `DualPool::clickhouse_search`).
    /// Everything else (generator, lookups, prevalence, raw-SQL identities,
    /// admission, AI and risk providers, the hot-reloaded query limits) is
    /// shared with `self`. The API uses it for AI-written searches so they run
    /// under the search identity's limits and quota, not the app's own.
    pub fn with_clickhouse_identity(&self, client: clickhouse::Client) -> Self {
        let mut service = self.clone();
        service.ch_executor = Some(ClickHouseExecutor::new(client.clone()));
        service.ch_client = Some(client);
        service
    }

    pub fn with_dual_pool_lookup_and_prevalence_and_profile(
        dual_pool: &DualPool,
        lookup_service: LookupService,
        prevalence_service: PrevalenceService,
        profile: std::sync::Arc<dyn crate::schema::SchemaProfile>,
    ) -> Self {
        let ch_executor = Some(ClickHouseExecutor::new(dual_pool.clickhouse().clone()));
        // NAN-2001: raw-SQL executors on the two dedicated feature identities.
        let ch_executor_rawsql =
            Some(ClickHouseExecutor::new(dual_pool.clickhouse_rawsql().clone()));
        let ch_executor_rawsql_noaudit =
            Some(ClickHouseExecutor::new(dual_pool.clickhouse_rawsql_noaudit().clone()));
        Self {
            ch_client: Some(dual_pool.clickhouse().clone()),
            config: SearchConfig::default(),
            // The template is unscoped; every use re-scopes it (`sql_generator`).
            ch_sql_generator_base: Self::ch_generator_for_pool(
                dual_pool,
                profile.clone(),
                crate::query::GeneratorScope::unrestricted(),
            ),
            lookup_service: Some(lookup_service),
            prevalence_service: Some(prevalence_service),
            inputlookup_service: None,
            backend: SearchBackend::ClickHouse,
            ch_executor,
            ch_executor_rawsql,
            ch_executor_rawsql_noaudit,
            query_tracker: super::query_tracking::QueryTracker::new(),
            job_store: std::sync::Arc::new(super::jobs::InMemoryJobStore::new()),
            admission_controller: None,
            active_ch_settings: None,
            timechart_presentation: false,
            // NAN-4957: explicit env ceiling, else a share of the server limit.
            query_memory_ceiling_bytes: dual_pool.query_memory_ceiling_bytes(),
            active_execution_limits: None,
            allow_deep_scan: false,
            ai_client: std::sync::Arc::new(NoopAiClient),
            cloud_risk: std::sync::Arc::new(NoopCloudRiskProvider),
            table_names: dual_pool.table_names(),
            query_limits: std::sync::Arc::new(tokio::sync::RwLock::new(
                crate::settings::SearchQueryLimitsConfig::default(),
            )),
            active_profile: profile,
            risk_query_config: std::sync::Arc::new(
                crate::risk::config_provider::RiskQueryConfigProvider::new(
                    dual_pool.postgres().clone(),
                ),
            ),
            baseline_agg_active_since: std::sync::Arc::new(tokio::sync::OnceCell::new()),
            external_executor: None,
        }
    }

    /// The active schema profile this service queries under.
    pub fn active_profile(&self) -> &std::sync::Arc<dyn crate::schema::SchemaProfile> {
        &self.active_profile
    }

    /// Attach a pluggable external search executor (builder form) so all
    /// `SearchService` operations dispatch directly to it instead of ClickHouse,
    /// wrapped in deterministic tenant-scoped GDPR Art. 17 read-time PII redaction.
    pub fn with_external_executor(
        mut self,
        executor: std::sync::Arc<dyn super::ExternalSearchExecutor>,
    ) -> Self {
        self.external_executor =
            Some(crate::search::external_executor::wrap_with_gdpr_redaction(executor));
        self
    }

    /// Attach a pluggable external search executor in place, wrapped in
    /// deterministic tenant-scoped GDPR Art. 17 read-time PII redaction.
    pub fn set_external_executor(
        &mut self,
        executor: std::sync::Arc<dyn super::ExternalSearchExecutor>,
    ) {
        self.external_executor =
            Some(crate::search::external_executor::wrap_with_gdpr_redaction(executor));
    }

    /// Whether an external search executor is attached to this `SearchService`.
    pub fn has_external_executor(&self) -> bool {
        self.external_executor.is_some()
    }

    /// Whether the active storage engine supports continuous behavioral
    /// baselines and the `dataset="deviations"` (`class_uid = 2099`) dataset.
    ///
    /// Strictly `nano/spool`-only (`true` iff an external executor is attached;
    /// `false` on legacy ClickHouse deployments).
    pub fn supports_deviations_dataset(&self) -> bool {
        self.has_external_executor()
    }

    /// Maximum parallel sub-queries recommended by the attached external search
    /// executor (`Some(max_concurrent_duckdb)` on `nano/spool`, `None` on ClickHouse
    /// or executors without a narrow slot cap).
    pub fn external_max_concurrent_queries(&self) -> Option<usize> {
        self.external_executor
            .as_ref()
            .and_then(|executor| executor.max_concurrent_queries())
    }

    /// Resolve native window source-type provenance from an attached segment-indexed
    /// external executor (`nano/spool`) without executing a companion scan.
    /// Returns `Ok(None)` on ClickHouse or whenever metadata cannot prove completeness.
    pub async fn resolve_window_source_types_from_metadata(
        &self,
        query: &str,
        time_range: &TimeRangeInput,
        scope: &crate::auth::ScopeSet,
    ) -> Result<Option<crate::search::external_executor::MetadataProvenanceResolution>, SearchError>
    {
        match self.external_executor {
            Some(ref executor) => {
                executor
                    .resolve_window_source_types_from_metadata(query, time_range, scope)
                    .await
            }
            None => Ok(None),
        }
    }

    /// Active schema profile identifier (`SchemaId::Ocsf` or `SchemaId::Udm`).
    pub fn active_profile_id(&self) -> crate::schema::SchemaId {
        self.active_profile.id()
    }
    /// Get the current backend type
    pub fn backend(&self) -> SearchBackend {
        self.backend
    }

    /// Install hard ClickHouse output limits on a one-shot cloned service.
    ///
    /// Public for the detection engine only; API callers must not set limits.
    #[doc(hidden)]
    pub fn with_execution_limits(
        mut self,
        limits: super::types::SearchExecutionLimits,
    ) -> Self {
        self.active_execution_limits = Some(limits);
        self
    }
    /// Set the prevalence service
    pub fn set_prevalence_service(&mut self, prevalence_service: PrevalenceService) {
        self.prevalence_service = Some(prevalence_service);
    }

    /// Set the inputlookup service
    pub fn set_inputlookup_service(&mut self, inputlookup_service: InputLookupService) {
        tracing::info!("InputLookup service configured successfully");
        self.inputlookup_service = Some(inputlookup_service);
    }

    /// Set the AI client used by the `| ai` pipe operator. Enterprise builds
    /// inject an `AiPipeAgent`-backed implementation; open-core builds keep
    /// the default `NoopAiClient` which tags rows `ai_verdict = "SKIPPED"`.
    pub fn set_ai_client(&mut self, client: std::sync::Arc<dyn AiClient>) {
        self.ai_client = client;
    }

    /// Set the cloud risk analytics provider used by the cloud overview /
    /// dossier surfaces. Enterprise builds inject the `RiskAnalyticsService`-
    /// backed implementation; open-core builds keep the default
    /// `NoopCloudRiskProvider` which returns empty risk data.
    pub fn set_cloud_risk(&mut self, provider: std::sync::Arc<dyn CloudRiskProvider>) {
        self.cloud_risk = provider;
    }

    /// Install the read-time risk score weights the `dataset=risk` source
    /// binds (enterprise builds; open-core keeps no weights). Replaces the
    /// risk config provider, so call it at construction time.
    pub fn set_risk_score_weights_source(
        &mut self,
        pool: sqlx::PgPool,
        source: std::sync::Arc<dyn crate::extensions::RiskScoreWeightsSource>,
    ) {
        self.risk_query_config = std::sync::Arc::new(
            crate::risk::config_provider::RiskQueryConfigProvider::with_score_weights_source(
                pool, source,
            ),
        );
    }

    /// Set the job store (e.g., RedisJobStore for active/active deployments)
    pub fn set_job_store(&mut self, store: std::sync::Arc<dyn super::jobs::SearchJobStore>) {
        self.job_store = store;
    }

    /// Get a reference to the job store
    pub fn job_store(&self) -> &dyn super::jobs::SearchJobStore {
        &*self.job_store
    }

    /// Set the admission controller for search query concurrency limits
    pub fn set_admission_controller(
        &mut self,
        controller: std::sync::Arc<super::admission::AdmissionController>,
    ) {
        self.admission_controller = Some(controller);
    }

    /// Get a reference to the admission controller
    pub fn admission_controller(
        &self,
    ) -> Option<&std::sync::Arc<super::admission::AdmissionController>> {
        self.admission_controller.as_ref()
    }

    fn ch_settings_for_priority(
        &self,
        priority: super::admission::QueryPriority,
    ) -> super::admission::ClickHouseQuerySettings {
        priority.to_ch_settings_with_memory_ceiling(self.query_memory_ceiling_bytes)
    }

    /// Get a shared reference to the query limits for use in config polling
    pub fn query_limits(
        &self,
    ) -> std::sync::Arc<tokio::sync::RwLock<crate::settings::SearchQueryLimitsConfig>> {
        self.query_limits.clone()
    }

    /// Update query safety limits (called by config polling loop).
    /// Updates the shared RwLock so all in-flight queries pick up the new values.
    pub async fn update_query_limits(&self, config: crate::settings::SearchQueryLimitsConfig) {
        let mut limits = self.query_limits.write().await;
        if *limits != config {
            tracing::info!(
                "Query safety limits updated: max_group_array_size={}, max_mvexpand_rows={}, block_on_cost_errors={}",
                config.max_group_array_size, config.max_mvexpand_rows, config.block_on_cost_errors
            );
            *limits = config;
        }
    }

    /// NAN-5437: keep this process's copy of the search settings current
    /// (now, then every 60s). The Search service runs its own poller; a
    /// process that runs searches in-process (the API's pivt / meloD paths)
    /// calls this so the admin's AI-search allowlist applies there too.
    pub fn spawn_query_limits_refresh(&self, pool: sqlx::PgPool) {
        let limits = self.query_limits.clone();
        tokio::spawn(async move {
            let settings = crate::settings::SearchQueryLimitsSettings::new(pool);
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
            loop {
                interval.tick().await;
                match settings.get_config().await {
                    Ok(config) => {
                        let mut current = limits.write().await;
                        if *current != config {
                            *current = config;
                        }
                    }
                    Err(error) => {
                        tracing::debug!(%error, "could not read search query limits");
                    }
                }
            }
        });
    }

    /// Get a reference to the query tracker
    pub fn query_tracker(&self) -> &super::query_tracking::QueryTracker {
        &self.query_tracker
    }
}

#[cfg(test)]
#[path = "time_modifier_comment_tests.rs"]
mod time_modifier_comment_tests;

#[cfg(test)]
#[path = "time_bounds_override_tests.rs"]
mod time_bounds_override_tests;

#[cfg(test)]
#[path = "cloud_resource_column_tests.rs"]
mod cloud_resource_column_tests;

#[cfg(test)]
#[path = "asset_dossier_ocsf_dns_tests.rs"]
mod asset_dossier_ocsf_dns_tests;

#[cfg(test)]
#[path = "asset_findings_classification_tests.rs"]
mod asset_findings_classification_tests;

#[cfg(test)]
#[path = "npl_golden_corpus_tests.rs"]
pub(crate) mod npl_golden_corpus_tests;
#[cfg(test)]
#[path = "soc_ir_corpus_tests.rs"]
mod soc_ir_corpus_tests;
#[cfg(test)]
#[path = "prevalence_canonical_keys_tests.rs"]
mod prevalence_canonical_keys_tests;
#[cfg(test)]
#[path = "prevalence_rescue_query_size_tests.rs"]
mod prevalence_rescue_query_size_tests;
#[cfg(test)]
#[path = "prevalence_decorated_field_tests.rs"]
mod prevalence_decorated_field_tests;
#[cfg(test)]
#[path = "prevalence_enrich_rescue_tests.rs"]
mod prevalence_enrich_rescue_tests;
#[cfg(test)]
#[path = "prevalence_stale_dict_rescue_tests.rs"]
mod prevalence_stale_dict_rescue_tests;
#[cfg(test)]
#[path = "prevalence_stage_alias_tests.rs"]
mod prevalence_stage_alias_tests;
#[cfg(test)]
#[path = "ocsf_stage_column_tests.rs"]
mod ocsf_stage_column_tests;

#[cfg(test)]
#[path = "npl_injection_canary_tests.rs"]
pub(crate) mod npl_injection_canary_tests;

#[cfg(test)]
#[path = "npl_scoped_golden_tests.rs"]
mod npl_scoped_golden_tests;

#[cfg(test)]
#[path = "true_false_live_tests.rs"]
mod true_false_live_tests;

#[cfg(test)]
#[path = "source_scope_inline_guard_tests.rs"]
mod source_scope_inline_guard_tests;

#[cfg(test)]
#[path = "histogram_scope_tests.rs"]
mod histogram_scope_tests;

#[cfg(test)]
#[path = "generator_scope_p1_tests.rs"]
mod generator_scope_p1_tests;

#[cfg(test)]
#[path = "generator_scope_guard_tests.rs"]
mod generator_scope_guard_tests;

#[cfg(test)]
#[path = "source_scope_ch_fixture.rs"]
pub(crate) mod source_scope_ch_fixture;

#[cfg(test)]
#[path = "source_scope_bound_ch_tests.rs"]
mod source_scope_bound_ch_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// NAN-2019: a zero timechart span / bin span / bin hop must be rejected at
    /// validation (a clean 400) rather than reaching ClickHouse as `INTERVAL 0`
    /// (a 500) or a divide-by-zero. Legit spans/hops still validate.
    #[test]
    fn validate_time_spans_rejects_zero_span_and_hop() {
        for q in [
            "* | timechart span=0s count",
            "error | bin span=0s",
            "error | bin span=1h hop=0s",
            "* | bin bytes_out span=0",
            "* | prevalence src_ip | timechart span=0s count",
        ] {
            let parsed = parse_query(q).unwrap_or_else(|e| panic!("{q} should parse: {e:?}"));
            assert!(validate_time_spans(&parsed).is_err(), "{q} must be rejected");
        }
        for q in [
            "* | timechart span=1h count",
            "error | bin span=10m",
            "error | bin span=1h hop=5m",
            "* | bin bytes_out span=5000",
            "* | stats count by src_ip",
        ] {
            let parsed = parse_query(q).unwrap_or_else(|e| panic!("{q} should parse: {e:?}"));
            assert!(validate_time_spans(&parsed).is_ok(), "{q} must be allowed");
        }
    }

    /// NAN-1429: histogram companion is skipped server-side exactly for the
    /// display types whose UI never renders the timeline. This pins the list
    /// against `Search.tsx`'s `<TimelineVisualization>` render gate.
    #[test]
    fn histogram_skip_list_matches_ui_timeline_gate() {
        // Skipped: the UI renders its own chart / no per-bucket density.
        for (query, expected) in [
            ("* | timechart span=1h count", DisplayType::Timechart),
            ("* | top src_ip", DisplayType::RankedBar),
            ("* | rare user", DisplayType::RankedBar),
            (
                r#"* | sequence by user [action="login"] [action="delete"]"#,
                DisplayType::Flow,
            ),
            (
                "* | tree parent=ppid child=pid label=process_name",
                DisplayType::Tree,
            ),
            ("src_host=\"web01\" | asset", DisplayType::Asset),
            ("* | cloud", DisplayType::Cloud),
            ("* | lateral", DisplayType::Lateral),
            // Command-page directives (NAN-1560) render their own curated views.
            ("* | services", DisplayType::Services),
            ("* | service checkout", DisplayType::Service),
            ("* | trace deadbeef", DisplayType::Trace),
            ("* | metric http.server.duration", DisplayType::Metric),
        ] {
            let q = parse_query(query).unwrap();
            let dt = determine_display_type(&q);
            assert_eq!(dt, expected, "display type drifted for {query}");
            assert!(
                !display_type_renders_timeline(dt),
                "histogram must be skipped for {query} ({dt:?})"
            );
        }

        // Kept: the timeline IS rendered next to these results.
        for (query, expected) in [
            ("error", DisplayType::Events),
            ("* | stats count by src_ip", DisplayType::Table),
            ("* | table src_ip, user", DisplayType::Table),
            ("* | transaction session_id", DisplayType::Transaction),
            // Prevalence enrich keeps Events — the empty-state UX explains
            // filtered-out results by pointing at the histogram.
            (
                "* | prevalence enrich=true | where host_count < 3",
                DisplayType::Events,
            ),
        ] {
            let q = parse_query(query).unwrap();
            let dt = determine_display_type(&q);
            assert_eq!(dt, expected, "display type drifted for {query}");
            assert!(
                display_type_renders_timeline(dt),
                "histogram must be kept for {query} ({dt:?})"
            );
        }
    }

    #[test]
    fn test_explain_query() {
        let sql_generator = ClickHouseSqlGenerator::new();
        let time_range = TimeRange::new(
            "2024-01-01T00:00:00Z".parse().unwrap(),
            "2024-01-02T00:00:00Z".parse().unwrap(),
        );

        let query = parse_query("error").unwrap();
        let sql = sql_generator.generate(&query, &time_range).unwrap();
        assert!(sql.contains("SELECT"));
        // ClickHouse generator uses lower(message) for keyword searches
        assert!(sql.contains("lower(message)") || sql.contains("error"));
    }

    /// NAN-1635 (finding 2.2): the histogram companion's base options must
    /// produce an unbounded FLAT scan — no trailing ORDER BY, no LIMIT — like
    /// the raw-SQL time-range histogram. The old `QueryOptions::default()`
    /// base baked `ORDER BY timestamp DESC LIMIT 1000000`, forcing a top-1M
    /// sort on every broad search (Saturn: 2x wall, ~2750x memory) and
    /// silently truncating the timeline to the newest 1M events (17 buckets
    /// shown vs 289 real ones over a 21.77M-event day).
    #[test]
    fn histogram_base_options_emit_unbounded_flat_scan() {
        let sql_generator = ClickHouseSqlGenerator::new();
        let time_range = TimeRange::new(
            "2024-01-01T00:00:00Z".parse().unwrap(),
            "2024-01-02T00:00:00Z".parse().unwrap(),
        );
        let options = SearchService::histogram_base_options();
        assert!(options.limit.is_none(), "histogram base must be unbounded");
        assert!(options.unordered, "histogram base must be flat (no sort)");

        for q in ["*", "error", "src_ip=\"10.0.0.1\""] {
            let base_sql = sql_generator
                .generate_with_options(&parse_query(q).unwrap(), &time_range, &options)
                .unwrap();
            assert!(
                !base_sql.contains("ORDER BY"),
                "`{q}` histogram base must carry no sort, got:\n{base_sql}"
            );
            assert!(
                !base_sql.to_uppercase().contains(" LIMIT "),
                "`{q}` histogram base must carry no LIMIT (the old top-1M \
                 truncated the timeline), got:\n{base_sql}"
            );
        }
    }

    #[test]
    fn test_escape_sql_string() {
        assert_eq!(escape_sql_string("hello"), "hello");
        assert_eq!(escape_sql_string("it's"), "it''s");
        assert_eq!(escape_sql_string("a'b'c"), "a''b''c");
    }

    #[test]
    fn test_ast_to_prevalence_time_window() {
        assert_eq!(
            ast_to_prevalence_time_window(None).unwrap(),
            PrevalenceTimeWindow::ThirtyDays
        );
        // P2: 1h is rejected on every prevalence path (no silent 24h coercion).
        // NAN-1689: rejection is now a SqlValidationError (clean 400 with the real
        // message), not a PrevalenceError (which stays masked as a 500 for operational
        // ClickHouse failures).
        assert!(matches!(
            ast_to_prevalence_time_window(Some(&AstTimeWindow::OneHour)),
            Err(SearchError::SqlValidationError(_))
        ));
        assert_eq!(
            ast_to_prevalence_time_window(Some(&AstTimeWindow::TwentyFourHours)).unwrap(),
            PrevalenceTimeWindow::TwentyFourHours
        );
        assert_eq!(
            ast_to_prevalence_time_window(Some(&AstTimeWindow::SevenDays)).unwrap(),
            PrevalenceTimeWindow::SevenDays
        );
        assert_eq!(
            ast_to_prevalence_time_window(Some(&AstTimeWindow::ThirtyDays)).unwrap(),
            PrevalenceTimeWindow::ThirtyDays
        );
    }

    #[test]
    fn test_extract_post_prevalence_commands() {
        // Query with where after prevalence enrich
        let query =
            parse_query("source_type=squid_proxy | prevalence enrich=true | where host_count < 3")
                .unwrap();
        let post_cmds = extract_post_prevalence_commands(&query);
        assert_eq!(
            post_cmds.commands.len(),
            1,
            "Should extract 1 post-prevalence command"
        );
        assert!(
            matches!(post_cmds.commands[0], Command::Where { .. }),
            "Should be a Where command"
        );
    }

    #[test]
    fn test_strip_post_prevalence_commands() {
        // Query with where after prevalence enrich
        let query =
            parse_query("source_type=squid_proxy | prevalence enrich=true | where host_count < 3")
                .unwrap();
        let stripped = strip_post_prevalence_commands(&query);

        // The stripped query should only have the prevalence command, not the where
        match stripped {
            Query::Piped { source: _, command } => {
                assert!(
                    matches!(command, Command::Prevalence { enrich: true, .. }),
                    "Stripped query should end with prevalence command, got {:?}",
                    command
                );
            }
            _ => panic!("Expected Piped query"),
        }
    }

    #[test]
    fn test_no_post_prevalence_commands_without_enrich() {
        // Query with prevalence filtering (not enrichment) followed by where
        let query = parse_query(
            "source_type=squid_proxy | prevalence hash_prevalence < 5 | where status=200",
        )
        .unwrap();
        let post_cmds = extract_post_prevalence_commands(&query);
        assert_eq!(
            post_cmds.commands.len(),
            1,
            "Should not extract commands after non-enrich prevalence"
        );
    }

    #[test]
    fn time_modifier_snaps_resolve_whole_token() {
        // NAN-3340: `-7d@d` used to resolve as `-7d` and leave `@d` behind as
        // a search term.
        use chrono::TimeZone;
        let now = chrono::Utc.with_ymd_and_hms(2026, 10, 17, 21, 35, 42).unwrap();
        for (value, day) in [("-7d@d", 10), ("@d", 17)] {
            let query = format!("source_type=windows_event earliest={value} | stats count");
            let (cleaned, earliest, _) = extract_time_bounds_at(&query, now).unwrap();
            assert_eq!(cleaned, "source_type=windows_event | stats count");
            assert_eq!(
                earliest.unwrap(),
                chrono::Utc.with_ymd_and_hms(2026, 10, day, 0, 0, 0).unwrap()
            );
        }
        assert!(extract_time_modifiers("error earliest=-7d@invalid").is_err());
        let (cleaned, earliest, _) =
            extract_time_modifiers(r#"message="earliest=-7d@invalid""#).unwrap();
        assert!(earliest.is_none());
        assert!(cleaned.contains("earliest="));
        // Mid-word matches are ordinary field filters, not modifiers.
        let (cleaned, earliest, latest) =
            extract_time_modifiers("is_latest=true x.earliest=1").unwrap();
        assert!(earliest.is_none() && latest.is_none());
        assert_eq!(cleaned, "is_latest=true x.earliest=1");
    }

    #[test]
    fn test_extract_time_modifiers() {
        // Test earliest with hours
        let (cleaned, earliest, latest) =
            extract_time_modifiers("source_type=squid_proxy earliest=-24h").unwrap();
        assert_eq!(cleaned, "source_type=squid_proxy");
        assert_eq!(earliest, Some(-24 * 3600)); // -24 hours in seconds
        assert_eq!(latest, None);

        // Test earliest with days
        let (cleaned, earliest, latest) =
            extract_time_modifiers("source_type=test earliest=-7d | stats count").unwrap();
        assert_eq!(cleaned, "source_type=test | stats count");
        assert_eq!(earliest, Some(-7 * 86400)); // -7 days in seconds
        assert_eq!(latest, None);

        // Test latest=now (with fixed regex pattern)
        let (cleaned, earliest, latest) =
            extract_time_modifiers("source_type=test earliest=-1h latest=now").unwrap();
        assert_eq!(cleaned, "source_type=test");
        assert_eq!(earliest, Some(-1 * 3600)); // -1 hour in seconds
        assert_eq!(latest, Some(0)); // now = 0 offset

        // Test no time modifiers
        let (cleaned, earliest, latest) = extract_time_modifiers("source_type=test | stats count").unwrap();
        assert_eq!(cleaned, "source_type=test | stats count");
        assert_eq!(earliest, None);
        assert_eq!(latest, None);

        // Test with minutes
        let (cleaned, earliest, _) = extract_time_modifiers("error earliest=-30m").unwrap();
        assert_eq!(cleaned, "error");
        assert_eq!(earliest, Some(-30 * 60)); // -30 minutes in seconds

        // Test with weeks
        let (cleaned, earliest, _) = extract_time_modifiers("error earliest=-2w").unwrap();
        assert_eq!(cleaned, "error");
        assert_eq!(earliest, Some(-2 * 604800)); // -2 weeks in seconds

        // Test just latest=now
        let (cleaned, earliest, latest) = extract_time_modifiers("source_type=test latest=now").unwrap();
        assert_eq!(cleaned, "source_type=test");
        assert_eq!(earliest, None);
        assert_eq!(latest, Some(0));
    }

    // NAN-1453: full-chain guard. A non-audit-view user's query is rewritten by
    // `enforce_non_audit_query` before it reaches `search()`, where
    // `extract_time_modifiers` reads the time window. If the rewrite drops
    // `earliest=`/`latest=` (the original bug — parse + pretty-print strips
    // them), the offsets vanish and the search/timeline silently scope to the
    // picker window. This pins the whole chain end-to-end.
    #[test]
    fn test_enforce_non_audit_preserves_time_window_end_to_end() {
        let enforced =
            crate::search::query_processing::enforce_non_audit_query("error earliest=-12h latest=now")
                .unwrap();
        let (_cleaned, earliest, latest) = extract_time_modifiers(&enforced).unwrap();
        assert_eq!(
            earliest,
            Some(-12 * 3600),
            "earliest= lost through audit enforcement: {enforced}"
        );
        assert_eq!(
            latest,
            Some(0),
            "latest= lost through audit enforcement: {enforced}"
        );
    }

    // === NAN-1848: which queries return grouped buckets ===

    fn grouped(query: &str) -> bool {
        query_produces_grouped_rows(&parse_query(query).unwrap())
    }

    #[test]
    fn grouping_commands_produce_keyed_buckets() {
        assert!(grouped("* | stats count by source_type"));
        assert!(grouped("* | chart count by user"));
        assert!(grouped("* | top user"));
        assert!(grouped("* | rare dest_port"));
        assert!(grouped("* | timechart span=1h count by source_type"));

        // Formatting commands don't change the row shape — this is the reported
        // query, whose empty bucket must keep its key.
        assert!(grouped("* | stats count by source_type | sort -count | head 25"));

        // A grouping command with no `by` still returns one summary row; keeping
        // its columns costs nothing and stays consistent.
        assert!(grouped("* | stats count"));

        // Nothing downstream can un-aggregate buckets back into raw events, so a
        // reshaping command after the grouping does not forfeit the keys.
        assert!(grouped("* | stats count by user | table user, count"));
        assert!(grouped("* | stats count by user | rename user as who"));
        assert!(grouped("* | stats count by user | eval x = count + 1"));
    }

    #[test]
    fn event_shaped_queries_keep_their_payload_pruning() {
        // The regression to avoid. `eventstats` GROUPS in a subquery but returns
        // wide raw events through it, so a SQL-text "does it contain GROUP BY"
        // check would wrongly stop pruning and bloat every row with all 75+
        // mostly-empty UDM columns. The row shape is an AST question, not a
        // SQL-text one.
        assert!(!grouped("* | eventstats avg(bytes_out) by src_ip"));
        assert!(!grouped("* | dedup src_ip"));

        // Plain event searches and projections keep pruning too.
        assert!(!grouped("error"));
        assert!(!grouped("error | head 10"));
        assert!(!grouped("* | table src_ip, user"));
    }

    #[test]
    fn extract_time_bounds_preserves_whitespace_inside_quoted_and_regex_literals() {
        use chrono::TimeZone;
        let now = chrono::Utc.with_ymd_and_hms(2026, 10, 17, 12, 0, 0).unwrap();

        // RFC 3164 syslog single-digit day double-space (`Jan  5`) inside double quotes.
        let (cleaned, earliest, latest) = extract_time_bounds_at(
            r#"message="Jan  5 10:00:00  sshd[123]: Failed"   earliest=-1h  |  head 10"#,
            now,
        )
        .unwrap();
        assert_eq!(
            cleaned,
            r#"message="Jan  5 10:00:00  sshd[123]: Failed" | head 10"#
        );
        assert!(earliest.is_some());
        assert!(latest.is_none());

        // Tabs and newlines inside quoted string literals (`raw_data`).
        let (cleaned, _, _) = extract_time_bounds_at(
            "raw_data=\"col1\tcol2\nline2  indented\"   latest=now",
            now,
        )
        .unwrap();
        assert_eq!(cleaned, "raw_data=\"col1\tcol2\nline2  indented\"");

        // Single-quoted Windows command line with embedded double quotes and multiple spaces.
        let (cleaned, _, _) = extract_time_bounds_at(
            r#"process.cmd_line='cmd.exe  /c  "echo   hello"'   |   stats   count"#,
            now,
        )
        .unwrap();
        assert_eq!(
            cleaned,
            r#"process.cmd_line='cmd.exe  /c  "echo   hello"' | stats count"#
        );

        // NAN-1157 trailing backslash in Windows path does not swallow the closing quote.
        let (cleaned, _, _) = extract_time_bounds_at(
            r#"file.path="C:\Windows\System32\"   |   head   5"#,
            now,
        )
        .unwrap();
        assert_eq!(cleaned, r#"file.path="C:\Windows\System32\" | head 5"#);

        // Multiple spaces inside `/regex/` literals are preserved verbatim (for both `=` and `<>`).
        let (cleaned, _, _) = extract_time_bounds_at(
            r#"message=/Jan  5  \d+:\d+/i   earliest=-24h   |   head 5"#,
            now,
        )
        .unwrap();
        assert_eq!(cleaned, r#"message=/Jan  5  \d+:\d+/i | head 5"#);
        let (cleaned, _, _) = extract_time_bounds_at(
            r#""actor.user.name" <> /foo  bar/   earliest=-24h   |   head 5"#,
            now,
        )
        .unwrap();
        assert_eq!(cleaned, r#""actor.user.name" <> /foo  bar/ | head 5"#);

        // Glued `unmapped."..."` key segment with escaped quote and double spaces.
        let (cleaned, _, _) = extract_time_bounds_at(
            r#"unmapped."foo\"  bar"="a   b"   |   head 5"#,
            now,
        )
        .unwrap();
        assert_eq!(cleaned, r#"unmapped."foo\"  bar"="a   b" | head 5"#);

        // Unquoted Unix path after `=` does not enter regex mode and swallow trailing whitespace normalization.
        let (cleaned, _, _) = extract_time_bounds_at(
            "uri_path=/var/log/auth.log    |    head 5",
            now,
        )
        .unwrap();
        assert_eq!(cleaned, "uri_path=/var/log/auth.log | head 5");
    }

    /// NAN-5265: doubled spill namespace becomes a 400-class `FieldNotFound`
    /// through the search service's shared field-name gate.
    #[test]
    fn search_gate_returns_field_not_found_for_the_doubled_form() {
        let ocsf = crate::schema::OcsfProfile::new();
        let q = crate::query::parse_query(
            "source_type=windows_sysmon unmapped.unmapped.task=7 | stats count",
        )
        .unwrap();
        match validate_query_field_names(&q, &ocsf) {
            Err(SearchError::FieldNotFound {
                field,
                suggestions,
                ..
            }) => {
                assert_eq!(field, "unmapped.unmapped.task");
                assert_eq!(suggestions, vec!["unmapped.task".to_string()]);
            }
            other => panic!("expected FieldNotFound, got {other:?}"),
        }
        let ok =
            crate::query::parse_query("source_type=windows_sysmon unmapped.task=7 | stats count")
                .unwrap();
        assert!(validate_query_field_names(&ok, &ocsf).is_ok());
    }
}
