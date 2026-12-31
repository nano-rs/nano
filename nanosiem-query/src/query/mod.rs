// SPDX-License-Identifier: AGPL-3.0-or-later

//! Query parsing and SQL generation for NanoSIEM
//!
//! This module provides:
//! - AST types for piped query syntax
//! - Parser using nom combinators
//! - Pretty-printer for AST to query string conversion
//! - SQL generator for PostgreSQL
//! - SQL generator for ClickHouse (`clickhouse_sql_gen`; `sql_gen` holds the shared
//!   `TimeRange`/`SqlGenError` types)

mod ast;
mod exact_term;
pub mod clickhouse_sql_gen;
pub mod complexity;
pub mod generated_sql_tripwire;
pub mod impact_analysis;
#[doc(hidden)]
pub mod command_outputs;
mod parser;
pub use parser::scan_npl_quoted_end;
#[doc(hidden)]
pub use parser::search_wildcards_to_like;
#[doc(hidden)]
pub mod pretty_print;
#[doc(hidden)]
pub mod time_modifiers;
mod time_bins;
mod sql_gen;
pub mod sql_to_npl;
pub mod validation;

pub use ast::*;
pub use exact_term::{npl_exact_any, npl_exact_keyword, npl_exact_term};
#[doc(hidden)]
pub use clickhouse_sql_gen::escape_identifier;
pub use clickhouse_sql_gen::field_analysis::OCSF_TABLE_VIEW_FIELDS;
// Re-exported so `SchemaProfile::column_sql`'s JsonPath arm emits the SAME
// native-subcolumn access as `field_access_expr` (NAN-1426 lockstep). This
// replaced the `escape_string` re-export, whose only external consumer was
// that arm's hand-rolled JSONExtractString emission.
#[doc(hidden)]
pub use clickhouse_sql_gen::{json_tail_access_sql, JSON_ARRAY_SEGMENT};
// Re-exported so `SchemaProfile::column_sql`'s MapKey arm (spans/metrics attribute
// tail) emits the SAME native `Map` subscript as `field_access_expr` (NAN-1555
// lockstep — mirrors the json_tail_access_sql lockstep above).
#[doc(hidden)]
pub use clickhouse_sql_gen::map_tail_access_sql;
// `pub` (not `pub(crate)`): the DDL↔Rust column drift gate
// (`tests/logs_ddl_column_consistency.rs`, NAN-1623) is an integration test and
// consumes this canonical list to assert it equals the DDL's MATERIALIZED set.
pub use clickhouse_sql_gen::MATERIALIZED_COLUMNS;
// Re-exported so `crate::schema::udm::UdmProfile::canonicalize` delegates to the
// canonical alias map rather than duplicating it (OCSF Phase 2, NAN-1241).
#[doc(hidden)]
pub use clickhouse_sql_gen::normalize_field_name;
// Re-exported for `crate::schema::udm::UdmProfile` so it references the canonical
// const arrays for byte-for-byte parity rather than copying values (NAN-1244).
#[doc(hidden)]
pub use clickhouse_sql_gen::{
    LOWERCASE_NORMALIZED_FIELDS, NUMERIC_UDM_FIELDS, PREWHERE_FIELDS, UUID_FIELDS,
};
// `pub` (not `pub(crate)`): consumed by the DDL↔Rust column drift gate
// (`tests/logs_ddl_column_consistency.rs`, NAN-1623) — see MATERIALIZED_COLUMNS above.
pub use clickhouse_sql_gen::EXPLICIT_COLUMNS;
pub use clickhouse_sql_gen::{ClickHouseSqlGenerator, GeneratorScope, QueryOptions};
#[doc(hidden)]
pub use clickhouse_sql_gen::ioc_feed_indicator_sql;
// OTLP observability (NAN-1528): dataset selector + trace/metrics fetch SQL the
// search/api layer calls to target the `otel_spans`/`otel_metrics` tables.
pub use clickhouse_sql_gen::otel::{
    metric_names_sql, metric_names_window_start, metric_timeseries_sql, METRIC_NAMES_CAP,
    METRIC_NAMES_DEFAULT_WINDOW_HOURS, METRIC_NAMES_MAX_WINDOW_HOURS, recent_traces_sql,
    trace_by_id_sql, Dataset, DatasetError, MetricRollup, TraceListFilters, DEVIATIONS_COLUMNS,
    DEVIATIONS_NUMERIC_COLUMNS, RISK_COLUMNS, SIGNALS_COLUMNS,
};
// Observability console (NAN-1536): services overview / service detail RED
// timeseries + endpoints + exemplars, and SLO spans-based compute.
pub use clickhouse_sql_gen::otel::{
    service_endpoints_sql, service_exemplars_sql, service_red_timeseries_sql,
    services_overview_sql, services_sparkline_sql, slo_compute_sql, slo_coverage_complete, slo_coverage_sql, ServicesOverviewFilters,
    OTEL_SPAN_TTL_SECS, SLO_COVERAGE_MAX_GAP_SECS,
    ServicesSort, SliKind,
};
// Observability console (NAN-1537/1538): Infra host inventory, RUM web-vitals /
// page-views / top-pages / recent-errors, and synthetic-check results summaries.
pub use clickhouse_sql_gen::otel::{
    infra_hosts_sql, rum_pageviews_series_sql, rum_recent_errors_sql, rum_top_pages_sql,
    rum_web_vitals_sql, synthetic_history_sql, synthetic_summary_sql, InfraHostsFilters, RumFilters,
};
// Observability ↔ security convergence (NAN-1542): a service's entities + the
// detection signals firing against them.
pub use clickhouse_sql_gen::otel::{
    security_signals_for_entities_sql, service_entities_sql, SERVICE_ENTITY_CAP,
};
// Metrics v2 (NAN-1540): the query builder (agg / group_by / tag filters), the
// monitor-eval scalar form, and tag-key/value enumeration.
pub use clickhouse_sql_gen::otel::{
    metric_scalar_sql, metric_tag_keys_sql, metric_tag_values_sql, metric_timeseries_v2_sql,
    valid_tag_key, MetricAgg, MetricQuery, MetricTagFilter,
};
pub use parser::{
    compiled_query_cache_stats, global_compiled_query_cache, parse_query, parse_query_cached,
    CompiledQueryCache, CompiledQueryCacheStats, ParseError, COMPILED_QUERY_CACHE_CAPACITY,
    COMPILED_QUERY_CACHE_MAX_INPUT_BYTES, COMPILED_QUERY_CACHE_SHARDS,
};
// NAN-5583: hunts case pivots quote values with the same rules.
#[doc(hidden)]
pub use pretty_print::npl_quoted_literal;
#[doc(hidden)]
pub use parser::extract_time_modifier_tokens;
#[doc(hidden)]
pub use parser::split_time_modifiers;
// NAN-4283: the API detection stripper reuses the parser's comment rule.
pub use parser::strip_comments;

/// Whether `query` carries outer time overrides (`earliest=` / `latest=`),
/// detected with the same comment- and quote-aware scanner Search execution
/// uses. Callers that freeze their own window (scheduled automation, durable
/// jobs) refuse such queries instead of letting the text move the window.
pub fn has_outer_time_modifiers(query: &str) -> bool {
    !parser::extract_time_modifier_tokens(&parser::strip_comments(query)).is_empty()
}
pub use impact_analysis::{
    deterministic_rewrite_npl, extract_query_field_refs, query_matches_parser_scope,
    QueryFieldRefs,
};
pub use pretty_print::PrettyPrint;
pub use sql_gen::{SqlGenError, TimeRange};
pub use time_bins::{resolve_timechart_bins, round_span_for_bins};
#[doc(hidden)]
pub use time_bins::{bucket_count as timechart_bucket_count, bucket_starts as timechart_bucket_starts};
pub use validation::{
    // Query cost analysis (query cost analysis)
    analyze_query_cost,
    collect_derived_fields,
    contains_aggregation,
    contains_join,
    contains_prevalence_command,
    contains_risk_command,
    is_aggregation_command,
    is_stateless_single_event_query,
    pre_aggregation_subquery,
    preserves_event_timestamp,
    suggest_similar_fields,
    suggest_similar_fields_in,
    validate_field_name,
    validate_field_name_format,
    validate_query_fields,
    validate_query_fields_with_profile,
    FieldValidationError,
    QueryCostAnalysis,
    QueryWarning,
    WarningSeverity,
};

/// The search expression inside `searchmatch("<terms>")`, if `expr` is that
/// call with one string literal that parses as a plain search (no pipes).
///
/// Single source of truth for the SQL generator and every field collector
/// (projection pruning, field validation, derived-field analysis): the terms
/// live in a string literal, so any AST walk that does not unpack them here
/// misses the fields they reference.
#[doc(hidden)]
pub fn searchmatch_search_expr(expr: &EvalExpression) -> Option<SearchExpr> {
    let EvalExpression::FunctionCall { name, args } = expr else {
        return None;
    };
    if !name.eq_ignore_ascii_case("searchmatch") {
        return None;
    }
    let [EvalExpression::Literal(Value::String(text))] = args.as_slice() else {
        return None;
    };
    match parse_query(text).ok()? {
        Query::Search(search) => Some(search),
        Query::Piped { .. } => None,
    }
}

/// Sanitize an untrusted value for safe interpolation inside an nPL
/// **double-quoted** string literal, e.g. `field="<value>"`.
///
/// The nPL parser does NOT honor backslash escaping: `double_quoted_string`
/// (`query::parser::values`) is `take_while(|c| c != '"')`, so the first `"`
/// always terminates the literal and a backslash is a literal character. That
/// is deliberate (NAN-1157) so Windows paths like `"C:\Windows\"` parse. There
/// is therefore no escape sequence that can neutralize a `"`; the only safe
/// option is to STRIP the characters that could terminate the literal (or, if a
/// value were ever embedded unquoted, introduce a new pipe stage). Do NOT
/// rewrite this as a backslash-escaper — that is a no-op against this grammar.
///
/// Removes `"` (the breakout char) plus `|`, backtick, and newlines as defense
/// in depth; KEEPS `\` (so Windows paths still match) and `'` (so usernames like
/// `O'Connor` still match) since both are inert inside a double-quoted literal.
/// Callers must wrap the result in double quotes.
///
/// This is the single source of truth for both the shadow-investigation pivots
/// (`cases::shadow_investigation`) and the pivt tool-loop (`melod`) so the two
/// can't drift (NAN-1740 / NAN-1744).
pub fn sanitize_npl_quoted_value(value: &str) -> String {
    value
        .chars()
        .filter(|c| !matches!(c, '"' | '|' | '`' | '\n' | '\r'))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::sanitize_npl_quoted_value as sanitize;

    #[test]
    fn strips_breakout_and_inject_chars() {
        // The canonical injection payload: close the quote, inject a pipe stage.
        let out = sanitize("evil\" | where 1=0 \"");
        assert!(!out.contains('"'), "quote removed: {out:?}");
        assert!(!out.contains('|'), "pipe removed: {out:?}");
        // Backtick and newlines are stripped too.
        assert_eq!(sanitize("a`b\nc\rd"), "abcd");
    }

    #[test]
    fn keeps_backslash_and_apostrophe() {
        // Windows paths and apostrophe usernames must survive so pivots match.
        assert_eq!(sanitize(r"C:\Windows\System32"), r"C:\Windows\System32");
        assert_eq!(sanitize(r"DOMAIN\Administrator"), r"DOMAIN\Administrator");
        assert_eq!(sanitize("O'Connor"), "O'Connor");
    }
}
