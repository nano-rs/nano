// SPDX-License-Identifier: AGPL-3.0-or-later

//! Extended Gear-2 DuckDB SQL Pushdown Engine for `NanoOcsfBackend` (NAN-6042).
//!
//! Pushes rich SIEM query operations directly into Embedded MIT DuckDB (with NVMe spill via
//! per-query `temp_directory` and zero `Head(50_000)` pre-truncation!) instead of tripping the
//! single-threaded `pipes.rs` JSON interpreter:
//! - `FunctionFilter` / `FieldFunctionFilter` / field-to-field `where` predicates (`lower(x)="a"`,
//!   `upper(x)`, `length(x) > 10`, `traffic.bytes_out > traffic.bytes_in * 2`, `cidrmatch`,
//!   `is_private_ip`, `match`, `like`)
//! - Rich `stats` / `chart` / `timechart` / `eventstats` aggregations: `values()`, `list()`,
//!   `median()`, `perc50`/`perc90`/`perc95`/`perc99` (`quantile_cont`), `stdev()` (`stddev_pop`),
//!   `var()` (`var_pop`), `earliest()`, `latest()` (`arg_min`/`arg_max`), `first()`, `last()`,
//!   `range()`, `mode()`, conditional `count(eval(...))` / `sum(eval(...))` / `avg(eval(...))` /
//!   `dc(eval(...))` (`FILTER (WHERE ...)`), and expression arguments
//! - Rich `eval` functions: `lower`, `upper`, `len`/`length`, `trim`, `ltrim`, `rtrim`, `substr`,
//!   `replace`, `split`, `coalesce`, `nullif`, `if`/`case`, `isnull`/`isnotnull`, `not`, `in`,
//!   `sha256`, `md5`, `regexp_extract`, `match`/`regex_match`, `like`, `is_private_ip`,
//!   `is_public_ip`, `is_loopback`, `cidrmatch`/`cidr_match`, `extract_domain`, `defang`,
//!   `refang`, `base64_decode`, `mvindex`, `mvcount`, `mvjoin`, `round`, `abs`, `floor`, `ceil`,
//!   `tostring`, `tonumber`, `now`, `strftime`
//! - Direct Arrow `RecordBatch` -> `serde_json::Value` row mapping (eliminating intermediate
//!   `Vec<BTreeMap<String, Value>>` triple-buffering!)
//! - Single-pass hot + cold federated execution so cold Parquet blobs are read ONCE per UI search.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use nano_spool::arrow::array::{
    Array, ArrayRef, BooleanArray, Decimal128Array, Float32Array, Float64Array, GenericListArray,
    Int16Array, Int32Array, Int64Array, Int8Array, LargeStringArray, StringArray, StringBuilder,
    StringViewArray, UInt16Array, UInt32Array, UInt64Array, UInt8Array,
};
use nano_spool::arrow::datatypes::{DataType, Field, Schema};
use nano_spool::arrow::record_batch::RecordBatch;
use nano_spool::query::compat::{
    extract_array_elems_owned, extract_json_leaf_strings, extract_json_values_owned,
    find_json_string_parent_col, json_get_path, json_value_to_canonical_string,
    try_parse_json_container_str, try_parse_json_primitive_array_str, CompatAdapter, ResolvedField,
    ValueTransform,
};
use nano_spool::query::filter_eval::{
    keyword_glob_regex_pattern, parse_numeric_lit, CompiledOp, NumericLit, StripeColumnView,
};
use nano_spool::query::gear1::{
    estimate_stripe_decompressed_bytes, query_cpu_pool_par_map, LiveSegmentOpenFailures,
    QueryCancelContext, QueryTelemetry, DEFAULT_LIVE_SEGMENT_BATCH_SIZE,
};
use nano_spool::query::gear2_duckdb::{
    build_arrow_batch, cold_parquet_duckdb_pool, duckdb_cap_list_cell_sql, duckdb_entropy_sql,
    duckdb_extract_domain_sql, duckdb_extract_tld_sql, duckdb_ip_cidr_sql, duckdb_ip_version_sql,
    duckdb_is_public_ip_sql, duckdb_is_rfc1918_sql, duckdb_text_compare_sql,
    duckdb_text_in_list_sql, duckdb_text_order_two_sql, duckdb_ts_utc_sql, duckdb_urldecode_sql,
    duckdb_urlencode_sql, ensure_cold_parquet_cached_pinned_gated, escape_duckdb_like_pattern,
    execute_cold_parquet_plan_with_cache_cancel_and_byte_cap,
    global_duckdb_concurrency_gate, heavy_duckdb_concurrency_gate, heavy_duckdb_pool,
    interactive_duckdb_pool, prune_cold_segments, shared_cold_lru_cache,
    stream_cold_parquet_plan_arrow_only_with_cache, stream_cold_parquet_records, ColdQueryStats,
    ColumnBuffer, DuckDbConcurrencyGate, DuckDbConfig, DuckDbConnectionPool, FederatedCancel,
    EXECUTED_GEAR_GEAR2_DUCKDB,
};
use nano_spool::query::npl::{
    analyze_pure_meta_filter, eval_compiled_op_ci_cidr, is_ip_field, parse_ip_cidr,
    CiCompiledFilter, CiOp, CiStripeColumnView, ParsedCidr,
};
use nano_spool::query::{optimize_plan, NplPlan, PipeStage};
use nano_spool::storage::dremel::{
    format_ipv4_buf, normalize_array_path, ArrayStructStripe, ColumnData, ColumnDtype,
    ColumnValues, PresenceBitmap, StripeBatch, COL_CLASS_UID, COL_EVENT_TIME_MS,
    COL_INGEST_TIME_MS, COL_SOURCE_TYPE_ID, UNMAPPED_TAIL_COLUMN, UNMAPPED_TAIL_SPILLED_ROOT_KEY,
};
use nano_spool::storage::{
    live_segments_scan_resistant, open_live_segment_batch_with_cancel, ColdSegmentRef, LiveSegment,
    ObjectStore, SegmentReader,
};
use nano_spool::types::{CmpOp, FilterExpr, OcsfVersion, RbacScope};
use nanosiem_core::auth::ScopeSet;
use nanosiem_core::query::{
    AggFunc as CoreAggFunc, Aggregation, BinSpan, BinaryOperator, Command, Comparator, Dataset,
    EvalExpression, Query, SearchExpr, Value as CoreValue,
};
use nanosiem_core::search::HistogramBucket;
use serde_json::{Map, Number, Value};

use super::adapter::{finding_origin_visible_record, is_detection_finding_source_name};
use super::agentlane::AgentLaneCancelToken;
use super::fields::{
    format_epoch_ms_rfc3339, is_internal_storage_column, map_udm_to_ocsf_field_for_class,
    udm_filter_candidate_fields,
};

const PRIMITIVE_ARRAY_ELEM_LEAF: &str = "_elem";

/// Synthetic `UInt64` row address column streamed in Pass 1 of Two-Pass Late Materialization:
/// `((seg_idx as u64) << 32) | ((stripe_idx as u64) << 16) | (row_idx as u64)`.
pub(crate) const ROW_ADDR_COL: &str = "_row_addr";

/// Minimum total wide columns required before activating Two-Pass `_row_addr` Late Materialization
/// (keeps already-narrow projections `<= 16` cols on the single-pass fast path).
const LATE_MAT_MIN_WIDE_COLS: usize = 16;

/// Minimum column count reduction (`wide - narrow`) required to justify Pass 2 hydration.
const LATE_MAT_MIN_SAVED_COLS: usize = 4;

/// Maximum bounded output limit for Two-Pass point hydration (unbounded/huge scans keep single-pass).
const LATE_MAT_MAX_RESULT_LIMIT: usize = 100_000;
/// A stage-less select-all wider than this uses two-pass late materialization (R3-a5-1).
const LATE_MAT_BARE_SELECT_ALL_MIN_COLS: usize = 64;

/// Upper union-width cap for the multi-class Two-Pass deep-page exemption so an adversarial
/// cross-tenant query spanning thousands of disjoint schemas cannot allocate unbounded
/// `required_cols` / `wide_col_specs` metadata.
const MAX_TWO_PASS_DEEP_PAGE_UNION_COLS: usize = 4_096;

/// Bounded Arrow batch channel capacity between the `QUERY_CPU_POOL` stripe decoder and DuckDB.
/// Bounded to `2` batches so wide Arrow `RecordBatch`es cannot pile up in RAM on 4 GiB containers.
pub(super) const HOT_STRIPE_CHANNEL_CAP: usize = 2;

/// Parallel stripe decode wave size on `QUERY_CPU_POOL` for large-RAM hosts (`> 5 GiB`).
const HOT_STRIPE_WAVE_SIZE: usize = 8;

/// Smaller wave size when newest-first Top-K temporal segment pruning is active so early cutoffs
/// skip older stripes immediately without over-decoding.
const HOT_STRIPE_TOPK_WAVE_SIZE: usize = 4;

/// Pure cgroup-RAM- and schema-width-aware hot stripe decode wave size:
/// on `<= 5_120 MiB`, uses `2` when projecting `> 16` columns (else `4`), keeping peak
/// concurrent Arrow `RecordBatch` memory strictly bounded inside a 4 GiB pod.
#[inline]
pub(super) fn hot_stripe_wave_size_for(mem_mib: u64, num_cols: usize, topk_prune: bool) -> usize {
    if mem_mib <= 5_120 {
        if num_cols > 16 {
            2
        } else {
            4
        }
    } else if topk_prune {
        HOT_STRIPE_TOPK_WAVE_SIZE
    } else {
        HOT_STRIPE_WAVE_SIZE
    }
}

#[inline]
pub(crate) fn encode_row_addr(seg_idx: usize, stripe_idx: u32, row_idx: u32) -> u64 {
    ((seg_idx as u64) << 32) | (((stripe_idx as u64) & 0xFFFF) << 16) | ((row_idx as u64) & 0xFFFF)
}

#[inline]
pub(crate) fn decode_row_addr(addr: u64) -> (usize, u32, u32) {
    let seg_idx = (addr >> 32) as usize;
    let stripe_idx = ((addr >> 16) & 0xFFFF) as u32;
    let row_idx = (addr & 0xFFFF) as u32;
    (seg_idx, stripe_idx, row_idx)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LateMatMode {
    Auto,
    #[cfg(test)]
    ForceWide,
}

/// Execution result returned by the Extended Gear-2 DuckDB SQL pushdown engine.
#[derive(Debug)]
pub struct DuckDbPushdownResult {
    pub columns: Vec<String>,
    pub rows: Vec<Value>,
    pub rows_scanned: usize,
    pub executed_gear: String,
    pub generated_sql: String,
    pub is_aggregated: bool,
    pub truncated: bool,
    /// `true` when truncation occurred specifically due to the Gear-2 result byte cap
    /// (`max_result_bytes`), independent of normal row-limit pagination (NEW-P1-07).
    pub bytes_truncated: bool,
    pub cold_stats: ColdQueryStats,
    /// `true` when Two-Pass `_row_addr` Late Materialization executed Pass 1 on narrow columns
    /// and point-hydrated wide OCSF fields in Pass 2 only for winning rows.
    pub late_materialized: bool,
    /// Number of input columns pushed across Arrow FFI into DuckDB in Pass 1 / single pass.
    pub duckdb_input_cols: usize,
    /// Total Arrow buffer bytes streamed across FFI into DuckDB.
    pub duckdb_streamed_bytes: u64,
    /// Caps from any `| join maxout=N` RHS branches that truncated right-side rows.
    pub maxout_truncated_caps: Vec<usize>,
}

/// Output of a single-pass hot + cold federated raw search (1 cold read instead of 2–3x).
#[derive(Debug)]
pub struct SinglePassFederatedRawResult {
    pub columns: Vec<String>,
    pub rows: Vec<Value>,
    pub total_count: u64,
    pub histogram: Option<Vec<HistogramBucket>>,
    pub rows_scanned: usize,
    pub executed_gear: String,
    pub generated_sql: String,
    pub cold_stats: ColdQueryStats,
    /// `true` when the fetched rows were truncated by the Gear-2 result byte cap or exceeded `fetch_k`.
    pub truncated: bool,
    /// `true` when the fetched rows stopped specifically due to the result byte cap (P2-09 / NEW-P1-07).
    pub bytes_truncated: bool,
    /// `true` when cold top-K stopped early on the result byte cap BEFORE scanning overlapping
    /// cold files whose `max_event_time_ms` could outrank the returned hot/cold leaders
    /// (`NEW-P1-07`); callers MUST emit a loud `RANKING_INCOMPLETE_BYTE_CAP` warning!
    pub ranking_incomplete_byte_cap: bool,
}

// ============================================================================
// Capability Probes (Compile-Time Pushdown Eligibility)
// ============================================================================

/// Returns `true` if `expr` can be compiled cleanly to DuckDB SQL without `pipes.rs`.
pub fn eval_expr_pushable_to_duckdb(expr: &EvalExpression) -> bool {
    match expr {
        EvalExpression::Field(_) | EvalExpression::Literal(_) => true,
        EvalExpression::BinaryOp { left, right, .. } => {
            eval_expr_pushable_to_duckdb(left) && eval_expr_pushable_to_duckdb(right)
        }
        EvalExpression::FunctionCall { name, args } => {
            let lname = name.to_ascii_lowercase();
            let supported = match lname.as_str() {
                "lower"
                | "tolower"
                | "upper"
                | "toupper"
                | "len"
                | "length"
                | "trim"
                | "ltrim"
                | "rtrim"
                | "reverse"
                | "substr"
                | "substring"
                | "replace"
                | "split"
                | "concat"
                | "contains"
                | "icontains"
                | "startswith"
                | "starts_with"
                | "endswith"
                | "ends_with"
                | "coalesce"
                | "nvl"
                | "nullif"
                | "if"
                | "iif"
                | "case"
                | "isnull"
                | "is_null"
                | "isnotnull"
                | "is_not_null"
                | "exists"
                | "not"
                | "in"
                | "true"
                | "false"
                | "null"
                | "sha256"
                | "md5"
                | "entropy"
                | "shannon_entropy"
                | "regexp_extract"
                | "match"
                | "regex_match"
                | "like"
                | "is_private_ip"
                | "isprivateip"
                | "is_rfc1918"
                | "is_public_ip"
                | "ispublicip"
                | "is_loopback"
                | "ip_version"
                | "extract_domain"
                | "extractdomain"
                | "extract_tld"
                | "extracttld"
                | "defang"
                | "refang"
                | "base64_encode"
                | "base64encode"
                | "base64_decode"
                | "base64decode"
                | "hex_decode"
                | "hexdecode"
                | "fromhex"
                | "urlencode"
                | "url_encode"
                | "urldecode"
                | "url_decode"
                | "mvindex"
                | "mvcount"
                | "mvjoin"
                | "mvfind"
                | "round"
                | "abs"
                | "floor"
                | "ceil"
                | "ceiling"
                | "min"
                | "least"
                | "max"
                | "greatest"
                | "sqrt"
                | "pow"
                | "power"
                | "log"
                | "ln"
                | "log10"
                | "tostring"
                | "to_string"
                | "tonumber"
                | "to_number"
                | "tofloat"
                | "to_float"
                | "tofloatorzero"
                | "tofloat64orzero"
                | "to_float_or_zero"
                | "tolong"
                | "toint"
                | "to_int"
                | "tointorzero"
                | "to_int_or_zero"
                | "toint64orzero"
                | "toint32orzero"
                | "to_int32_or_zero"
                | "typeof"
                | "type"
                | "now"
                | "strftime"
                | "to_char"
                | "strptime" => true,
                "date_trunc" | "datetrunc" | "date_part" | "datepart" => {
                    args.len() == 2
                        && matches!(args.first(), Some(EvalExpression::Literal(CoreValue::String(_))))
                }
                "cidrmatch" | "cidr_match" => args.len() >= 2,
                _ => false,
            };
            supported && args.iter().all(eval_expr_pushable_to_duckdb)
        }
    }
}

/// Maximum number of concurrent subsearch branches (`| join [...]`, `IN [...]`) compiled into a
/// single multi-branch Gear-2 DuckDB SQL plan.
pub const MAX_DUCKDB_SUBSEARCH_BRANCHES: usize = 16;

/// Maximum nested subsearch depth supported by Gear-2 DuckDB pushdown (`0 -> 1 -> 2`).
const MAX_DUCKDB_SUBSEARCH_DEPTH: usize = 2;

/// Unwind a left-recursive `Query` AST spine into `(base_search, commands_in_order)`.
pub(crate) fn unwind_query_parts(query: &Query) -> (&SearchExpr, Vec<&Command>) {
    let mut cmds = Vec::new();
    let mut cur = query;
    while let Query::Piped { source, command } = cur {
        cmds.push(command);
        cur = source;
    }
    cmds.reverse();
    let base = match cur {
        Query::Search(s) => s,
        Query::Piped { .. } => unreachable!(),
    };
    (base, cmds)
}

fn count_search_expr_subsearch_branches(expr: &SearchExpr) -> usize {
    match expr {
        SearchExpr::InSubsearch { subsearch, .. } => {
            1usize.saturating_add(count_query_subsearch_branches(subsearch))
        }
        SearchExpr::And(l, r) | SearchExpr::Or(l, r) => count_search_expr_subsearch_branches(l)
            .saturating_add(count_search_expr_subsearch_branches(r)),
        SearchExpr::Not(inner) | SearchExpr::Group(inner) => {
            count_search_expr_subsearch_branches(inner)
        }
        _ => 0,
    }
}

fn count_query_subsearch_branches(query: &Query) -> usize {
    let (base, cmds) = unwind_query_parts(query);
    let mut total = count_search_expr_subsearch_branches(base);
    for cmd in cmds {
        total = total.saturating_add(count_command_subsearch_branches(cmd));
    }
    total
}

fn count_command_subsearch_branches(cmd: &Command) -> usize {
    match cmd {
        Command::Join { subsearch, .. } => {
            1usize.saturating_add(count_query_subsearch_branches(subsearch))
        }
        Command::Where { condition } => count_search_expr_subsearch_branches(condition),
        _ => 0,
    }
}

/// Count the total number of subsearch branches (`| join [...]`, `IN [...]`, including nested
/// depth-2 subsearches) across a slice of DuckDB pushdown `stages`.
pub fn count_duckdb_subsearch_branches(stages: &[Command]) -> usize {
    stages
        .iter()
        .map(count_command_subsearch_branches)
        .fold(0usize, usize::saturating_add)
}

/// Returns `true` if `stages` contains any pushed-down `Command::Join` or `SearchExpr::InSubsearch`.
pub fn duckdb_stages_contain_subsearch(stages: &[Command]) -> bool {
    count_duckdb_subsearch_branches(stages) > 0
}

/// Returns `true` if `field [NOT] IN [subsearch]` can be compiled natively into a multi-branch
/// Gear-2 DuckDB SQL plan at recursion `depth`.
pub fn in_subsearch_pushable_to_duckdb(
    field: &str,
    subsearch: &Query,
    subsearch_dataset: Option<Dataset>,
    depth: usize,
) -> bool {
    if depth >= MAX_DUCKDB_SUBSEARCH_DEPTH {
        return false;
    }
    if field.trim().is_empty() {
        return false;
    }
    if !matches!(subsearch_dataset, None | Some(Dataset::Logs)) {
        return false;
    }
    if 1usize.saturating_add(count_query_subsearch_branches(subsearch))
        > MAX_DUCKDB_SUBSEARCH_BRANCHES
    {
        return false;
    }
    let (base_search, cmds) = unwind_query_parts(subsearch);
    if !search_expr_pushable_to_duckdb_at_depth(base_search, depth + 1) {
        return false;
    }
    // Optional trailing `Command::Return` with at most 1 non-empty return field; NO mid-pipeline
    // `Command::Return` (rejected below by `command_pushable_to_duckdb_at_depth`).
    let body = match cmds.split_last() {
        Some((Command::Return { fields, .. }, body)) => {
            if fields.len() > 1 {
                return false;
            }
            if fields
                .iter()
                .any(|f| f.trim().trim_start_matches('$').is_empty())
            {
                return false;
            }
            body
        }
        _ => cmds.as_slice(),
    };
    body.iter()
        .all(|cmd| command_pushable_to_duckdb_at_depth(cmd, depth + 1))
}

/// Returns `true` if `expr` can be compiled cleanly to a DuckDB SQL `WHERE` predicate at
/// subsearch nesting `depth`.
pub fn search_expr_pushable_to_duckdb_at_depth(expr: &SearchExpr, depth: usize) -> bool {
    match expr {
        SearchExpr::Keyword(_)
        | SearchExpr::FieldFilter { .. }
        | SearchExpr::InList { .. }
        | SearchExpr::LiteralComparison { .. } => true,
        SearchExpr::FunctionFilter { function, .. }
        | SearchExpr::FieldFunctionFilter { function, .. }
        | SearchExpr::BooleanFunction(function)
        | SearchExpr::EvalPredicate(function) => eval_expr_pushable_to_duckdb(function),
        SearchExpr::And(l, r) | SearchExpr::Or(l, r) => {
            search_expr_pushable_to_duckdb_at_depth(l, depth)
                && search_expr_pushable_to_duckdb_at_depth(r, depth)
        }
        SearchExpr::Not(inner) | SearchExpr::Group(inner) => {
            search_expr_pushable_to_duckdb_at_depth(inner, depth)
        }
        SearchExpr::IocMatch { values, .. } => !values.is_empty(),
        SearchExpr::InSubsearch {
            field,
            subsearch,
            subsearch_dataset,
            ..
        } => in_subsearch_pushable_to_duckdb(field, subsearch, *subsearch_dataset, depth),
    }
}

/// Returns `true` if `expr` can be compiled cleanly to a DuckDB SQL `WHERE` predicate.
pub fn search_expr_pushable_to_duckdb(expr: &SearchExpr) -> bool {
    search_expr_pushable_to_duckdb_at_depth(expr, 0)
}

/// Returns `true` if an `Aggregation` can be compiled directly into DuckDB SQL.
pub fn aggregation_pushable_to_duckdb(agg: &Aggregation) -> bool {
    if let Some(ref cond) = agg.condition {
        if !eval_expr_pushable_to_duckdb(cond) {
            return false;
        }
    }
    if let Some(ref fexpr) = agg.field_expr {
        if !eval_expr_pushable_to_duckdb(fexpr) {
            return false;
        }
    }
    matches!(
        agg.func,
        CoreAggFunc::Count
            | CoreAggFunc::Dc
            | CoreAggFunc::EstDc
            | CoreAggFunc::Sum
            | CoreAggFunc::Avg
            | CoreAggFunc::Min
            | CoreAggFunc::Max
            | CoreAggFunc::Values
            | CoreAggFunc::List
            | CoreAggFunc::Median
            | CoreAggFunc::Perc95
            | CoreAggFunc::Percentile(_)
            | CoreAggFunc::HistogramQuantile(_)
            | CoreAggFunc::Stdev
            | CoreAggFunc::Var
            | CoreAggFunc::Earliest
            | CoreAggFunc::Latest
            | CoreAggFunc::First
            | CoreAggFunc::Last
            | CoreAggFunc::Range
            | CoreAggFunc::Mode
    )
}

/// Returns `true` if a `Command` can be executed natively inside the Extended Gear-2 DuckDB
/// SQL pushdown pipeline at subsearch nesting `depth` (without tripping `pipes.rs`!).
pub fn command_pushable_to_duckdb_at_depth(cmd: &Command, depth: usize) -> bool {
    match cmd {
        Command::Where { condition } => search_expr_pushable_to_duckdb_at_depth(condition, depth),
        Command::Eval { assignments } => assignments
            .iter()
            .all(|a| eval_expr_pushable_to_duckdb(&a.expression)),
        Command::Stats { aggregations, .. }
        | Command::Chart { aggregations, .. }
        | Command::Timechart { aggregations, .. } => {
            aggregations.iter().all(aggregation_pushable_to_duckdb)
        }
        Command::EventStats { aggregations, .. } => {
            aggregations.iter().all(aggregation_pushable_to_duckdb)
        }
        Command::Top { .. }
        | Command::Rare { .. }
        | Command::Dedup { .. }
        | Command::Sort { .. }
        | Command::Head { .. }
        | Command::Tail { .. }
        | Command::Reverse
        | Command::Sample { .. }
        | Command::Rename { .. } => true,
        Command::Table { fields } => !fields.iter().any(|f| f.name != "*" && f.name.contains('*')),
        Command::Fields { fields, .. } => !fields.iter().any(|f| f.contains('*')),
        Command::Bin {
            span: BinSpan::Time(_),
            ..
        } => true,
        Command::Join {
            fields,
            subsearch,
            subsearch_dataset,
            ..
        } => {
            if depth >= MAX_DUCKDB_SUBSEARCH_DEPTH {
                return false;
            }
            if fields.is_empty() || fields.iter().any(|f| f.trim().is_empty()) {
                return false;
            }
            if !matches!(subsearch_dataset, None | Some(Dataset::Logs)) {
                return false;
            }
            if 1usize.saturating_add(count_query_subsearch_branches(subsearch))
                > MAX_DUCKDB_SUBSEARCH_BRANCHES
            {
                return false;
            }
            let (base_search, cmds) = unwind_query_parts(subsearch);
            search_expr_pushable_to_duckdb_at_depth(base_search, depth + 1)
                && cmds
                    .iter()
                    .all(|c| command_pushable_to_duckdb_at_depth(c, depth + 1))
        }
        _ => false,
    }
}

/// Returns `true` if a `Command` can be executed natively inside the Extended Gear-2 DuckDB
/// SQL pushdown pipeline (without tripping `pipes.rs`!).
pub fn command_pushable_to_duckdb(cmd: &Command) -> bool {
    command_pushable_to_duckdb_at_depth(cmd, 0)
}

// ============================================================================
// Required Column & Schema Inference
// ============================================================================

#[derive(Debug, Clone)]
pub(super) struct ScanColSpec {
    /// Original logical / storage OCSF field name used to read hot segments, cold Parquet, and
    /// cold JSON payloads (e.g. `"unmapped.AUID"`).
    pub(super) name: String,
    /// Strictly unique (ASCII case-insensitively) Arrow / DuckDB column name registered on
    /// `ocsf_stream_arrow`. Equals `name` whenever no case-collision exists.
    pub(super) duckdb_name: String,
    pub(super) dtype: DataType,
    pub(super) nullable: bool,
    pub(super) is_array_leaf: bool,
}

/// Deterministically disambiguate `specs` so every DuckDB column name on `ocsf_stream_arrow` is
/// strictly unique ASCII case-insensitively (and disjoint from `_all_text_leaves` when enabled),
/// returning `(arrow_schema, logical_to_duckdb, duckdb_to_logical)`.
pub(super) fn finalize_scan_col_specs_and_schema(
    specs: &mut [ScanColSpec],
    needs_all_text: bool,
) -> (Arc<Schema>, HashMap<String, String>, HashMap<String, String>) {
    let raw_names: Vec<&str> = specs.iter().map(|s| s.name.as_str()).collect();
    let reserved: &[&str] = if needs_all_text {
        &["_all_text_leaves"]
    } else {
        &[]
    };
    let duckdb_names =
        nano_spool::query::gear2_duckdb::disambiguate_duckdb_column_names_with_reserved(
            &raw_names,
            reserved,
        );
    let mut logical_to_duckdb = HashMap::new();
    let mut duckdb_to_logical = HashMap::new();
    let mut schema_fields: Vec<Field> =
        Vec::with_capacity(specs.len() + usize::from(needs_all_text));
    for (spec, dname) in specs.iter_mut().zip(duckdb_names) {
        if dname != spec.name {
            logical_to_duckdb.insert(spec.name.clone(), dname.clone());
            duckdb_to_logical.insert(dname.clone(), spec.name.clone());
        }
        spec.duckdb_name = dname;
        schema_fields.push(Field::new(
            &spec.duckdb_name,
            spec.dtype.clone(),
            spec.nullable,
        ));
    }
    if needs_all_text {
        schema_fields.push(Field::new("_all_text_leaves", DataType::Utf8, false));
    }
    (
        Arc::new(Schema::new(schema_fields)),
        logical_to_duckdb,
        duckdb_to_logical,
    )
}

/// Restore disambiguated DuckDB column names (e.g. `"unmapped.AUID_2"`) back to their original
/// case-sensitive logical OCSF field names (`"unmapped.AUID"`) when emitting JSON rows.
pub(super) fn restore_duckdb_col_names(
    cols: Vec<String>,
    duckdb_to_logical: &HashMap<String, String>,
) -> Vec<String> {
    if duckdb_to_logical.is_empty() {
        return cols;
    }
    let mut taken: HashSet<String> = cols
        .iter()
        .filter(|c| !duckdb_to_logical.contains_key(*c))
        .cloned()
        .collect();
    cols.into_iter()
        .map(|c| {
            if let Some(orig) = duckdb_to_logical.get(&c) {
                if taken.insert(orig.clone()) {
                    return orig.clone();
                }
            }
            taken.insert(c.clone());
            c
        })
        .collect()
}

pub(super) fn collect_required_columns_for_duckdb(
    scan_filter: &FilterExpr,
    stages: &[Command],
    class_uid_hint: Option<u32>,
    is_raw_output: bool,
) -> (BTreeSet<String>, bool, bool) {
    let mut cols = BTreeSet::new();
    let mut needs_all_text = false;

    if let Ok(cf) = CiCompiledFilter::compile(scan_filter) {
        cols.extend(cf.referenced_scalar_fields());
        needs_all_text |= cf.needs_all_text();
    }

    let mut derived: BTreeSet<String> = BTreeSet::new();
    let mut has_narrowing_stage = false;

    for cmd in stages {
        collect_cmd_input_cols(
            cmd,
            class_uid_hint,
            &mut derived,
            &mut cols,
            &mut needs_all_text,
            &mut has_narrowing_stage,
        );
    }

    let select_all_fields = is_raw_output && !has_narrowing_stage;
    if select_all_fields {
        for base_col in ["_id", "event_time_ms", "class_uid", "source_type"] {
            cols.insert(base_col.to_string());
        }
    }

    (cols, select_all_fields, needs_all_text)
}

pub(super) fn collect_cmd_input_cols(
    cmd: &Command,
    class_uid_hint: Option<u32>,
    derived: &mut BTreeSet<String>,
    cols: &mut BTreeSet<String>,
    needs_all_text: &mut bool,
    has_narrowing_stage: &mut bool,
) {
    fn add_ref(
        raw: &str,
        class_uid_hint: Option<u32>,
        derived: &BTreeSet<String>,
        cols: &mut BTreeSet<String>,
    ) {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "*" || derived.contains(trimmed) {
            return;
        }
        for cand in udm_filter_candidate_fields(trimmed, class_uid_hint) {
            cols.insert(cand.into_owned());
        }
        cols.insert(map_udm_to_ocsf_field_for_class(trimmed, class_uid_hint).into_owned());
    }

    fn walk_eval(
        e: &EvalExpression,
        class_uid_hint: Option<u32>,
        derived: &BTreeSet<String>,
        cols: &mut BTreeSet<String>,
    ) {
        match e {
            EvalExpression::Field(f) => {
                add_ref(f, class_uid_hint, derived, cols);
            }
            EvalExpression::Literal(_) => {}
            EvalExpression::BinaryOp { left, right, .. } => {
                walk_eval(left, class_uid_hint, derived, cols);
                walk_eval(right, class_uid_hint, derived, cols);
            }
            EvalExpression::FunctionCall { args, .. } => {
                for a in args {
                    walk_eval(a, class_uid_hint, derived, cols);
                }
            }
        }
    }

    fn walk_search(
        e: &SearchExpr,
        class_uid_hint: Option<u32>,
        derived: &BTreeSet<String>,
        cols: &mut BTreeSet<String>,
        needs_all_text: &mut bool,
    ) {
        match e {
            SearchExpr::Keyword(kw) => {
                let t = kw.trim();
                if !t.is_empty() && !t.chars().all(|c| c == '*') {
                    *needs_all_text = true;
                }
            }
            SearchExpr::FieldFilter { field, value, .. } => {
                let t = field.trim();
                if !t.is_empty() && t != "*" && !derived.contains(t) {
                    if let CoreValue::String(s) = value {
                        if let Some(concept) =
                            nanosiem_core::schema::ocsf_predicates::npl_value_concept(t, s)
                        {
                            for col in concept.columns() {
                                cols.insert((*col).to_string());
                            }
                        }
                    }
                    for cand in udm_filter_candidate_fields(t, class_uid_hint) {
                        cols.insert(cand.into_owned());
                    }
                }
            }
            SearchExpr::InList { field, values, .. } => {
                let t = field.trim();
                if !t.is_empty() && t != "*" && !derived.contains(t) {
                    for val in values {
                        if let CoreValue::String(s) = val {
                            if let Some(concept) =
                                nanosiem_core::schema::ocsf_predicates::npl_value_concept(t, s)
                            {
                                for col in concept.columns() {
                                    cols.insert((*col).to_string());
                                }
                            }
                        }
                    }
                    for cand in udm_filter_candidate_fields(t, class_uid_hint) {
                        cols.insert(cand.into_owned());
                    }
                }
            }
            SearchExpr::FieldFunctionFilter {
                field, function, ..
            } => {
                let t = field.trim();
                if !t.is_empty() && t != "*" && !derived.contains(t) {
                    for cand in udm_filter_candidate_fields(t, class_uid_hint) {
                        cols.insert(cand.into_owned());
                    }
                }
                walk_eval(function, class_uid_hint, derived, cols);
            }
            SearchExpr::FunctionFilter { function, .. }
            | SearchExpr::BooleanFunction(function)
            | SearchExpr::EvalPredicate(function) => {
                walk_eval(function, class_uid_hint, derived, cols);
            }
            SearchExpr::And(l, r) | SearchExpr::Or(l, r) => {
                walk_search(l, class_uid_hint, derived, cols, needs_all_text);
                walk_search(r, class_uid_hint, derived, cols, needs_all_text);
            }
            SearchExpr::Not(inner) | SearchExpr::Group(inner) => {
                walk_search(inner, class_uid_hint, derived, cols, needs_all_text);
            }
            SearchExpr::IocMatch { .. } => {
                for c in [
                    "src_endpoint.ip",
                    "dst_endpoint.ip",
                    "query.hostname",
                    "http_request.url.hostname",
                    "http_request.url.url_string",
                    "file.hashes.value",
                    "process.file.hashes.value",
                ] {
                    cols.insert(c.to_string());
                }
            }
            SearchExpr::InSubsearch { field, .. } => {
                // Collect only the outer LHS field candidates (never pollute LHS with RHS's internal fields).
                let t = field.trim();
                if !t.is_empty() && t != "*" && !derived.contains(t) {
                    for cand in udm_filter_candidate_fields(t, class_uid_hint) {
                        cols.insert(cand.into_owned());
                    }
                    cols.insert(map_udm_to_ocsf_field_for_class(t, class_uid_hint).into_owned());
                }
            }
            SearchExpr::LiteralComparison { .. } => {}
        }
    }

    match cmd {
        Command::Where { condition } => {
            walk_search(condition, class_uid_hint, derived, cols, needs_all_text);
        }
        Command::Eval { assignments } => {
            for a in assignments {
                walk_eval(&a.expression, class_uid_hint, derived, cols);
                derived.insert(a.field.clone());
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
            *has_narrowing_stage = true;
            for agg in aggregations {
                if let Some(ref f) = agg.field {
                    add_ref(f, class_uid_hint, derived, cols);
                }
                if let Some(ref fexpr) = agg.field_expr {
                    walk_eval(fexpr, class_uid_hint, derived, cols);
                }
                if let Some(ref cond) = agg.condition {
                    walk_eval(cond, class_uid_hint, derived, cols);
                }
                if matches!(
                    agg.func,
                    CoreAggFunc::Earliest | CoreAggFunc::Latest | CoreAggFunc::List
                ) {
                    cols.insert("event_time_ms".to_string());
                }
            }
            if let Some(gb) = group_by {
                for g in gb {
                    add_ref(g, class_uid_hint, derived, cols);
                }
            }
            let mut disambig = aggregations.clone();
            Aggregation::disambiguate_default_aliases(&mut disambig);
            for a in &disambig {
                derived.insert(a.output_alias());
            }
            if let Some(gb) = group_by {
                for g in gb {
                    derived.insert(map_udm_to_ocsf_field_for_class(g, class_uid_hint).into_owned());
                    derived.insert(g.clone());
                }
            }
        }
        Command::EventStats {
            aggregations,
            group_by,
        } => {
            for agg in aggregations {
                if let Some(ref f) = agg.field {
                    add_ref(f, class_uid_hint, derived, cols);
                }
                if let Some(ref fexpr) = agg.field_expr {
                    walk_eval(fexpr, class_uid_hint, derived, cols);
                }
                if let Some(ref cond) = agg.condition {
                    walk_eval(cond, class_uid_hint, derived, cols);
                }
                if matches!(
                    agg.func,
                    CoreAggFunc::Earliest | CoreAggFunc::Latest | CoreAggFunc::List
                ) {
                    cols.insert("event_time_ms".to_string());
                }
            }
            if let Some(gb) = group_by {
                for g in gb {
                    add_ref(g, class_uid_hint, derived, cols);
                }
            }
            let mut disambig = aggregations.clone();
            Aggregation::disambiguate_default_aliases(&mut disambig);
            for a in &disambig {
                derived.insert(a.output_alias());
            }
        }
        Command::Timechart {
            aggregations,
            split_by,
            ..
        } => {
            *has_narrowing_stage = true;
            cols.insert("event_time_ms".to_string());
            for agg in aggregations {
                if let Some(ref f) = agg.field {
                    add_ref(f, class_uid_hint, derived, cols);
                }
                if let Some(ref fexpr) = agg.field_expr {
                    walk_eval(fexpr, class_uid_hint, derived, cols);
                }
                if let Some(ref cond) = agg.condition {
                    walk_eval(cond, class_uid_hint, derived, cols);
                }
            }
            for s in split_by {
                add_ref(s, class_uid_hint, derived, cols);
            }
            derived.insert("_time_bucket_ms".to_string());
            derived.insert("time_bucket".to_string());
            derived.insert("_time".to_string());
            let mut disambig = aggregations.clone();
            Aggregation::disambiguate_default_aliases(&mut disambig);
            for a in &disambig {
                derived.insert(a.output_alias());
            }
        }
        Command::Top {
            field,
            by_fields,
            inject_bounds,
            ..
        }
        | Command::Rare {
            field,
            by_fields,
            inject_bounds,
            ..
        } => {
            *has_narrowing_stage = true;
            add_ref(field, class_uid_hint, derived, cols);
            for bf in by_fields {
                add_ref(bf, class_uid_hint, derived, cols);
            }
            if *inject_bounds {
                cols.insert("event_time_ms".to_string());
                derived.insert(super::detections::INTERNAL_MAX_TS_COL.to_string());
            }
            derived.insert("count".to_string());
            derived.insert("percent".to_string());
        }
        Command::Dedup { fields, .. } => {
            for f in fields {
                add_ref(f, class_uid_hint, derived, cols);
            }
        }
        Command::Sort { fields, .. } => {
            for sf in fields {
                add_ref(&sf.field, class_uid_hint, derived, cols);
            }
        }
        Command::Tail { .. } | Command::Reverse => {
            cols.insert("event_time_ms".to_string());
        }
        Command::Rename { mappings } => {
            for m in mappings {
                add_ref(&m.from, class_uid_hint, derived, cols);
                derived.insert(m.to.clone());
            }
        }
        Command::Table { fields } => {
            if !(fields.len() == 1 && fields[0].name == "*") {
                *has_narrowing_stage = true;
                for tf in fields {
                    add_ref(&tf.name, class_uid_hint, derived, cols);
                    if let Some(ref alias) = tf.alias {
                        derived.insert(alias.clone());
                    }
                }
            }
        }
        Command::Fields { fields, keep } => {
            if *keep {
                *has_narrowing_stage = true;
            }
            for f in fields {
                add_ref(f, class_uid_hint, derived, cols);
            }
        }
        Command::Bin { field, alias, .. } => {
            if let Some(f) = field {
                add_ref(f, class_uid_hint, derived, cols);
            } else {
                cols.insert("event_time_ms".to_string());
            }
            derived.insert(alias.clone().unwrap_or_else(|| "time_bucket".to_string()));
        }
        Command::Join { fields, .. } => {
            for f in fields {
                add_ref(f, class_uid_hint, derived, cols);
            }
        }
        _ => {}
    }
}

fn split_array_bracket_path(col: &str) -> Option<(&str, &str)> {
    let idx = col.find("[]")?;
    let arr = &col[..idx];
    let rest = &col[idx + 2..];
    let sub = rest.strip_prefix('.').unwrap_or(rest);
    Some((arr, sub))
}

fn resolve_array_leaf_against_keys<'a, F, I>(
    col: &str,
    children_of: F,
    array_keys: I,
) -> Option<(String, Option<String>)>
where
    F: Fn(&str) -> Option<Vec<&'a str>>,
    I: IntoIterator<Item = &'a str>,
{
    let keys: Vec<&'a str> = array_keys.into_iter().collect();
    let direct_norm = normalize_array_path(col);
    if let Some(children) = children_of(direct_norm) {
        if children.contains(&PRIMITIVE_ARRAY_ELEM_LEAF) {
            return Some((
                direct_norm.to_string(),
                Some(PRIMITIVE_ARRAY_ELEM_LEAF.to_string()),
            ));
        }
        return Some((direct_norm.to_string(), None));
    }
    if let Some((arr, sub)) = split_array_bracket_path(col) {
        if let Some(children) = children_of(arr) {
            if sub.is_empty() {
                if children.contains(&PRIMITIVE_ARRAY_ELEM_LEAF) {
                    return Some((
                        arr.to_string(),
                        Some(PRIMITIVE_ARRAY_ELEM_LEAF.to_string()),
                    ));
                }
                return Some((arr.to_string(), None));
            }
            if children.contains(&sub) {
                return Some((arr.to_string(), Some(sub.to_string())));
            }
        }
    }
    let col_flat = if col.contains("[]") {
        Some(col.replace("[]", ""))
    } else {
        None
    };
    let mut best: Option<(usize, String, Option<String>)> = None;
    for &arr_path in &keys {
        if let Some(child) = col
            .strip_prefix(arr_path)
            .and_then(|rest| rest.strip_prefix('.'))
        {
            if let Some(children) = children_of(arr_path) {
                if children.contains(&child) {
                    let score = arr_path.len();
                    if best.as_ref().is_none_or(|(b, _, _)| score > *b) {
                        best = Some((score, arr_path.to_string(), Some(child.to_string())));
                    }
                }
            }
        } else if arr_path.contains("[]") {
            let flat = arr_path.replace("[]", "");
            let target_col = col_flat.as_deref().unwrap_or(col);
            if target_col == flat {
                if let Some(children) = children_of(arr_path) {
                    let leaf = if children.contains(&PRIMITIVE_ARRAY_ELEM_LEAF) {
                        Some(PRIMITIVE_ARRAY_ELEM_LEAF.to_string())
                    } else {
                        None
                    };
                    let score = arr_path.len();
                    if best.as_ref().is_none_or(|(b, _, _)| score > *b) {
                        best = Some((score, arr_path.to_string(), leaf));
                    }
                }
            } else if let Some(child) = target_col
                .strip_prefix(&flat)
                .and_then(|rest| rest.strip_prefix('.'))
            {
                if let Some(children) = children_of(arr_path) {
                    if children.contains(&child) {
                        let score = arr_path.len();
                        if best.as_ref().is_none_or(|(b, _, _)| score > *b) {
                            best = Some((score, arr_path.to_string(), Some(child.to_string())));
                        }
                    }
                }
            }
        }
    }
    best.map(|(_, a, c)| (a, c))
}

pub(super) fn resolve_array_leaf_in_stripe(
    col: &str,
    s_dir: &nano_spool::storage::StripeDirectory,
) -> Option<(String, Option<String>)> {
    if s_dir.arrays.is_empty() || s_dir.columns.contains_key(col) {
        return None;
    }
    resolve_array_leaf_against_keys(
        col,
        |arr_path| {
            s_dir
                .arrays
                .get(arr_path)
                .map(|d| d.columns.keys().map(String::as_str).collect())
        },
        s_dir.arrays.keys().map(String::as_str),
    )
}

fn resolve_array_leaf_in_loaded(
    col: &str,
    arrays: &HashMap<String, ArrayStructStripe>,
) -> Option<(String, Option<String>)> {
    if arrays.is_empty() {
        return None;
    }
    resolve_array_leaf_against_keys(
        col,
        |arr_path| {
            arrays
                .get(arr_path)
                .map(|a| a.columns.keys().map(String::as_str).collect())
        },
        arrays.keys().map(String::as_str),
    )
}

fn unify_arrow_dtype(a: &DataType, b: &DataType) -> DataType {
    if a == b {
        return a.clone();
    }
    let is_int = |d: &DataType| {
        matches!(
            d,
            DataType::Int8
                | DataType::Int16
                | DataType::Int32
                | DataType::Int64
                | DataType::UInt8
                | DataType::UInt16
                | DataType::UInt32
                | DataType::UInt64
        )
    };
    let is_float = |d: &DataType| matches!(d, DataType::Float32 | DataType::Float64);
    if is_int(a) && is_int(b) {
        if matches!(a, DataType::UInt64) && matches!(b, DataType::UInt64) {
            return DataType::UInt64;
        }
        return DataType::Int64;
    }
    if (is_int(a) || is_float(a)) && (is_int(b) || is_float(b)) {
        return DataType::Float64;
    }
    DataType::Utf8
}

pub(super) fn infer_column_specs(
    segments: &[Arc<SegmentReader>],
    logical_cols: &[String],
    cold_types: Option<&HashMap<String, DataType>>,
) -> Vec<ScanColSpec> {
    let mut specs = Vec::with_capacity(logical_cols.len());
    for col in logical_cols {
        if col == ROW_ADDR_COL {
            specs.push(ScanColSpec {
                name: col.clone(),
                duckdb_name: col.clone(),
                dtype: DataType::UInt64,
                nullable: false,
                is_array_leaf: false,
            });
            continue;
        }
        if col == "event_time_ms" || col == "ingest_time_ms" {
            specs.push(ScanColSpec {
                name: col.clone(),
                duckdb_name: col.clone(),
                dtype: DataType::Int64,
                nullable: false,
                is_array_leaf: false,
            });
            continue;
        }
        if col == "class_uid" {
            specs.push(ScanColSpec {
                name: col.clone(),
                duckdb_name: col.clone(),
                dtype: DataType::Int64,
                nullable: false,
                is_array_leaf: false,
            });
            continue;
        }
        if col == "_id" || col == "source_type" {
            specs.push(ScanColSpec {
                name: col.clone(),
                duckdb_name: col.clone(),
                dtype: DataType::Utf8,
                nullable: false,
                is_array_leaf: false,
            });
            continue;
        }

        let mut seen_dtype: Option<ColumnDtype> = None;
        let mut mixed = false;
        let mut saw_array_leaf = false;
        for seg in segments {
            let resolved =
                CompatAdapter::resolve_field(col, seg.ocsf_version(), seg.class_uid(), None);
            for stripe in &seg.footer().stripes {
                let mut matched_scalar = false;
                for phys in resolved.physical_paths() {
                    if let Some(cmeta) = stripe.columns.get(phys) {
                        matched_scalar = true;
                        match seen_dtype {
                            None => seen_dtype = Some(cmeta.dtype),
                            Some(prev) if prev == cmeta.dtype => {}
                            Some(_) => {
                                mixed = true;
                                break;
                            }
                        }
                    }
                }
                if find_json_string_parent_col(col, |prefix| {
                    stripe.columns.contains_key(prefix)
                        || stripe.arrays.get(prefix).is_some_and(|d| {
                            d.columns
                                .contains_key(nano_spool::storage::dremel::PRIMITIVE_ELEM_LEAF)
                        })
                })
                .is_some()
                    || resolved.physical_paths().iter().any(|p| {
                        find_json_string_parent_col(p, |prefix| {
                            stripe.columns.contains_key(prefix)
                                || stripe.arrays.get(prefix).is_some_and(|d| {
                                    d.columns.contains_key(
                                        nano_spool::storage::dremel::PRIMITIVE_ELEM_LEAF,
                                    )
                                })
                        })
                        .is_some()
                    })
                {
                    saw_array_leaf = true;
                    mixed = true;
                }
                if !matched_scalar
                    && (resolve_array_leaf_in_stripe(col, stripe).is_some()
                        || resolved
                            .physical_paths()
                            .iter()
                            .any(|p| resolve_array_leaf_in_stripe(p, stripe).is_some()))
                {
                    saw_array_leaf = true;
                }
                if mixed {
                    break;
                }
            }
            if mixed {
                break;
            }
        }

        if seen_dtype.is_none() && saw_array_leaf {
            specs.push(ScanColSpec {
                name: col.clone(),
                duckdb_name: col.clone(),
                dtype: DataType::Utf8,
                nullable: false,
                is_array_leaf: true,
            });
            continue;
        }

        let mut dtype = if mixed {
            DataType::Utf8
        } else {
            match seen_dtype {
                Some(ColumnDtype::Int64) => DataType::Int64,
                Some(ColumnDtype::UInt64) => DataType::UInt64,
                Some(ColumnDtype::Float64) => DataType::Float64,
                Some(ColumnDtype::Bool) => DataType::Boolean,
                _ => DataType::Utf8,
            }
        };

        // NEW-P1-7: Incorporate native Parquet typed column schema from cold batches so cold-only
        // windows (`segments.is_empty()`) NEVER fall back to `Utf8` (`"9" > "100"` bug!), and
        // list-typed cold Parquet columns set `saw_array_leaf = true` matching hot Dremel segments.
        if let Some(ct_map) = cold_types {
            if let Some(cold_dt) = ct_map.get(col) {
                if matches!(cold_dt, DataType::List(_) | DataType::LargeList(_)) {
                    saw_array_leaf = true;
                }
                let norm_cold = match cold_dt {
                    DataType::Int8 | DataType::Int16 | DataType::Int32 | DataType::Int64 => {
                        DataType::Int64
                    }
                    DataType::UInt8 | DataType::UInt16 | DataType::UInt32 | DataType::UInt64 => {
                        DataType::UInt64
                    }
                    DataType::Float32 | DataType::Float64 | DataType::Decimal128(_, _) => {
                        DataType::Float64
                    }
                    DataType::Boolean => DataType::Boolean,
                    _ => DataType::Utf8,
                };
                if seen_dtype.is_none() && !mixed {
                    dtype = norm_cold;
                } else {
                    dtype = unify_arrow_dtype(&dtype, &norm_cold);
                }
            }
        }

        let nullable = !matches!(dtype, DataType::Utf8);
        specs.push(ScanColSpec {
            name: col.clone(),
            duckdb_name: col.clone(),
            dtype,
            nullable,
            is_array_leaf: saw_array_leaf,
        });
    }
    specs
}

// ============================================================================
// Stripe View + Streaming Ingestion into DuckDB (Zero 50k Cap!)
// ============================================================================

pub(super) struct PushdownStripeView<'a> {
    batch: &'a StripeBatch,
    arrays: &'a HashMap<String, ArrayStructStripe>,
    array_leaf_map: HashMap<String, (String, Option<String>)>,
    json_string_parent_map: HashMap<String, (String, String)>,
    array_json_string_leaf_map: HashMap<String, (String, String)>,
    /// Pre-resolved `CompatAdapter::resolve_field` entries for single-source / source-agnostic
    /// stripes so per-row evaluation and `CiStripePreparedEval` avoid repeated compat resolution
    /// and unlock zero-alloc `DictLut` / typed numeric column scans (`CP-5`).
    resolved_cache: HashMap<String, ResolvedField>,
    ocsf_version: OcsfVersion,
    class_uid: u32,
    single_source_type: Option<&'a str>,
    row_source_types: Option<&'a [String]>,
}

impl<'a> PushdownStripeView<'a> {
    pub(super) fn new(
        batch: &'a StripeBatch,
        arrays: &'a HashMap<String, ArrayStructStripe>,
        ocsf_version: OcsfVersion,
        class_uid: u32,
        single_source_type: Option<&'a str>,
        row_source_types: Option<&'a [String]>,
        logical_fields: impl IntoIterator<Item = &'a str>,
    ) -> Self {
        let mut array_leaf_map = HashMap::new();
        let mut json_string_parent_map = HashMap::new();
        let mut array_json_string_leaf_map = HashMap::new();
        let mut resolved_cache = HashMap::new();
        let uniform_source = single_source_type.is_some() || row_source_types.is_none();
        for f in logical_fields {
            let rf = CompatAdapter::resolve_field(f, ocsf_version, class_uid, single_source_type);
            let direct_phys = batch.columns.contains_key(f)
                || rf
                    .candidates
                    .iter()
                    .any(|c| batch.columns.contains_key(&c.physical_path));
            if !arrays.is_empty() && !batch.columns.contains_key(f) {
                if let Some(target) = resolve_array_leaf_in_loaded(f, arrays).or_else(|| {
                    rf.candidates
                        .iter()
                        .find_map(|c| resolve_array_leaf_in_loaded(&c.physical_path, arrays))
                }) {
                    array_leaf_map.insert(f.to_string(), target);
                } else if !direct_phys {
                    if let Some(arr_json) = std::iter::once(f)
                        .chain(rf.candidates.iter().map(|c| c.physical_path.as_str()))
                        .find_map(|cand| {
                            find_json_string_parent_col(cand, |p| {
                                arrays.get(p).is_some_and(|a| {
                                    a.columns.contains_key(
                                        nano_spool::storage::dremel::PRIMITIVE_ELEM_LEAF,
                                    )
                                })
                            })
                        })
                    {
                        array_json_string_leaf_map.insert(f.to_string(), arr_json);
                    }
                }
            }
            if !array_leaf_map.contains_key(f)
                && !array_json_string_leaf_map.contains_key(f)
            {
                if let Some(parent_target) = rf.candidates.iter().find_map(|c| {
                    find_json_string_parent_col(&c.physical_path, |p| batch.columns.contains_key(p))
                }) {
                    json_string_parent_map.insert(f.to_string(), parent_target);
                }
            }
            if uniform_source && !resolved_cache.contains_key(f) {
                resolved_cache.insert(f.to_string(), rf);
            }
        }
        Self {
            batch,
            arrays,
            array_leaf_map,
            json_string_parent_map,
            array_json_string_leaf_map,
            resolved_cache,
            ocsf_version,
            class_uid,
            single_source_type,
            row_source_types,
        }
    }

    #[inline]
    fn resolve_direct_nonpoly_column(&self, field: &str) -> Option<&ColumnData> {
        if self.array_leaf_map.contains_key(field)
            || self.json_string_parent_map.contains_key(field)
            || self.array_json_string_leaf_map.contains_key(field)
        {
            return None;
        }
        let sys_phys = match field {
            "event_time_ms" | "time" | "_event_time_ms" => Some(COL_EVENT_TIME_MS),
            "ingest_time_ms" | "_ingest_time_ms" => Some(COL_INGEST_TIME_MS),
            "class_uid" | "_class_uid" => Some(COL_CLASS_UID),
            "source_type_id" | "_source_type_id" => Some(COL_SOURCE_TYPE_ID),
            _ => None,
        };
        if let Some(p) = sys_phys {
            let col = self.batch.column(p)?;
            return if col.json_types.is_none() {
                Some(col)
            } else {
                None
            };
        }
        if matches!(
            field,
            "source_type" | "_source_type" | "id" | "_id" | "ocsf_version" | "_ocsf_version"
        ) {
            return None;
        }
        let rf = self.resolved_cache.get(field)?;
        if rf.candidates.len() == 1 {
            let cand = &rf.candidates[0];
            if cand.transform == ValueTransform::Identity && !cand.may_be_in_unmapped_tail {
                let col = self.batch.column(&cand.physical_path)?;
                if col.json_types.is_none() {
                    return Some(col);
                }
            }
        } else if !rf.needs_unmapped_tail {
            if let Some(first) = rf.candidates.first() {
                if first.transform == ValueTransform::Identity
                    && first.source_type_hint.is_none()
                    && !first.may_be_in_unmapped_tail
                    && rf.candidates[1..].iter().all(|c| {
                        !c.may_be_in_unmapped_tail && self.batch.column(&c.physical_path).is_none()
                    })
                {
                    let col = self.batch.column(&first.physical_path)?;
                    if col.json_types.is_none() {
                        return Some(col);
                    }
                }
            }
        }
        None
    }

    #[inline]
    fn resolve_direct_dict_string(&self, field: &str) -> Option<(&[String], &[u16], &PresenceBitmap)> {
        let col = self.resolve_direct_nonpoly_column(field)?;
        match &col.values {
            ColumnValues::DictStrings { dict, codes } => {
                Some((dict.as_slice(), codes.as_slice(), &col.presence))
            }
            _ => None,
        }
    }

    #[inline]
    fn resolve_constant_scalar(&self, field: &str) -> Option<&str> {
        if self.array_leaf_map.contains_key(field)
            || self.json_string_parent_map.contains_key(field)
            || self.array_json_string_leaf_map.contains_key(field)
        {
            return None;
        }
        if field == "source_type" || field == "_source_type" {
            return self.single_source_type;
        }
        if field == "ocsf_version" || field == "_ocsf_version" {
            return Some(self.ocsf_version.as_str());
        }
        if let Some((dict, _, presence)) = self.resolve_direct_dict_string(field) {
            if dict.len() == 1 && presence.all_true() {
                return Some(dict[0].as_str());
            }
            if !presence.any_true() {
                return Some("");
            }
        }
        if matches!(
            field,
            "event_time_ms"
                | "time"
                | "_event_time_ms"
                | "ingest_time_ms"
                | "_ingest_time_ms"
                | "class_uid"
                | "_class_uid"
                | "source_type_id"
                | "_source_type_id"
                | "id"
                | "_id"
                | "ocsf_version"
                | "_ocsf_version"
        ) {
            return None;
        }
        if let Some(rf) = self.resolved_cache.get(field) {
            if !rf.needs_unmapped_tail
                && self.batch.column(field).is_none()
                && rf.candidates.iter().all(|c| {
                    !c.may_be_in_unmapped_tail && self.batch.column(&c.physical_path).is_none()
                })
                && self.batch.column(UNMAPPED_TAIL_COLUMN).is_none()
            {
                return Some("");
            }
        }
        None
    }

    fn resolve_scalar_cow<'s>(&'s self, logical_path: &str, row_idx: usize) -> Cow<'s, str> {
        if logical_path == "source_type" || logical_path == "_source_type" {
            return Cow::Borrowed(self.row_source_type(row_idx).unwrap_or(""));
        }
        if logical_path == "ocsf_version" || logical_path == "_ocsf_version" {
            return Cow::Borrowed(self.ocsf_version.as_str());
        }
        if let Some(col) = self.resolve_direct_nonpoly_column(logical_path) {
            if let Some(s) = col.as_str(row_idx) {
                return Cow::Borrowed(s);
            }
            if !col.is_present(row_idx) {
                return Cow::Borrowed("");
            }
            return Cow::Owned(col.value_as_string(row_idx));
        }
        Cow::Owned(self.resolve_scalar(logical_path, row_idx))
    }

    fn resolve_duckdb_array_leaf_str(&self, logical_path: &str, row_idx: usize) -> Option<String> {
        let (arr_path, child_opt) = self.array_leaf_map.get(logical_path)?;
        let arr = self.arrays.get(arr_path)?;
        if let Some(child) = child_opt {
            let range = arr.row_leaf_range(row_idx);
            let mut vals = Vec::with_capacity(range.len());
            for abs in range {
                if arr.is_present(child, abs) {
                    let s = arr.get_value_as_string(child, abs);
                    if !s.is_empty() {
                        vals.push(s);
                    }
                }
            }
            return Some(match vals.len() {
                0 => String::new(),
                1 => vals.into_iter().next().unwrap(),
                _ => serde_json::to_string(&vals).unwrap_or_default(),
            });
        }
        Some(serde_json::to_string(&arr.reconstruct_row(row_idx)).unwrap_or_default())
    }

    fn row_source_type(&self, row_idx: usize) -> Option<&str> {
        if let Some(s) = self.single_source_type {
            return Some(s);
        }
        if let Some(v) = self.row_source_types.and_then(|arr| arr.get(row_idx)) {
            if !v.is_empty() {
                return Some(v.as_str());
            }
        }
        self.batch
            .column("_source_type")
            .or_else(|| self.batch.column("source_type"))
            .and_then(|c| c.as_str(row_idx))
            .filter(|s| !s.is_empty())
    }

    fn resolve_json_or_unmapped_multi_values(
        &self,
        field: &str,
        row_idx: usize,
    ) -> Option<(Vec<String>, Option<String>)> {
        let rf_owned;
        let rf = if let Some(cached) = self.resolved_cache.get(field) {
            cached
        } else {
            rf_owned = CompatAdapter::resolve_field(
                field,
                self.ocsf_version,
                self.class_uid,
                self.row_source_type(row_idx),
            );
            &rf_owned
        };
        let mut any_direct_present = false;
        for cand in &rf.candidates {
            if let Some(col) = self.batch.column(&cand.physical_path) {
                if col.is_present(row_idx) {
                    if let Some(s) = col.as_str(row_idx) {
                        if s.is_empty() {
                            continue;
                        }
                        any_direct_present = true;
                        let is_unmapped = cand.may_be_in_unmapped_tail
                            || cand.physical_path == "unmapped"
                            || cand.physical_path.starts_with("unmapped.")
                            || cand.physical_path == "ext"
                            || cand.physical_path.starts_with("ext.");
                        if is_unmapped && s.starts_with('[') && s.ends_with(']') {
                            if let Some(elems) = try_parse_json_primitive_array_str(s) {
                                let transformed: Vec<String> = elems
                                    .into_iter()
                                    .map(|e| cand.transform.apply(&e))
                                    .filter(|e| !e.is_empty())
                                    .collect();
                                if !transformed.is_empty() {
                                    return Some((transformed, Some(s.to_string())));
                                }
                            }
                        }
                        break;
                    } else {
                        any_direct_present = true;
                        break;
                    }
                }
            }
        }
        if any_direct_present {
            return None;
        }
        if let Some((parent_col, sub_path)) = self.json_string_parent_map.get(field) {
            let vals = self
                .batch
                .column(parent_col)
                .and_then(|c| c.as_str(row_idx))
                .and_then(try_parse_json_container_str)
                .map(|doc| {
                    let expand = parent_col == "unmapped"
                        || parent_col.starts_with("unmapped.")
                        || parent_col == "ext"
                        || parent_col.starts_with("ext.");
                    extract_json_leaf_strings(&doc, sub_path, expand)
                })
                .unwrap_or_default();
            if !vals.is_empty() || self.batch.column(UNMAPPED_TAIL_COLUMN).is_none() {
                return Some((vals, None));
            }
        }
        if let Some((arr_path, sub_path)) = self.array_json_string_leaf_map.get(field) {
            if let Some(arr) = self.arrays.get(arr_path) {
                let range = arr.row_leaf_range(row_idx);
                let mut vals = Vec::new();
                for abs in range {
                    if arr.is_present(nano_spool::storage::dremel::PRIMITIVE_ELEM_LEAF, abs) {
                        let raw = arr.get_value_as_string(
                            nano_spool::storage::dremel::PRIMITIVE_ELEM_LEAF,
                            abs,
                        );
                        if let Some(parsed) = try_parse_json_container_str(&raw) {
                            vals.extend(extract_json_leaf_strings(&parsed, sub_path, false));
                        }
                    }
                }
                if !vals.is_empty() || self.batch.column(UNMAPPED_TAIL_COLUMN).is_none() {
                    return Some((vals, None));
                }
            }
        }
        if let Some(tail_str) = self
            .batch
            .column(UNMAPPED_TAIL_COLUMN)
            .and_then(|c| c.as_str(row_idx))
        {
            if tail_str.starts_with('{') {
                if let Ok(tail_json) = serde_json::from_str::<Value>(tail_str) {
                    for cand in &rf.candidates {
                        let expand = cand.may_be_in_unmapped_tail
                            || cand.physical_path == "unmapped"
                            || cand.physical_path.starts_with("unmapped.")
                            || cand.physical_path == "ext"
                            || cand.physical_path.starts_with("ext.");
                        let vals = if let Some(bare) = cand.physical_path.strip_prefix("unmapped.") {
                            let mut v = extract_json_leaf_strings(&tail_json, bare, expand);
                            if v.is_empty() {
                                v = extract_json_leaf_strings(
                                    &tail_json,
                                    &cand.physical_path,
                                    expand,
                                );
                            }
                            v
                        } else if let Some(sr) = tail_json.get("__spilled_root__") {
                            extract_json_leaf_strings(sr, &cand.physical_path, expand)
                        } else {
                            Vec::new()
                        };
                        if !vals.is_empty() {
                            let transformed: Vec<String> = vals
                                .into_iter()
                                .map(|e| cand.transform.apply(&e))
                                .filter(|e| !e.is_empty())
                                .collect();
                            if !transformed.is_empty() {
                                return Some((transformed, None));
                            }
                        }
                    }
                }
            }
        }
        None
    }

    fn resolve_scalar(&self, logical_path: &str, row_idx: usize) -> String {
        if logical_path == "class_uid" || logical_path == "_class_uid" {
            return self.class_uid.to_string();
        }
        if logical_path == "source_type" || logical_path == "_source_type" {
            return self.row_source_type(row_idx).unwrap_or("").to_string();
        }
        if logical_path == "event_time_ms" || logical_path == "_event_time_ms" {
            if let Some(ts) = self
                .batch
                .get_i64("_event_time_ms", row_idx)
                .or_else(|| self.batch.get_i64("event_time_ms", row_idx))
            {
                return ts.to_string();
            }
        }
        if logical_path == "ingest_time_ms" || logical_path == "_ingest_time_ms" {
            if let Some(ts) = self
                .batch
                .get_i64("_ingest_time_ms", row_idx)
                .or_else(|| self.batch.get_i64("ingest_time_ms", row_idx))
            {
                return ts.to_string();
            }
        }
        if logical_path == "ocsf_version" || logical_path == "_ocsf_version" {
            return self.ocsf_version.as_str().to_string();
        }
        if logical_path == "_id" {
            if let Some(id_bytes) = self.batch.get_id(row_idx) {
                return uuid::Uuid::from_bytes(id_bytes).to_string();
            }
            return self.batch.get_value_as_string("_id", row_idx);
        }
        if let Some(arr_str) = self.resolve_duckdb_array_leaf_str(logical_path, row_idx) {
            return arr_str;
        }
        let resolved = CompatAdapter::resolve_field(
            logical_path,
            self.ocsf_version,
            self.class_uid,
            self.row_source_type(row_idx),
        );
        let direct = resolved.coalesce_with(self.row_source_type(row_idx), |phys| {
            let s = self.batch.get_value_as_string(phys, row_idx);
            (!s.is_empty()).then_some(s)
        });
        if !direct.is_empty() {
            return direct;
        }
        let raw = self.batch.get_value_as_string(logical_path, row_idx);
        if !raw.is_empty() {
            return raw;
        }
        if let Some((vals, _)) = self.resolve_json_or_unmapped_multi_values(logical_path, row_idx) {
            return match vals.len() {
                0 => String::new(),
                1 => vals.into_iter().next().unwrap(),
                _ => serde_json::to_string(&vals).unwrap_or_default(),
            };
        }
        // Dynamic parent JSON-string fallback (even when `logical_path` wasn't pre-registered in `new`)
        for cand in &resolved.candidates {
            if let Some((parent, sub)) =
                find_json_string_parent_col(&cand.physical_path, |p| self.batch.column(p).is_some())
            {
                if let Some(raw_parent) = self.batch.column(&parent).and_then(|c| c.as_str(row_idx))
                {
                    if let Some(parsed) = try_parse_json_container_str(raw_parent) {
                        let expand = parent == "unmapped"
                            || parent.starts_with("unmapped.")
                            || parent == "ext"
                            || parent.starts_with("ext.");
                        let vals = extract_json_leaf_strings(&parsed, &sub, expand);
                        if !vals.is_empty() {
                            return match vals.len() {
                                1 => vals.into_iter().next().unwrap(),
                                _ => serde_json::to_string(&vals).unwrap_or_default(),
                            };
                        }
                    }
                }
            }
        }
        String::new()
    }

    fn resolve_opt_i64(&self, logical_path: &str, row_idx: usize) -> Option<i64> {
        if logical_path == "class_uid" || logical_path == "_class_uid" {
            return Some(self.class_uid as i64);
        }
        if logical_path == "event_time_ms" || logical_path == "_event_time_ms" {
            if let Some(v) = self
                .batch
                .get_i64("_event_time_ms", row_idx)
                .or_else(|| self.batch.get_i64("event_time_ms", row_idx))
            {
                return Some(v);
            }
        }
        if logical_path == "ingest_time_ms" || logical_path == "_ingest_time_ms" {
            if let Some(v) = self
                .batch
                .get_i64("_ingest_time_ms", row_idx)
                .or_else(|| self.batch.get_i64("ingest_time_ms", row_idx))
            {
                return Some(v);
            }
        }
        if let Some(v) = self.batch.get_i64(logical_path, row_idx) {
            return Some(v);
        }
        let resolved = CompatAdapter::resolve_field(
            logical_path,
            self.ocsf_version,
            self.class_uid,
            self.row_source_type(row_idx),
        );
        for phys in resolved.physical_paths() {
            if let Some(v) = self.batch.get_i64(phys, row_idx) {
                return Some(v);
            }
        }
        let s = self.resolve_scalar(logical_path, row_idx);
        s.trim().parse::<i64>().ok()
    }

    fn resolve_opt_u64(&self, logical_path: &str, row_idx: usize) -> Option<u64> {
        if let Some(v) = self.batch.get_u64(logical_path, row_idx) {
            return Some(v);
        }
        let resolved = CompatAdapter::resolve_field(
            logical_path,
            self.ocsf_version,
            self.class_uid,
            self.row_source_type(row_idx),
        );
        for phys in resolved.physical_paths() {
            if let Some(v) = self.batch.get_u64(phys, row_idx) {
                return Some(v);
            }
        }
        let s = self.resolve_scalar(logical_path, row_idx);
        s.trim().parse::<u64>().ok()
    }

    fn resolve_opt_f64(&self, logical_path: &str, row_idx: usize) -> Option<f64> {
        if let Some(v) = self.batch.get_f64(logical_path, row_idx) {
            return Some(v);
        }
        let resolved = CompatAdapter::resolve_field(
            logical_path,
            self.ocsf_version,
            self.class_uid,
            self.row_source_type(row_idx),
        );
        for phys in resolved.physical_paths() {
            if let Some(v) = self.batch.get_f64(phys, row_idx) {
                return Some(v);
            }
        }
        let s = self.resolve_scalar(logical_path, row_idx);
        s.trim().parse::<f64>().ok().filter(|f| f.is_finite())
    }

    fn resolve_opt_bool(&self, logical_path: &str, row_idx: usize) -> Option<bool> {
        if let Some(v) = self.batch.get_bool(logical_path, row_idx) {
            return Some(v);
        }
        let resolved = CompatAdapter::resolve_field(
            logical_path,
            self.ocsf_version,
            self.class_uid,
            self.row_source_type(row_idx),
        );
        for phys in resolved.physical_paths() {
            if let Some(v) = self.batch.get_bool(phys, row_idx) {
                return Some(v);
            }
        }
        match self.resolve_scalar(logical_path, row_idx).trim().to_ascii_lowercase().as_str() {
            "true" | "1" => Some(true),
            "false" | "0" => Some(false),
            _ => None,
        }
    }
}

impl StripeColumnView for PushdownStripeView<'_> {
    fn scalar_value(&self, field: &str, row_idx: usize) -> String {
        self.resolve_scalar(field, row_idx)
    }

    #[inline]
    fn scalar_value_cow<'s>(&'s self, field: &str, row_idx: usize) -> Cow<'s, str> {
        self.resolve_scalar_cow(field, row_idx)
    }

    #[inline]
    fn dict_string_column(&self, field: &str) -> Option<(&[String], &[u16], &PresenceBitmap)> {
        self.resolve_direct_dict_string(field)
    }

    #[inline]
    fn constant_scalar_value(&self, field: &str) -> Option<&str> {
        self.resolve_constant_scalar(field)
    }

    #[inline]
    fn int64_column(&self, field: &str) -> Option<(&[i64], &PresenceBitmap)> {
        let col = self.resolve_direct_nonpoly_column(field)?;
        match &col.values {
            ColumnValues::Int64(v) => Some((v.as_slice(), &col.presence)),
            _ => None,
        }
    }

    #[inline]
    fn uint64_column(&self, field: &str) -> Option<(&[u64], &PresenceBitmap)> {
        let col = self.resolve_direct_nonpoly_column(field)?;
        match &col.values {
            ColumnValues::UInt64(v) => Some((v.as_slice(), &col.presence)),
            _ => None,
        }
    }

    #[inline]
    fn float64_column(&self, field: &str) -> Option<(&[f64], &PresenceBitmap)> {
        let col = self.resolve_direct_nonpoly_column(field)?;
        match &col.values {
            ColumnValues::Float64(v) => Some((v.as_slice(), &col.presence)),
            _ => None,
        }
    }

    #[inline]
    fn bool_column(&self, field: &str) -> Option<(&[bool], &PresenceBitmap)> {
        let col = self.resolve_direct_nonpoly_column(field)?;
        match &col.values {
            ColumnValues::Bool(v) => Some((v.as_slice(), &col.presence)),
            _ => None,
        }
    }

    #[inline]
    fn ipv4_column(&self, field: &str) -> Option<(&[u32], &PresenceBitmap)> {
        let col = self.resolve_direct_nonpoly_column(field)?;
        match &col.values {
            ColumnValues::Ipv4(v) => Some((v.as_slice(), &col.presence)),
            _ => None,
        }
    }

    fn array_len(&self, array_path: &str, row_idx: usize) -> usize {
        let norm = normalize_array_path(array_path);
        if let Some(a) = self.arrays.get(norm) {
            return a.row_leaf_range(row_idx).len();
        }
        if CompatAdapter::is_bare_unmapped_fallback_eligible(norm) {
            let u = format!("unmapped.{norm}");
            if let Some(a) = self.arrays.get(&u) {
                return a.row_leaf_range(row_idx).len();
            }
            if let Some(raw) = self.batch.column(&u).and_then(|c| c.as_str(row_idx)) {
                if let Some(Value::Array(items)) = try_parse_json_container_str(raw) {
                    return items.len();
                }
            }
        }
        if let Some(raw) = self.batch.column(norm).and_then(|c| c.as_str(row_idx)) {
            if let Some(Value::Array(items)) = try_parse_json_container_str(raw) {
                return items.len();
            }
        }
        if let Some(tail_str) = self
            .batch
            .column(UNMAPPED_TAIL_COLUMN)
            .and_then(|c| c.as_str(row_idx))
        {
            if let Some(tail_doc) = try_parse_json_container_str(tail_str) {
                let target = norm.strip_prefix("unmapped.").unwrap_or(norm);
                return extract_array_elems_owned(&tail_doc, target, None).len();
            }
        }
        0
    }

    fn array_elem_value(
        &self,
        array_path: &str,
        row_idx: usize,
        elem_idx: usize,
        sub_field: &str,
    ) -> String {
        let norm = normalize_array_path(array_path);
        let arr_opt = self.arrays.get(norm).or_else(|| {
            CompatAdapter::is_bare_unmapped_fallback_eligible(norm)
                .then(|| format!("unmapped.{norm}"))
                .and_then(|u| self.arrays.get(&u))
        });
        if let Some(arr) = arr_opt {
            let range = arr.row_leaf_range(row_idx);
            let abs_idx = range.start + elem_idx;
            if abs_idx >= range.end {
                return String::new();
            }
            if !sub_field.is_empty()
                && !arr.columns.contains_key(sub_field)
                && arr
                    .columns
                    .contains_key(nano_spool::storage::dremel::PRIMITIVE_ELEM_LEAF)
            {
                let raw = arr.get_value_as_string(
                    nano_spool::storage::dremel::PRIMITIVE_ELEM_LEAF,
                    abs_idx,
                );
                if let Some(parsed) = try_parse_json_container_str(&raw) {
                    let vals = extract_json_leaf_strings(&parsed, sub_field, false);
                    return match vals.len() {
                        0 => String::new(),
                        1 => vals.into_iter().next().unwrap(),
                        _ => serde_json::to_string(&vals).unwrap_or_default(),
                    };
                }
                return String::new();
            }
            let leaf = if sub_field.is_empty() {
                nano_spool::storage::dremel::PRIMITIVE_ELEM_LEAF
            } else {
                sub_field
            };
            return arr.get_value_as_string(leaf, abs_idx);
        }
        let extract_elem = |elem: &Value| -> String {
            if sub_field.is_empty() {
                json_value_to_canonical_string(elem)
            } else {
                let vals = extract_json_leaf_strings(elem, sub_field, false);
                match vals.len() {
                    0 => String::new(),
                    1 => vals.into_iter().next().unwrap(),
                    _ => serde_json::to_string(&vals).unwrap_or_default(),
                }
            }
        };
        if CompatAdapter::is_bare_unmapped_fallback_eligible(norm) {
            let u = format!("unmapped.{norm}");
            if let Some(raw) = self.batch.column(&u).and_then(|c| c.as_str(row_idx)) {
                if let Some(Value::Array(items)) = try_parse_json_container_str(raw) {
                    return items.get(elem_idx).map(extract_elem).unwrap_or_default();
                }
            }
        }
        if let Some(raw) = self.batch.column(norm).and_then(|c| c.as_str(row_idx)) {
            if let Some(Value::Array(items)) = try_parse_json_container_str(raw) {
                return items.get(elem_idx).map(extract_elem).unwrap_or_default();
            }
        }
        if let Some(tail_str) = self
            .batch
            .column(UNMAPPED_TAIL_COLUMN)
            .and_then(|c| c.as_str(row_idx))
        {
            if let Some(tail_doc) = try_parse_json_container_str(tail_str) {
                let target = norm.strip_prefix("unmapped.").unwrap_or(norm);
                let elems = extract_array_elems_owned(&tail_doc, target, None);
                return elems.get(elem_idx).map(extract_elem).unwrap_or_default();
            }
        }
        String::new()
    }

    fn row_matches_keyword(&self, row_idx: usize, predicate: &dyn Fn(&str) -> bool) -> bool {
        let mut ip_buf = [0u8; 15];
        for (name, col) in &self.batch.columns {
            if name == "_id" || name == "event_time_ms" || name == "ingest_time_ms" {
                continue;
            }
            if let Some(s) = col.as_str(row_idx) {
                if !s.is_empty() && predicate(s) {
                    return true;
                }
            } else if let Some(ips) = col.as_ipv4() {
                if col.is_present(row_idx)
                    && ips
                        .get(row_idx)
                        .is_some_and(|&ip| predicate(format_ipv4_buf(ip, &mut ip_buf)))
                {
                    return true;
                }
            } else if col.is_present(row_idx) {
                let s = col.value_as_string(row_idx);
                if !s.is_empty() && predicate(&s) {
                    return true;
                }
            }
        }
        for arr in self.arrays.values() {
            let range = arr.row_leaf_range(row_idx);
            for cdata in arr.columns.values() {
                for idx in range.clone() {
                    if let Some(s) = cdata.as_str(idx) {
                        if !s.is_empty() && predicate(s) {
                            return true;
                        }
                    } else if let Some(ips) = cdata.as_ipv4() {
                        if cdata.is_present(idx)
                            && ips
                                .get(idx)
                                .is_some_and(|&ip| predicate(format_ipv4_buf(ip, &mut ip_buf)))
                        {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    fn eval_array_leaf_compare(
        &self,
        field: &str,
        row_idx: usize,
        op: &CompiledOp,
    ) -> Option<bool> {
        if let Some((arr_path, child_opt)) = self.array_leaf_map.get(field) {
            let child = child_opt.as_deref()?;
            let arr = self.arrays.get(arr_path)?;
            let range = arr.row_leaf_range(row_idx);
            if range.is_empty() {
                return Some(eval_compiled_op_ci_cidr(field, op, ""));
            }
            if matches!(op, CompiledOp::Neq(_)) {
                for abs in range {
                    let v = arr.get_value_as_string(child, abs);
                    if !eval_compiled_op_ci_cidr(field, op, &v) {
                        return Some(false);
                    }
                }
                return Some(true);
            }
            for abs in range {
                let v = arr.get_value_as_string(child, abs);
                if eval_compiled_op_ci_cidr(field, op, &v) {
                    return Some(true);
                }
            }
            return Some(false);
        }
        let (vals, raw_opt) = self.resolve_json_or_unmapped_multi_values(field, row_idx)?;
        if vals.is_empty() {
            return Some(eval_compiled_op_ci_cidr(field, op, ""));
        }
        if matches!(op, CompiledOp::Neq(_)) {
            let all_ok = vals
                .iter()
                .all(|v| eval_compiled_op_ci_cidr(field, op, v))
                && raw_opt
                    .as_deref()
                    .is_none_or(|raw| eval_compiled_op_ci_cidr(field, op, raw));
            return Some(all_ok);
        }
        let any_ok = vals
            .iter()
            .any(|v| eval_compiled_op_ci_cidr(field, op, v))
            || raw_opt
                .as_deref()
                .is_some_and(|raw| eval_compiled_op_ci_cidr(field, op, raw));
        Some(any_ok)
    }
}

impl CiStripeColumnView for PushdownStripeView<'_> {
    fn eval_array_leaf_ci_op(
        &self,
        field: &str,
        row_idx: usize,
        op: &CiOp,
    ) -> Option<bool> {
        if let Some((arr_path, child_opt)) = self.array_leaf_map.get(field) {
            let child = child_opt.as_deref()?;
            let arr = self.arrays.get(arr_path)?;
            let range = arr.row_leaf_range(row_idx);
            if range.is_empty() {
                return Some(op.eval_str(""));
            }
            if op.is_negated_neq() {
                for abs in range {
                    let v = arr.get_value_as_string(child, abs);
                    if !op.eval_str(&v) {
                        return Some(false);
                    }
                }
                return Some(true);
            }
            for abs in range {
                let v = arr.get_value_as_string(child, abs);
                if op.eval_str(&v) {
                    return Some(true);
                }
            }
            return Some(false);
        }
        let (vals, raw_opt) = self.resolve_json_or_unmapped_multi_values(field, row_idx)?;
        if vals.is_empty() {
            return Some(op.eval_str(""));
        }
        if op.is_negated_neq() {
            let all_ok = vals.iter().all(|v| op.eval_str(v))
                && raw_opt.as_deref().is_none_or(|raw| op.eval_str(raw));
            return Some(all_ok);
        }
        let any_ok = vals.iter().any(|v| op.eval_str(v))
            || raw_opt.as_deref().is_some_and(|raw| op.eval_str(raw));
        Some(any_ok)
    }
}

fn stripe_rbac_active_rows(
    seg: &SegmentReader,
    stripe_idx: u32,
    rbac: &RbacScope,
) -> Option<Vec<u32>> {
    let s_dir = seg.stripe_dir(stripe_idx)?;
    let row_mask = rbac
        .segment_row_mask(&seg.meta().segment_id, seg.file_len(), seg.expected_sha256())
        .map(|m| m.stripe(stripe_idx));
    if matches!(row_mask, Some(nano_spool::types::StripeRowMask::AllHidden)) {
        return Some(Vec::new());
    }
    let source_allows_all = (rbac.allowed_source_type_ids.is_none()
        && rbac.denied_source_type_ids.is_empty())
        || (!s_dir.source_type_ids.is_empty()
            && s_dir.source_type_ids.iter().all(|&id| rbac.allows(id)));
    if source_allows_all {
        return row_mask.and_then(|m| m.visible_row_indices(s_dir.row_count));
    }
    let mut rows = Vec::new();
    for &(st_id, start, end, _, _) in &s_dir.id_ranges {
        if rbac.allows(st_id) {
            if let Some(m) = row_mask {
                for r in start..end {
                    if m.is_visible(r) {
                        rows.push(r);
                    }
                }
            } else {
                rows.extend(start..end);
            }
        }
    }
    Some(rows)
}

pub(super) fn build_row_source_type_lookup(
    seg: &SegmentReader,
    stripe_idx: u32,
) -> (Option<&str>, Option<Vec<String>>) {
    let s_dir = match seg.stripe_dir(stripe_idx) {
        Some(d) => d,
        None => return (None, None),
    };
    let names = seg.source_type_names();
    if s_dir.source_type_ids.len() == 1 {
        let single = names.get(&s_dir.source_type_ids[0]).map(String::as_str);
        return (single, None);
    }
    if !s_dir.id_ranges.is_empty() {
        let mut out = vec![String::new(); s_dir.row_count as usize];
        for &(st_id, start, end, _, _) in &s_dir.id_ranges {
            if let Some(name) = names.get(&st_id) {
                let hi = (end as usize).min(out.len());
                for slot in out.iter_mut().take(hi).skip(start as usize) {
                    *slot = name.clone();
                }
            }
        }
        return (None, Some(out));
    }
    (None, None)
}

pub(super) fn is_internal_envelope_disk_col(col: &str) -> bool {
    matches!(
        col,
        "_event_time_ms"
            | "_ingest_time_ms"
            | "ingest_time_ms"
            | "_class_uid"
            | "_source_type_id"
            | "_source_type"
            | "_ocsf_version"
            | "_json_meta"
    )
}

pub(super) fn push_physical_cols_for_logical(
    logical: &str,
    seg: &SegmentReader,
    s_dir: &nano_spool::storage::StripeDirectory,
    already_loaded: Option<&BTreeMap<String, nano_spool::storage::dremel::ColumnData>>,
    out: &mut BTreeSet<String>,
) {
    let mut maybe_add = |phys: &str| {
        if s_dir.columns.contains_key(phys)
            && already_loaded.is_none_or(|loaded| !loaded.contains_key(phys))
        {
            out.insert(phys.to_string());
        }
    };
    match logical {
        "event_time_ms" | "_event_time_ms" => {
            maybe_add("_event_time_ms");
            maybe_add("event_time_ms");
            return;
        }
        "ingest_time_ms" | "_ingest_time_ms" => {
            maybe_add("_ingest_time_ms");
            maybe_add("ingest_time_ms");
            return;
        }
        "source_type" | "_source_type" => {
            maybe_add("_source_type");
            maybe_add("source_type");
            return;
        }
        "_id" | "id" => {
            maybe_add("_id");
            return;
        }
        _ => {}
    }
    let res = CompatAdapter::resolve_field(logical, seg.ocsf_version(), seg.class_uid(), None);
    for p in res.physical_paths() {
        maybe_add(p);
        if let Some((parent, _)) =
            find_json_string_parent_col(p, |prefix| s_dir.columns.contains_key(prefix))
        {
            maybe_add(&parent);
        }
    }
    maybe_add(logical);
    if let Some((parent, _)) =
        find_json_string_parent_col(logical, |prefix| s_dir.columns.contains_key(prefix))
    {
        maybe_add(&parent);
    }
}

pub(super) fn push_array_paths_for_logical(
    logical: &str,
    s_dir: &nano_spool::storage::StripeDirectory,
    out: &mut BTreeSet<String>,
) {
    if let Some((arr_path, _)) = resolve_array_leaf_in_stripe(logical, s_dir) {
        out.insert(arr_path);
        return;
    }
    if let Some((parent_arr, _)) = find_json_string_parent_col(logical, |prefix| {
        s_dir
            .arrays
            .get(prefix)
            .is_some_and(|d| d.columns.contains_key(nano_spool::storage::dremel::PRIMITIVE_ELEM_LEAF))
    }) {
        out.insert(parent_arr);
        return;
    }
    if CompatAdapter::is_bare_unmapped_fallback_eligible(logical) {
        let unmapped = format!("unmapped.{logical}");
        if let Some((arr_path, _)) = resolve_array_leaf_in_stripe(&unmapped, s_dir) {
            out.insert(arr_path);
            return;
        }
        if let Some((parent_arr, _)) = find_json_string_parent_col(&unmapped, |prefix| {
            s_dir.arrays.get(prefix).is_some_and(|d| {
                d.columns
                    .contains_key(nano_spool::storage::dremel::PRIMITIVE_ELEM_LEAF)
            })
        }) {
            out.insert(parent_arr);
        }
    }
}

pub(super) fn needs_unmapped_tail_for_logical(
    logical: &str,
    seg: &SegmentReader,
    s_dir: &nano_spool::storage::StripeDirectory,
) -> bool {
    if !s_dir.columns.contains_key(UNMAPPED_TAIL_COLUMN) {
        return false;
    }
    if matches!(
        logical,
        "event_time_ms"
            | "_event_time_ms"
            | "ingest_time_ms"
            | "_ingest_time_ms"
            | "class_uid"
            | "_class_uid"
            | "source_type"
            | "_source_type"
            | "ocsf_version"
            | "_ocsf_version"
            | "_id"
            | "id"
    ) {
        return false;
    }
    if logical == "unmapped" {
        return true;
    }
    let seg_may_spill = seg.may_have_spilled_root_columns();
    if s_dir
        .columns
        .get(logical)
        .is_some_and(|m| m.null_count == Some(0))
    {
        return false;
    }
    if !seg_may_spill && resolve_array_leaf_in_stripe(logical, s_dir).is_some() {
        return false;
    }
    let res = CompatAdapter::resolve_field(logical, seg.ocsf_version(), seg.class_uid(), None);
    let any_cand_all_non_null = res
        .physical_paths()
        .iter()
        .any(|p| s_dir.columns.get(*p).is_some_and(|m| m.null_count == Some(0)));
    if any_cand_all_non_null {
        return false;
    }
    if seg_may_spill
        || res.needs_unmapped_tail
        || logical.starts_with("unmapped.")
        || CompatAdapter::is_bare_unmapped_fallback_eligible(logical)
    {
        return true;
    }
    !res.physical_paths()
        .iter()
        .any(|p| s_dir.columns.contains_key(*p))
}

pub(super) fn check_cancel(cancel: Option<&AgentLaneCancelToken>) -> Result<(), String> {
    if cancel.is_some_and(AgentLaneCancelToken::is_cancelled) {
        Err("Query cancelled or timed out".to_string())
    } else {
        Ok(())
    }
}

/// Bridge an optional [`AgentLaneCancelToken`] into a [`FederatedCancel`] context whose scoped
/// interrupt callback automatically disarms & prunes when the returned guard drops (Carbon #482 #5/#6).
pub(crate) fn make_federated_cancel(
    cancel: Option<&AgentLaneCancelToken>,
) -> Option<(FederatedCancel, super::agentlane::AgentLaneInterruptGuard)> {
    let tok = cancel?;
    let fed = FederatedCancel::with_cancel_flag(tok.cancel_flag_arc());
    let fed_cb = fed.clone();
    let guard = tok.register_scoped_interrupt(move || {
        fed_cb.cancel();
    });
    Some((fed, guard))
}

/// Split a single gate slot's DuckDB `memory_limit` evenly across the outer streaming executor and
/// inner `cold_parquet_pool` executor when both are active simultaneously (`normal_cold_to_stream`
/// non-empty) so one permit never overcommits `2× memory_limit` — even on sub-1 GiB (`256–512 MiB`)
/// containers (Carbon #482 #1, P2-10).
pub(crate) fn split_duckdb_memory_limit(raw_limit: &str) -> (String, String) {
    let total_mib = nano_spool::sizing::parse_human_memory_mib(raw_limit).unwrap_or(256);
    let (outer_mib, cold_mib) = nano_spool::sizing::split_duckdb_slot_memory_mib(total_mib);
    (
        nano_spool::sizing::format_duckdb_memory_limit(outer_mib),
        nano_spool::sizing::format_duckdb_memory_limit(cold_mib),
    )
}

pub(super) fn acquire_duckdb_gate_with_cancel(
    lane: SearchLane,
    cancel: Option<&AgentLaneCancelToken>,
    tenant: Option<&str>,
) -> Result<nano_spool::query::gear2_duckdb::DuckDbExecutionPermit, String> {
    check_cancel(cancel)?;
    let cancel_flag = cancel.map(AgentLaneCancelToken::cancel_flag);
    // Priority 0 detections & scorers are internal system workloads, never untrusted multi-tenant
    // search DoS: exempt from per-tenant DuckDB subdivision (so 2-slot containers don't halve to 1)
    // and wait unboundedly with cooperative cancellation instead of timing out at 30s.
    let (effective_tenant, timeout) = if lane == SearchLane::Priority0 {
        (None, std::time::Duration::MAX)
    } else {
        (
            tenant,
            nano_spool::query::gear2_duckdb::default_duckdb_acquire_timeout(),
        )
    };
    let permit = lane
        .duckdb_gate()
        .acquire_timeout_for(effective_tenant, timeout, cancel_flag)
        .map_err(|e| e.to_string())?;
    check_cancel(cancel)?;
    Ok(permit)
}

/// RAII scope guard that disarms a DuckDB `InterruptHandle` callback BEFORE a pooled connection
/// is returned to [`DuckDbConnectionPool`], guaranteeing that a late cancellation firing on an
/// old request's [`AgentLaneCancelToken`] can NEVER interrupt a subsequent request reusing that
/// pooled DuckDB connection!
pub(super) struct PooledInterruptScope {
    active_ih: Arc<std::sync::Mutex<Option<Arc<nano_spool::query::gear2_duckdb::InterruptHandle>>>>,
    _cb_guard: super::agentlane::AgentLaneInterruptGuard,
}

impl PooledInterruptScope {
    pub(super) fn register(
        cancel: Option<&AgentLaneCancelToken>,
        pooled: &nano_spool::query::gear2_duckdb::PooledDuckDbConn<'_>,
    ) -> Result<Option<Self>, String> {
        let Some(c) = cancel else {
            return Ok(None);
        };
        let active_ih = Arc::new(std::sync::Mutex::new(Some(
            pooled.executor().interrupt_handle(),
        )));
        let ih_slot = Arc::clone(&active_ih);
        let dirty_flag = pooled.dirty_flag();
        let cb_guard = c.register_scoped_interrupt(move || {
            if let Some(ih) = ih_slot.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                dirty_flag.store(true, Ordering::Release);
                ih.interrupt();
            }
        });
        let guard = Self {
            active_ih,
            _cb_guard: cb_guard,
        };
        if let Err(e) = check_cancel(Some(c)) {
            pooled.mark_dirty();
            drop(guard);
            return Err(e);
        }
        Ok(Some(guard))
    }
}

impl Drop for PooledInterruptScope {
    fn drop(&mut self) {
        *self.active_ih.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

/// Target row chunk ceiling per time-slice when streaming large cold Parquet segments into
/// DuckDB `_scan` (`W10-P1-9`), keeping Rust RAM bounded while never truncating aggregations!
const COLD_STREAM_SLICE_ROWS: u64 = 100_000;

/// Partition a single cold Parquet segment's effective `[min, max]` event-time range into exact,
/// non-overlapping inclusive sub-windows when `cref.row_count > COLD_STREAM_SLICE_ROWS` and
/// `seg_lo < seg_hi`, so each slice streams into DuckDB `_scan` with bounded Rust memory and
/// **ZERO** silent row truncation or double-counting (`W10-P1-9`).
fn compute_cold_time_slices(
    cref: &ColdSegmentRef,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
) -> Vec<(Option<i64>, Option<i64>)> {
    let seg_lo = start_ms.map_or(cref.min_event_time_ms, |s| s.max(cref.min_event_time_ms));
    let seg_hi = end_ms.map_or(cref.max_event_time_ms, |e| e.min(cref.max_event_time_ms));
    if seg_lo > seg_hi {
        return Vec::new();
    }
    if cref.row_count <= COLD_STREAM_SLICE_ROWS || seg_lo == seg_hi {
        return vec![(start_ms, end_ms)];
    }
    let span = seg_hi.saturating_sub(seg_lo);
    let target_slices = cref
        .row_count
        .div_ceil(COLD_STREAM_SLICE_ROWS)
        .clamp(2, 64) as i64;
    let num_slices = target_slices.min(span.saturating_add(1)).max(1);
    if num_slices <= 1 {
        return vec![(start_ms, end_ms)];
    }

    let mut out = Vec::with_capacity(num_slices as usize);
    let mut prev_hi: Option<i64> = None;
    for i in 0..num_slices {
        let lo = match prev_hi {
            None => seg_lo,
            Some(p) => match p.checked_add(1) {
                Some(next) => next,
                None => break,
            },
        };
        let hi = if i + 1 == num_slices {
            seg_hi
        } else {
            let step = (i128::from(span) * i128::from(i + 1)) / i128::from(num_slices);
            seg_lo.saturating_add(step as i64).min(seg_hi)
        };
        if lo <= hi {
            out.push((Some(lo), Some(hi)));
            prev_hi = Some(hi);
        }
    }
    if out.is_empty() {
        out.push((start_ms, end_ms));
    }
    out
}

fn inject_slice_time_bounds(
    base: &FilterExpr,
    slice_lo: Option<i64>,
    slice_hi: Option<i64>,
) -> FilterExpr {
    if slice_lo.is_none() && slice_hi.is_none() {
        return base.clone();
    }
    let mut parts = Vec::with_capacity(3);
    if !matches!(base, FilterExpr::True) {
        parts.push(base.clone());
    }
    if let Some(lo) = slice_lo {
        parts.push(FilterExpr::Compare {
            field: "event_time_ms".to_string(),
            op: CmpOp::Gte,
            value: lo.to_string(),
        });
    }
    if let Some(hi) = slice_hi {
        parts.push(FilterExpr::Compare {
            field: "event_time_ms".to_string(),
            op: CmpOp::Lte,
            value: hi.to_string(),
        });
    }
    match parts.len() {
        0 => FilterExpr::True,
        1 => parts.pop().unwrap(),
        _ => FilterExpr::And(parts),
    }
}

/// Lightweight schema probe over cold Parquet segments using `Head(1)` / `Head(64)` so we know
/// unified Arrow column types (and expanded columns for `select_all_fields`) BEFORE streaming
/// cold rows directly into DuckDB `_scan` — NEVER buffering >1M raw cold rows in RAM (`W10-P1-9`).
///
/// **IMPORTANT**: Must be invoked BEFORE acquiring `global_duckdb_concurrency_gate()`.
#[allow(clippy::too_many_arguments)]
pub(super) fn probe_cold_parquet_schema(
    scan_filter: &FilterExpr,
    normal_cold: &[ColdSegmentRef],
    cold_store: &Arc<dyn ObjectStore>,
    cold_cache_dir: &Path,
    rbac: &RbacScope,
    duckdb_cfg: &DuckDbConfig,
    lane: SearchLane,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
    class_uid_hint: Option<u32>,
    select_all_fields: bool,
    needs_all_text: bool,
    needed_cols: &BTreeSet<String>,
    cancel: Option<&AgentLaneCancelToken>,
) -> Result<(HashMap<String, DataType>, BTreeSet<String>), String> {
    check_cancel(cancel)?;
    let cold_cache = shared_cold_lru_cache(cold_cache_dir)
        .map_err(|e| format!("cold Parquet LRU cache open failed: {e}"))?;

    let mut cold_types: HashMap<String, DataType> = HashMap::new();
    let mut extra_cols: BTreeSet<String> = BTreeSet::new();

    // NEW-P1-08: When `select_all_fields` is true, discover authorized schema across ALL
    // overlapping cold Parquet files (NOT just the first 2!) using zero-payload cached footer
    // metadata (`describe_cold_parquet_schema_with_cache`) so an unreferenced wide field appearing
    // only in a 3rd+ file is NEVER dropped during fixed-schema alignment!
    // When `select_all_fields` is false, probe per `(class_uid, ocsf_version)` group until every
    // explicitly referenced column in `needed_cols` has been resolved.
    let probe_limit = if select_all_fields { 64 } else { 1 };
    let mut probed_signatures: HashMap<(u32, String), usize> = HashMap::new();

    for cref in normal_cold {
        check_cancel(cancel)?;
        let sig = (cref.class_uid, cref.ocsf_version.as_str().to_string());
        if !select_all_fields {
            let already_probed = probed_signatures.get(&sig).copied().unwrap_or(0);
            let all_needed_known = needed_cols.iter().all(|c| cold_types.contains_key(c));
            if already_probed >= 1 && all_needed_known {
                continue;
            }
        }
        let fed_cancel = make_federated_cancel(cancel);

        // NEW-P1-08: Step 1 — Discover authorized promoted Parquet columns directly from the
        // Parquet footer metadata (ZERO row payload bytes, completely independent of
        // `gear2_max_result_bytes()` so a tight result byte cap can NEVER strip wide columns
        // such as `message` from `SELECT *` alignment!).
        let metadata_cols = nano_spool::query::gear2_duckdb::describe_cold_parquet_schema_with_cache(
            cref,
            cold_store,
            &cold_cache,
            rbac,
            fed_cancel.as_ref().map(|(c, _)| c),
        )
        .map_err(|e| format!("cold Parquet metadata schema discovery failed: {e}"))?;

        let mut metadata_satisfied_all = false;
        if let Some(meta_cols) = metadata_cols {
            let has_ocsf_json = meta_cols.contains_key("_ocsf_json");
            for (name, dt) in &meta_cols {
                if is_internal_envelope_disk_col(name)
                    || matches!(name.as_str(), "source_type_id" | "_ocsf_json")
                {
                    continue;
                }
                if select_all_fields {
                    extra_cols.insert(name.clone());
                }
                cold_types
                    .entry(name.clone())
                    .and_modify(|prev| *prev = unify_arrow_dtype(prev, dt))
                    .or_insert_with(|| dt.clone());
            }
            if select_all_fields {
                // Pure promoted Parquet file without `_ocsf_json`: footer metadata already
                // discovered 100% of authorized columns with ZERO row payload reads!
                if !has_ocsf_json {
                    metadata_satisfied_all = true;
                }
            } else if needed_cols.iter().all(|c| meta_cols.contains_key(c)) {
                metadata_satisfied_all = true;
            }
        }

        if metadata_satisfied_all {
            *probed_signatures.entry(sig).or_insert(0) += 1;
            continue;
        }

        // NEW-P1-08: Step 2 — For `select_all_fields` (to also discover unpromoted `_ocsf_json`
        // keys and handle mixed-RBAC segments) or unpromoted narrow columns, stream Arrow batches
        // via `stream_cold_parquet_plan_arrow_only_with_cache`, which is 100% independent of
        // `gear2_max_result_bytes()` (never drops wide rows under a tight result byte cap!).
        let mut stages = Vec::new();
        if !select_all_fields && !needs_all_text {
            let mut proj: Vec<String> = needed_cols.iter().cloned().collect();
            if proj.is_empty() {
                proj.push("event_time_ms".to_string());
            }
            stages.push(PipeStage::Table(proj));
        }
        stages.push(PipeStage::Head(probe_limit));

        let probe_search = if select_all_fields {
            scan_filter.clone()
        } else {
            FilterExpr::True
        };
        let mut cold_plan = optimize_plan(NplPlan {
            search: probe_search,
            stages,
        });
        if select_all_fields {
            cold_plan.time_range_hint = (
                start_ms.or(cold_plan.time_range_hint.0),
                end_ms.or(cold_plan.time_range_hint.1),
            );
        }
        if cold_plan.class_uid_hint.is_none() {
            cold_plan.class_uid_hint = class_uid_hint;
        }

        let mut sampled_rows = 0usize;
        let mut saw_any_batch = false;
        let (_, cstats, _) = stream_cold_parquet_plan_arrow_only_with_cache(
            &cold_plan,
            std::slice::from_ref(cref),
            cold_store,
            &cold_cache,
            rbac,
            duckdb_cfg,
            Some(lane.duckdb_gate()),
            lane.cold_parquet_pool(),
            fed_cancel.as_ref().map(|(c, _)| c),
            |batch| {
                saw_any_batch = true;
                sampled_rows = sampled_rows.saturating_add(batch.num_rows());
                for f in batch.schema().fields() {
                    let name = f.name().as_str();
                    if is_internal_envelope_disk_col(name)
                        || matches!(name, "source_type_id" | "_ocsf_json")
                    {
                        continue;
                    }
                    if select_all_fields {
                        extra_cols.insert(name.to_string());
                    }
                    cold_types
                        .entry(name.to_string())
                        .and_modify(|prev| *prev = unify_arrow_dtype(prev, f.data_type()))
                        .or_insert_with(|| f.data_type().clone());
                }
                Ok(sampled_rows < probe_limit)
            },
        )
        .map_err(|e| format!("cold Parquet schema probe failed: {e}"))?;

        // Fail closed if schema discovery was truncated before sampling a single row from a
        // matching cold segment (NEVER silently strip unreferenced columns!).
        if cstats.truncated && sampled_rows == 0 && cstats.cold_rows_matched > 0 {
            return Err(format!(
                "cold Parquet schema discovery truncated on segment {} before reading authorized schema",
                cref.segment_id
            ));
        }

        if select_all_fields || saw_any_batch {
            *probed_signatures.entry(sig).or_insert(0) += 1;
        }
    }

    Ok((cold_types, extra_cols))
}

/// Stream normal (non-restricted-2004) cold Parquet segments directly into DuckDB's NVMe-spilling
/// stream channel one segment/time-slice at a time with **ZERO** `1_000_000`-row pre-truncation,
/// **ZERO** throwaway `QueryEngine::default()` allocations, and pooled DuckDB connections!
#[allow(clippy::too_many_arguments)]
pub(super) fn stream_cold_parquet_into_channel(
    emit_batch: &mut impl FnMut(RecordBatch) -> Result<bool, String>,
    col_specs: &[ScanColSpec],
    scan_filter: &FilterExpr,
    normal_cold: &[ColdSegmentRef],
    cold_store: &Arc<dyn ObjectStore>,
    cold_cache_dir: &Path,
    rbac: &RbacScope,
    duckdb_cfg: &DuckDbConfig,
    cold_gate: Option<&Arc<DuckDbConcurrencyGate>>,
    cold_pool: &DuckDbConnectionPool,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
    class_uid_hint: Option<u32>,
    select_all_fields: bool,
    needs_all_text: bool,
    needed_cols: &BTreeSet<String>,
    cancel: Option<&AgentLaneCancelToken>,
) -> Result<(ColdQueryStats, usize, bool), String> {
    check_cancel(cancel)?;
    let cold_cache = shared_cold_lru_cache(cold_cache_dir)
        .map_err(|e| format!("cold Parquet LRU cache open failed: {e}"))?;

    let base_stages = if !select_all_fields {
        let mut proj: Vec<String> = needed_cols.iter().cloned().collect();
        if proj.is_empty() {
            proj.push("event_time_ms".to_string());
        }
        if needs_all_text
            && !proj
                .iter()
                .any(|c| c == nano_spool::query::gear2_duckdb::ALL_TEXT_LEAVES_COL)
        {
            proj.push(nano_spool::query::gear2_duckdb::ALL_TEXT_LEAVES_COL.to_string());
        }
        vec![PipeStage::Table(proj)]
    } else {
        Vec::new()
    };

    // W10-P1-9 + NAN-6092: Unbounded per-slice result limit (`usize::MAX`) executed directly on
    // `cold_parquet_duckdb_pool()` (ZERO throwaway `QueryEngine::default()` allocation!).
    let mut agg_stats = ColdQueryStats::default();
    let mut total_scanned = 0usize;

    for cref in normal_cold {
        let slices = compute_cold_time_slices(cref, start_ms, end_ms);
        let mut seg_counted = false;
        for (slice_lo, slice_hi) in slices {
            check_cancel(cancel)?;
            let slice_filter = if slice_lo != start_ms || slice_hi != end_ms {
                inject_slice_time_bounds(scan_filter, slice_lo, slice_hi)
            } else {
                scan_filter.clone()
            };
            let mut cold_plan = optimize_plan(NplPlan {
                search: slice_filter,
                stages: base_stages.clone(),
            });
            if needs_all_text {
                cold_plan
                    .required_columns
                    .insert(nano_spool::query::gear2_duckdb::ALL_TEXT_LEAVES_COL.to_string());
            }
            cold_plan.time_range_hint = (
                slice_lo.or(cold_plan.time_range_hint.0),
                slice_hi.or(cold_plan.time_range_hint.1),
            );
            if cold_plan.class_uid_hint.is_none() {
                cold_plan.class_uid_hint = class_uid_hint;
            }

            let fed_cancel = make_federated_cancel(cancel);
            let mut emit_err: Option<String> = None;
            let (scan_stats, cstats, stopped_early) =
                stream_cold_parquet_plan_arrow_only_with_cache(
                    &cold_plan,
                    std::slice::from_ref(cref),
                    cold_store,
                    &cold_cache,
                    rbac,
                    duckdb_cfg,
                    cold_gate,
                    cold_pool,
                    fed_cancel.as_ref().map(|(c, _)| c),
                    |cbatch| {
                        if let Err(e) = check_cancel(cancel) {
                            emit_err = Some(e);
                            return Ok(false);
                        }
                        if cbatch.num_rows() == 0 {
                            return Ok(true);
                        }
                        match align_arrow_batch_to_schema(&cbatch, col_specs, needs_all_text)
                            .and_then(&mut *emit_batch)
                        {
                            Ok(keep_going) => Ok(keep_going),
                            Err(e) => {
                                emit_err = Some(e);
                                Ok(false)
                            }
                        }
                    },
                )
                .map_err(|e| format!("cold Parquet columnar read_parquet failed: {e}"))?;
            if let Some(err) = emit_err {
                return Err(err);
            }

            if !seg_counted {
                agg_stats.cold_segments_read += cstats.cold_segments_read;
                agg_stats.cold_cache_hits += cstats.cold_cache_hits;
                agg_stats.cold_remote_fetches += cstats.cold_remote_fetches;
                seg_counted = true;
            }
            agg_stats.cold_rows_scanned = agg_stats
                .cold_rows_scanned
                .saturating_add(cstats.cold_rows_scanned);
            agg_stats.cold_rows_matched = agg_stats
                .cold_rows_matched
                .saturating_add(cstats.cold_rows_matched);
            if cstats.truncated {
                agg_stats.truncated = true;
            }
            total_scanned = total_scanned.saturating_add(scan_stats.rows_evaluated);
            if stopped_early {
                return Ok((agg_stats, total_scanned, true));
            }
        }
    }

    check_cancel(cancel)?;
    Ok((agg_stats, total_scanned, false))
}

/// Push down top-`fetch_k` newest rows + exact total count / histogram directly into DuckDB over
/// pinned cold Parquet segments (`W10-P1-9`), transferring at most `fetch_k` raw rows (and
/// `O(buckets)` histogram rows) into Rust memory with **ZERO** `1_000_000`-row pre-truncation
/// and **ZERO** throwaway `QueryEngine::default()` allocations!
///
/// **IMPORTANT**: Must be invoked BEFORE acquiring `lane.duckdb_gate()`.
type ColdRawTopKSummary = (
    Vec<RecordBatch>,
    BTreeMap<i64, u64>,
    u64,
    ColdQueryStats,
    usize,
    bool,
    bool,
);

#[allow(clippy::too_many_arguments)]
fn execute_cold_raw_topk_and_summary(
    scan_filter: &FilterExpr,
    normal_cold: &[ColdSegmentRef],
    cold_store: &Arc<dyn ObjectStore>,
    cold_cache_dir: &Path,
    rbac: &RbacScope,
    duckdb_cfg: &DuckDbConfig,
    lane: SearchLane,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
    class_uid_hint: Option<u32>,
    fetch_k: usize,
    want_histogram: bool,
    hist_span_ms: i64,
    projected_table_cols: Option<&[String]>,
    cancel: Option<&AgentLaneCancelToken>,
    result_byte_cap_override: Option<usize>,
) -> Result<ColdRawTopKSummary, String> {
    check_cancel(cancel)?;
    let cold_cache = shared_cold_lru_cache(cold_cache_dir)
        .map_err(|e| format!("cold Parquet LRU cache open failed: {e}"))?;

    let mut cold_stats = ColdQueryStats::default();
    let mut rows_scanned = 0usize;
    let mut cold_used_duckdb = false;
    let mut cold_topk_truncated = false;

    // 1. Push Sort(-event_time_ms, +_id) + Head(fetch_k) directly into DuckDB/Gear-1 over pinned
    //    Parquet files so equal-timestamp cold pages have a deterministic total order across pagination!
    let topk_batches = if fetch_k > 0 {
        let mut topk_stages = vec![
            PipeStage::Sort(vec![
                nano_spool::query::SortKey {
                    field: "event_time_ms".to_string(),
                    descending: true,
                },
                nano_spool::query::SortKey {
                    field: "_id".to_string(),
                    descending: false,
                },
            ]),
            PipeStage::Head(fetch_k),
        ];
        if let Some(cols) = projected_table_cols.filter(|c| !c.is_empty()) {
            let mut proj: Vec<String> = cols.to_vec();
            if !proj.iter().any(|c| c == "event_time_ms") {
                proj.push("event_time_ms".to_string());
            }
            if !proj.iter().any(|c| c == "_id") {
                proj.push("_id".to_string());
            }
            topk_stages.push(PipeStage::Table(proj));
        }
        let mut topk_plan = optimize_plan(NplPlan {
            search: scan_filter.clone(),
            stages: topk_stages,
        });
        topk_plan.time_range_hint = (
            start_ms.or(topk_plan.time_range_hint.0),
            end_ms.or(topk_plan.time_range_hint.1),
        );
        if topk_plan.class_uid_hint.is_none() {
            topk_plan.class_uid_hint = class_uid_hint;
        }
        let fed_cancel = make_federated_cancel(cancel);
        let (qres, _, cstats) = execute_cold_parquet_plan_with_cache_cancel_and_byte_cap(
            &topk_plan,
            normal_cold,
            cold_store,
            &cold_cache,
            rbac,
            duckdb_cfg,
            Some(lane.duckdb_gate()),
            lane.cold_parquet_pool(),
            fetch_k,
            fed_cancel.as_ref().map(|(c, _)| c),
            result_byte_cap_override,
        )
        .map_err(|e| format!("cold Parquet top-K read_parquet failed: {e}"))?;
        if qres.executed_gear == EXECUTED_GEAR_GEAR2_DUCKDB {
            cold_used_duckdb = true;
        }
        // NEW-P1-07: NEVER drop truncation flags from the cold top-K read! If DuckDB/Gear-1
        // stopped early on `max_result_bytes`, the caller must not certify a merged hot/cold
        // ranking with missing higher-ranked cold candidates.
        if qres.truncated || cstats.truncated {
            cold_topk_truncated = true;
            cold_stats.truncated = true;
        }
        if let Some(unscanned_max) = cstats.unscanned_cold_max_event_time_ms {
            cold_stats.unscanned_cold_max_event_time_ms = Some(
                cold_stats
                    .unscanned_cold_max_event_time_ms
                    .map_or(unscanned_max, |prev| prev.max(unscanned_max)),
            );
        } else if cold_topk_truncated
            && cstats.cold_segments_read
                + cstats.cold_segments_pruned_rbac
                + cstats.cold_segments_pruned_time_or_class
                < cstats.cold_segments_considered
        {
            if let Some(fallback_max) = normal_cold.iter().map(|c| c.max_event_time_ms).max() {
                cold_stats.unscanned_cold_max_event_time_ms = Some(
                    cold_stats
                        .unscanned_cold_max_event_time_ms
                        .map_or(fallback_max, |prev| prev.max(fallback_max)),
                );
            }
        }
        cold_stats.cold_segments_read += cstats.cold_segments_read;
        cold_stats.cold_cache_hits += cstats.cold_cache_hits;
        cold_stats.cold_remote_fetches += cstats.cold_remote_fetches;
        cold_stats.cold_rows_scanned = cold_stats
            .cold_rows_scanned
            .saturating_add(cstats.cold_rows_scanned);
        cold_stats.cold_rows_matched = cold_stats
            .cold_rows_matched
            .saturating_add(cstats.cold_rows_matched);
        rows_scanned = rows_scanned.saturating_add(qres.rows_scanned);
        qres.arrow_batches
    } else {
        Vec::new()
    };

    check_cancel(cancel)?;

    // 2. Push exact histogram or count aggregation directly into DuckDB over ALL matching cold rows
    //    (ZERO 1,000,000-row cap, ZERO raw event RAM buffering!).
    let summary_stage = if want_histogram {
        PipeStage::Timechart {
            span_ms: hist_span_ms.max(1_000),
            aggs: vec![nano_spool::query::AggSpec {
                func: nano_spool::query::AggFunc::Count,
                alias: "count".to_string(),
            }],
            by: Vec::new(),
        }
    } else {
        PipeStage::Stats {
            aggs: vec![nano_spool::query::AggSpec {
                func: nano_spool::query::AggFunc::Count,
                alias: "count".to_string(),
            }],
            by: Vec::new(),
        }
    };
    let mut summary_plan = optimize_plan(NplPlan {
        search: scan_filter.clone(),
        stages: vec![summary_stage],
    });
    summary_plan.time_range_hint = (
        start_ms.or(summary_plan.time_range_hint.0),
        end_ms.or(summary_plan.time_range_hint.1),
    );
    if summary_plan.class_uid_hint.is_none() {
        summary_plan.class_uid_hint = class_uid_hint;
    }
    let fed_cancel = make_federated_cancel(cancel);
    let (sres, _, sstats) = execute_cold_parquet_plan_with_cache_cancel_and_byte_cap(
        &summary_plan,
        normal_cold,
        cold_store,
        &cold_cache,
        rbac,
        duckdb_cfg,
        Some(lane.duckdb_gate()),
        lane.cold_parquet_pool(),
        usize::MAX,
        fed_cancel.as_ref().map(|(c, _)| c),
        result_byte_cap_override,
    )
    .map_err(|e| format!("cold Parquet exact count/histogram failed: {e}"))?;
    if sres.executed_gear == EXECUTED_GEAR_GEAR2_DUCKDB {
        cold_used_duckdb = true;
    }
    if sres.truncated || sstats.truncated {
        cold_stats.truncated = true;
    }

    if fetch_k == 0 {
        cold_stats.cold_segments_read += sstats.cold_segments_read;
        cold_stats.cold_cache_hits += sstats.cold_cache_hits;
        cold_stats.cold_remote_fetches += sstats.cold_remote_fetches;
        cold_stats.cold_rows_scanned = cold_stats
            .cold_rows_scanned
            .saturating_add(sstats.cold_rows_scanned);
        cold_stats.cold_rows_matched = cold_stats
            .cold_rows_matched
            .saturating_add(sstats.cold_rows_matched);
        rows_scanned = rows_scanned.saturating_add(sres.rows_scanned);
    }

    let mut cold_hist: BTreeMap<i64, u64> = BTreeMap::new();
    let mut cold_total = 0u64;
    if want_histogram {
        for row in &sres.rows {
            let cnt = row.get("count").and_then(val_to_u64).unwrap_or(0);
            cold_total = cold_total.saturating_add(cnt);
            if let Some(ms) = row.get("_time_bucket_ms").and_then(val_to_i64) {
                *cold_hist.entry(ms).or_insert(0) += cnt;
            }
        }
    } else if let Some(first) = sres.rows.first() {
        cold_total = first.get("count").and_then(val_to_u64).unwrap_or(0);
    }

    check_cancel(cancel)?;
    Ok((
        topk_batches,
        cold_hist,
        cold_total,
        cold_stats,
        rows_scanned,
        cold_used_duckdb,
        cold_topk_truncated,
    ))
}

/// Read restricted-scope cold `class_uid == 2004` segments using pinned `NvmeLruCache` RAII
/// guards (`ensure_cold_parquet_cached_pinned`) and apply per-row fail-closed origin provenance
/// checks before handing rows to DuckDB.
/// Hard cap on buffered restricted-2004 cold Parquet rows held in RAM by
/// [`collect_restricted_2004_cold_rows`] (`D30-4`).
const MAX_RESTRICTED_2004_COLD_ROWS: usize = 100_000;

/// Cgroup-RAM-scaled wire byte cap for [`collect_restricted_2004_cold_rows`]:
/// `32 MiB` on `<= 5_120 MiB` containers, `64 MiB` above.
#[inline]
fn max_restricted_2004_cold_wire_bytes_for_mem_mib(mem_mib: u64) -> usize {
    const MIB: usize = 1024 * 1024;
    if mem_mib <= 5_120 {
        32 * MIB
    } else {
        64 * MIB
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn collect_restricted_2004_cold_rows(
    restricted_cold: &[ColdSegmentRef],
    cold_store: &Arc<dyn ObjectStore>,
    cold_cache_dir: &Path,
    compiled_filter: &CiCompiledFilter,
    scan_filter: &FilterExpr,
    rbac: &RbacScope,
    scope: &ScopeSet,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
    select_all_fields: bool,
    required_cols: &mut BTreeSet<String>,
    cold_stats: &mut ColdQueryStats,
    rows_scanned: &mut usize,
    cancel: Option<&AgentLaneCancelToken>,
) -> Result<Vec<(Value, String, i64, u32, String)>, String> {
    let cold_cache = shared_cold_lru_cache(cold_cache_dir)
        .map_err(|e| format!("cold Parquet LRU cache open failed: {e}"))?;
    let max_wire_bytes = max_restricted_2004_cold_wire_bytes_for_mem_mib(
        nano_spool::sizing::effective_container_memory_mib(),
    );
    let mut matched = Vec::new();
    let mut buffered_wire_bytes: usize = 0;
    let mut hit_cap = false;

    for cref in restricted_cold {
        if hit_cap || matched.len() >= MAX_RESTRICTED_2004_COLD_ROWS || buffered_wire_bytes >= max_wire_bytes {
            cold_stats.truncated = true;
            tracing::warn!(
                row_cap = MAX_RESTRICTED_2004_COLD_ROWS,
                byte_cap = max_wire_bytes,
                rows = matched.len(),
                wire_bytes = buffered_wire_bytes,
                "restricted-2004 cold Parquet scan reached buffered row/byte cap; stopping scan cleanly"
            );
            break;
        }
        check_cancel(cancel)?;
        if scope.signals_denied()
            && !cref.source_type_names.is_empty()
            && cref
                .source_type_names
                .values()
                .all(|n| is_detection_finding_source_name(&n.trim().to_ascii_lowercase()))
        {
            continue;
        }
        let mut seen_in_seg: usize = 0;
        let mut cancel_err: Option<String> = None;
        let stream_stats = {
            let pinned = ensure_cold_parquet_cached_pinned_gated(
                cref,
                cold_store.as_ref(),
                cold_cache.as_ref(),
                rbac.tenant_id.as_deref(),
                cancel.map(AgentLaneCancelToken::cancel_flag),
            )
            .map_err(|e| format!("cold Parquet pinned cache failed: {e}"))?;
            cold_stats.cold_segments_read += 1;
            if pinned.cache_hit() {
                cold_stats.cold_cache_hits += 1;
            } else {
                cold_stats.cold_remote_fetches += 1;
            }
            // Stream row-by-row directly from DuckDB `read_parquet` without materializing an
            // intermediate `Vec<ColdParquetRow>`, dropping `PinnedSegmentFile` as soon as this
            // segment finishes so multi-segment scans never exhaust cache pin slots.
            stream_cold_parquet_records(
                pinned.path(),
                (start_ms, end_ms),
                rbac,
                None,
                None,
                |crow| {
                    if seen_in_seg & 1023 == 0 {
                        if let Err(e) = check_cancel(cancel) {
                            cancel_err = Some(e);
                            return Ok(false);
                        }
                    }
                    seen_in_seg += 1;
                    *rows_scanned = rows_scanned.saturating_add(1);
                    cold_stats.cold_rows_scanned = cold_stats.cold_rows_scanned.saturating_add(1);
                    if !rbac.allows(crow.source_type_id) {
                        return Ok(true);
                    }
                    if scope.signals_denied() {
                        let st_lc = crow.source_type.trim().to_ascii_lowercase();
                        if st_lc.is_empty() || is_detection_finding_source_name(&st_lc) {
                            return Ok(true);
                        }
                    }
                    let mut payload: Value = serde_json::from_str(&crow.ocsf_json)
                        .unwrap_or_else(|_| Value::Object(Map::new()));
                    if scope.is_restricted()
                        && !finding_origin_visible_record(&crow.source_type, &payload, scope)
                    {
                        return Ok(true);
                    }
                    if let Some(obj) = payload.as_object_mut() {
                        obj.entry("event_time_ms".to_string())
                            .or_insert_with(|| Value::from(crow.event_time_ms));
                        obj.entry("class_uid".to_string())
                            .or_insert_with(|| Value::from(crow.class_uid));
                        obj.entry("source_type".to_string())
                            .or_insert_with(|| Value::String(crow.source_type.clone()));
                        obj.entry("_id".to_string())
                            .or_insert_with(|| Value::String(crow.id.clone()));
                    }
                    if !matches!(scan_filter, FilterExpr::True)
                        && !compiled_filter.eval_json_with_compat(
                            &payload,
                            crow.ocsf_version,
                            crow.class_uid,
                            Some(&crow.source_type),
                        )
                    {
                        return Ok(true);
                    }
                    let row_wire_bytes = crow
                        .ocsf_json
                        .len()
                        .saturating_add(crow.id.len())
                        .saturating_add(crow.source_type.len())
                        .saturating_add(128);
                    if matched.len() >= MAX_RESTRICTED_2004_COLD_ROWS
                        || (!matched.is_empty()
                            && buffered_wire_bytes.saturating_add(row_wire_bytes) > max_wire_bytes)
                    {
                        hit_cap = true;
                        cold_stats.truncated = true;
                        return Ok(false);
                    }
                    buffered_wire_bytes = buffered_wire_bytes.saturating_add(row_wire_bytes);
                    cold_stats.cold_rows_matched = cold_stats.cold_rows_matched.saturating_add(1);
                    if select_all_fields {
                        collect_flattened_json_keys(&payload, "", required_cols, 0);
                    }
                    matched.push((
                        payload,
                        crow.id,
                        crow.event_time_ms,
                        crow.class_uid,
                        crow.source_type,
                    ));
                    Ok(true)
                },
            )
            .map_err(|e| format!("cold Parquet stream failed: {e}"))?
        };

        if let Some(err) = cancel_err {
            return Err(err);
        }
        if stream_stats.truncated {
            cold_stats.truncated = true;
        }
        if hit_cap {
            tracing::warn!(
                row_cap = MAX_RESTRICTED_2004_COLD_ROWS,
                byte_cap = max_wire_bytes,
                rows = matched.len(),
                wire_bytes = buffered_wire_bytes,
                "restricted-2004 cold Parquet scan reached buffered row/byte cap; truncating cleanly"
            );
            break;
        }
    }

    Ok(matched)
}

fn arrow_cell_as_i64(arr: &dyn Array, row: usize) -> Option<i64> {
    if arr.is_null(row) {
        return None;
    }
    match arr.data_type() {
        DataType::Int8 => arr.as_any().downcast_ref::<Int8Array>().map(|a| a.value(row) as i64),
        DataType::Int16 => arr.as_any().downcast_ref::<Int16Array>().map(|a| a.value(row) as i64),
        DataType::Int32 => arr.as_any().downcast_ref::<Int32Array>().map(|a| a.value(row) as i64),
        DataType::Int64 => arr.as_any().downcast_ref::<Int64Array>().map(|a| a.value(row)),
        DataType::UInt8 => arr.as_any().downcast_ref::<UInt8Array>().map(|a| a.value(row) as i64),
        DataType::UInt16 => arr.as_any().downcast_ref::<UInt16Array>().map(|a| a.value(row) as i64),
        DataType::UInt32 => arr.as_any().downcast_ref::<UInt32Array>().map(|a| a.value(row) as i64),
        DataType::UInt64 => arr
            .as_any()
            .downcast_ref::<UInt64Array>()
            .and_then(|a| i64::try_from(a.value(row)).ok()),
        DataType::Float32 => arr
            .as_any()
            .downcast_ref::<Float32Array>()
            .map(|a| a.value(row) as f64)
            .filter(|f| f.is_finite())
            .map(|f| f as i64),
        DataType::Float64 => arr
            .as_any()
            .downcast_ref::<Float64Array>()
            .map(|a| a.value(row))
            .filter(|f| f.is_finite())
            .map(|f| f as i64),
        _ => val_to_i64(&arrow_cell_to_json(arr, row)),
    }
}

fn arrow_cell_as_u64(arr: &dyn Array, row: usize) -> Option<u64> {
    if arr.is_null(row) {
        return None;
    }
    match arr.data_type() {
        DataType::UInt8 => arr.as_any().downcast_ref::<UInt8Array>().map(|a| a.value(row) as u64),
        DataType::UInt16 => arr.as_any().downcast_ref::<UInt16Array>().map(|a| a.value(row) as u64),
        DataType::UInt32 => arr.as_any().downcast_ref::<UInt32Array>().map(|a| a.value(row) as u64),
        DataType::UInt64 => arr.as_any().downcast_ref::<UInt64Array>().map(|a| a.value(row)),
        DataType::Int64 => arr
            .as_any()
            .downcast_ref::<Int64Array>()
            .and_then(|a| u64::try_from(a.value(row)).ok()),
        _ => val_to_u64(&arrow_cell_to_json(arr, row)),
    }
}

fn arrow_cell_as_f64(arr: &dyn Array, row: usize) -> Option<f64> {
    if arr.is_null(row) {
        return None;
    }
    match arr.data_type() {
        DataType::Float32 => arr
            .as_any()
            .downcast_ref::<Float32Array>()
            .map(|a| a.value(row) as f64)
            .filter(|f| f.is_finite()),
        DataType::Float64 => arr
            .as_any()
            .downcast_ref::<Float64Array>()
            .map(|a| a.value(row))
            .filter(|f| f.is_finite()),
        DataType::Int8 => arr.as_any().downcast_ref::<Int8Array>().map(|a| a.value(row) as f64),
        DataType::Int16 => arr.as_any().downcast_ref::<Int16Array>().map(|a| a.value(row) as f64),
        DataType::Int32 => arr.as_any().downcast_ref::<Int32Array>().map(|a| a.value(row) as f64),
        DataType::Int64 => arr.as_any().downcast_ref::<Int64Array>().map(|a| a.value(row) as f64),
        DataType::UInt8 => arr.as_any().downcast_ref::<UInt8Array>().map(|a| a.value(row) as f64),
        DataType::UInt16 => arr.as_any().downcast_ref::<UInt16Array>().map(|a| a.value(row) as f64),
        DataType::UInt32 => arr.as_any().downcast_ref::<UInt32Array>().map(|a| a.value(row) as f64),
        DataType::UInt64 => arr.as_any().downcast_ref::<UInt64Array>().map(|a| a.value(row) as f64),
        _ => val_to_f64(&arrow_cell_to_json(arr, row)),
    }
}

fn arrow_cell_as_bool(arr: &dyn Array, row: usize) -> Option<bool> {
    if arr.is_null(row) {
        return None;
    }
    if let Some(b) = arr.as_any().downcast_ref::<BooleanArray>() {
        return Some(b.value(row));
    }
    match arrow_cell_as_string(arr, row).trim().to_ascii_lowercase().as_str() {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

fn arrow_cell_as_string(arr: &dyn Array, row: usize) -> String {
    if arr.is_null(row) {
        return String::new();
    }
    match arr.data_type() {
        DataType::Utf8 => arr
            .as_any()
            .downcast_ref::<StringArray>()
            .map(|a| a.value(row).to_string())
            .unwrap_or_default(),
        DataType::LargeUtf8 => arr
            .as_any()
            .downcast_ref::<LargeStringArray>()
            .map(|a| a.value(row).to_string())
            .unwrap_or_default(),
        DataType::Utf8View => arr
            .as_any()
            .downcast_ref::<StringViewArray>()
            .map(|a| a.value(row).to_string())
            .unwrap_or_default(),
        _ => json_value_to_canonical_string(&arrow_cell_to_json(arr, row)),
    }
}

/// Align/cast a native columnar Arrow `RecordBatch` produced by cold `read_parquet(...)` directly
/// to the unified DuckDB `_scan` schema without ANY JSON serialization/deserialization!
fn align_arrow_batch_to_schema(
    batch: &RecordBatch,
    col_specs: &[ScanColSpec],
    needs_all_text: bool,
) -> Result<RecordBatch, String> {
    let n = batch.num_rows();
    let schema = batch.schema();
    let col_idx: HashMap<&str, usize> = schema
        .fields()
        .iter()
        .enumerate()
        .map(|(i, f)| (f.name().as_str(), i))
        .collect();

    let mut bufs: Vec<(String, ColumnBuffer)> =
        Vec::with_capacity(col_specs.len() + usize::from(needs_all_text));

    for spec in col_specs {
        let src_arr = col_idx
            .get(spec.name.as_str())
            .copied()
            .or_else(|| {
                if spec.duckdb_name != spec.name {
                    col_idx.get(spec.duckdb_name.as_str()).copied()
                } else {
                    None
                }
            })
            .or_else(|| match spec.name.as_str() {
                "_id" => col_idx.get("id").copied(),
                "id" => col_idx.get("_id").copied(),
                "event_time_ms" => col_idx.get("_event_time_ms").copied(),
                "class_uid" => col_idx.get("_class_uid").copied(),
                "source_type" => col_idx.get("_source_type").copied(),
                _ => None,
            })
            .map(|i| batch.column(i).as_ref());

        let buf = match (&spec.dtype, spec.nullable) {
            (DataType::Int64, false) => {
                let mut v = Vec::with_capacity(n);
                match src_arr {
                    Some(arr) => {
                        for r in 0..n {
                            v.push(arrow_cell_as_i64(arr, r).unwrap_or(0));
                        }
                    }
                    None => v.resize(n, 0),
                }
                ColumnBuffer::Int64(v)
            }
            (DataType::Int64, true) => {
                let mut v = Vec::with_capacity(n);
                match src_arr {
                    Some(arr) => {
                        for r in 0..n {
                            v.push(arrow_cell_as_i64(arr, r));
                        }
                    }
                    None => v.resize(n, None),
                }
                ColumnBuffer::OptInt64(v)
            }
            (DataType::UInt64, _) => {
                let mut v = Vec::with_capacity(n);
                match src_arr {
                    Some(arr) => {
                        for r in 0..n {
                            v.push(arrow_cell_as_u64(arr, r));
                        }
                    }
                    None => v.resize(n, None),
                }
                ColumnBuffer::OptUInt64(v)
            }
            (DataType::Float64, _) => {
                let mut v = Vec::with_capacity(n);
                match src_arr {
                    Some(arr) => {
                        for r in 0..n {
                            v.push(arrow_cell_as_f64(arr, r));
                        }
                    }
                    None => v.resize(n, None),
                }
                ColumnBuffer::OptFloat64(v)
            }
            (DataType::Boolean, _) => {
                let mut v = Vec::with_capacity(n);
                match src_arr {
                    Some(arr) => {
                        for r in 0..n {
                            v.push(arrow_cell_as_bool(arr, r));
                        }
                    }
                    None => v.resize(n, None),
                }
                ColumnBuffer::OptBool(v)
            }
            _ => {
                let mut v = Vec::with_capacity(n);
                match src_arr {
                    Some(arr) => {
                        for r in 0..n {
                            v.push(arrow_cell_as_string(arr, r));
                        }
                    }
                    None => v.resize(n, String::new()),
                }
                ColumnBuffer::Utf8(v)
            }
        };
        bufs.push((spec.duckdb_name.clone(), buf));
    }

    if needs_all_text {
        let leaves = if let Ok(idx) =
            schema.index_of(nano_spool::query::gear2_duckdb::ALL_TEXT_LEAVES_COL)
        {
            let src = batch.column(idx).as_ref();
            let mut out = Vec::with_capacity(n);
            for r in 0..n {
                let s = arrow_cell_as_string(src, r);
                out.push(if s.is_empty() { "[]".to_string() } else { s });
            }
            out
        } else {
            let mut out = Vec::with_capacity(n);
            let text_cols: Vec<usize> = schema
                .fields()
                .iter()
                .enumerate()
                .filter(|(_, f)| {
                    !matches!(
                        f.name().as_str(),
                        "_id"
                            | "event_time_ms"
                            | "ingest_time_ms"
                            | "_event_time_ms"
                            | "_ingest_time_ms"
                    )
                })
                .map(|(i, _)| i)
                .collect();
            for r in 0..n {
                let mut row_parts = Vec::new();
                for &ci in &text_cols {
                    let s = arrow_cell_as_string(batch.column(ci).as_ref(), r);
                    if !s.is_empty() {
                        row_parts.push(s);
                    }
                }
                out.push(serde_json::to_string(&row_parts).unwrap_or_else(|_| "[]".to_string()));
            }
            out
        };
        bufs.push(("_all_text_leaves".to_string(), ColumnBuffer::Utf8(leaves)));
    }

    build_arrow_batch(bufs).map_err(|e| format!("failed aligning cold Arrow batch: {e}"))
}

/// Stream matching rows from hot `.seg` files (and optional cold Parquet files) into DuckDB's
/// `"_scan"` table without ANY `Head(50_000)` cap, then run the compiled DuckDB SQL pipeline
/// and map output Arrow `RecordBatch`es directly to `Vec<serde_json::Value>`.
#[allow(clippy::too_many_arguments)]
pub fn execute_duckdb_pushdown(
    scan_filter: &FilterExpr,
    stages: &[Command],
    segments: &[Arc<SegmentReader>],
    cold_segments: &[ColdSegmentRef],
    cold_store: Option<&Arc<dyn ObjectStore>>,
    cold_cache_dir: Option<&Path>,
    rbac: &RbacScope,
    scope: &ScopeSet,
    duckdb_cfg: DuckDbConfig,
    now_ms: i64,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
    class_uid_hint: Option<u32>,
    is_raw_output: bool,
    is_timechart: bool,
    result_limit: usize,
) -> Result<DuckDbPushdownResult, String> {
    execute_duckdb_pushdown_with_cancel(
        scan_filter,
        stages,
        segments,
        cold_segments,
        cold_store,
        cold_cache_dir,
        rbac,
        scope,
        duckdb_cfg,
        now_ms,
        start_ms,
        end_ms,
        class_uid_hint,
        is_raw_output,
        is_timechart,
        result_limit,
        None,
    )
}

/// Execution resource lane isolating reserved Priority 0 detection/scorer queries
/// (`priority0_duckdb_concurrency_gate` + `priority0_duckdb_pool`), short interactive
/// console searches (`512MB` RAM + `global_duckdb_concurrency_gate`), synchronous
/// background queries (`512MB` RAM + `heavy_duckdb_concurrency_gate` + `heavy_duckdb_pool`,
/// NEVER stealing Interactive DuckDB permits — NAN-6531), and OOM-escalated / durable
/// long-haul searches (`2GB` RAM + `12GiB` NVMe spill + `heavy_duckdb_concurrency_gate`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SearchLane {
    /// Reserved Priority 0 lane for scheduled Tier-1 detections, tuning scorers,
    /// and authenticated internal/service queries. Interactive searches can never
    /// consume permits or pooled connections from this lane.
    Priority0,
    #[default]
    Interactive,
    /// Dedicated background DuckDB lane for synchronous background queries (hunts,
    /// detection trips, sensors, correlator, `QueryClass::Agent`). Keeps bounded
    /// interactive RAM (`512MB` default) and bounded scratch while strictly routing
    /// onto `heavy_duckdb_concurrency_gate()` / `heavy_duckdb_pool()` so background
    /// traffic can NEVER acquire an Interactive DuckDB permit (NAN-6531).
    Background,
    HeavyLongHaul,
}

impl SearchLane {
    /// Return the concurrency gate bound to this execution lane.
    pub fn duckdb_gate(self) -> &'static Arc<DuckDbConcurrencyGate> {
        match self {
            Self::Priority0 => super::lanes::priority0_duckdb_concurrency_gate(),
            Self::Interactive => global_duckdb_concurrency_gate(),
            Self::Background | Self::HeavyLongHaul => heavy_duckdb_concurrency_gate(),
        }
    }

    /// Return the reusable [`DuckDbConnectionPool`] bound to this execution lane
    /// (strictly separating Priority0, Interactive, and Background/HeavyLongHaul DuckDB pools!).
    pub fn duckdb_pool(self) -> &'static DuckDbConnectionPool {
        match self {
            Self::Priority0 => super::lanes::priority0_duckdb_pool(),
            Self::Interactive => interactive_duckdb_pool(),
            Self::Background | Self::HeavyLongHaul => heavy_duckdb_pool(),
        }
    }

    /// Return the cold Parquet [`DuckDbConnectionPool`] bound to this execution lane,
    /// keeping `Priority0`, `Background`, and `HeavyLongHaul` isolated from
    /// `cold_parquet_duckdb_pool()` so background or heavy connections never pollute
    /// the interactive cold pool (Carbon #480 #2, NAN-6531).
    pub(crate) fn cold_parquet_pool(self) -> &'static DuckDbConnectionPool {
        match self {
            Self::Priority0 => super::lanes::priority0_duckdb_pool(),
            Self::Interactive => cold_parquet_duckdb_pool(),
            Self::Background | Self::HeavyLongHaul => heavy_duckdb_pool(),
        }
    }
}

/// Returns `true` iff `cmd` strictly preserves 1:1 row identity for Two-Pass `_row_addr`
/// Late Materialization (excluding aggregations, `table`/`fields +keep`, `dedup` with no keys,
/// `join`, and any row-multiplying/synthetic stage).
pub(super) fn command_preserves_row_addr_identity(cmd: &Command) -> bool {
    match cmd {
        Command::Where { .. }
        | Command::Sort { .. }
        | Command::Head { .. }
        | Command::Tail { .. }
        | Command::Reverse
        | Command::Sample { .. } => true,
        Command::Eval { assignments } => !assignments.iter().any(|a| a.field == ROW_ADDR_COL),
        Command::EventStats { aggregations, .. } => {
            let mut disambig = aggregations.clone();
            Aggregation::disambiguate_default_aliases(&mut disambig);
            !disambig.iter().any(|a| a.output_alias() == ROW_ADDR_COL)
        }
        Command::Rename { mappings } => !mappings
            .iter()
            .any(|m| m.from.trim() == ROW_ADDR_COL || m.to.trim() == ROW_ADDR_COL),
        Command::Bin {
            span: BinSpan::Time(_),
            alias,
            ..
        } => alias.as_deref() != Some(ROW_ADDR_COL),
        Command::Dedup { fields, .. } => !fields.is_empty(),
        Command::Fields { fields, keep } => {
            !*keep && !fields.iter().any(|f| f.trim() == ROW_ADDR_COL)
        }
        Command::Table { fields } => fields.len() == 1 && fields[0].name == "*",
        Command::Join { .. } => false,
        _ => false,
    }
}

/// Collect the minimal narrow column set required by Pass 1 (`scan_filter`, `stages`, and
/// `event_time_ms` for ordering) without expanding all 200+ wide OCSF columns.
pub(super) fn collect_narrow_late_mat_columns(
    scan_filter: &FilterExpr,
    stages: &[Command],
    class_uid_hint: Option<u32>,
    wide_cols: &BTreeSet<String>,
) -> (BTreeSet<String>, bool) {
    let mut narrow = BTreeSet::new();
    let mut stage_needs_all_text = false;

    if let Ok(cf) = CiCompiledFilter::compile(scan_filter) {
        narrow.extend(cf.referenced_scalar_fields());
    }

    let mut derived: BTreeSet<String> = BTreeSet::new();
    let mut dummy_narrowing = false;

    fn add_literal_if_wide(
        raw: &str,
        derived: &BTreeSet<String>,
        wide_cols: &BTreeSet<String>,
        narrow: &mut BTreeSet<String>,
    ) {
        let t = raw.trim();
        if !t.is_empty() && t != "*" && !derived.contains(t) && wide_cols.contains(t) {
            narrow.insert(t.to_string());
        }
    }

    fn walk_eval_literals(
        e: &EvalExpression,
        derived: &BTreeSet<String>,
        wide_cols: &BTreeSet<String>,
        narrow: &mut BTreeSet<String>,
    ) {
        match e {
            EvalExpression::Field(f) => add_literal_if_wide(f, derived, wide_cols, narrow),
            EvalExpression::Literal(_) => {}
            EvalExpression::BinaryOp { left, right, .. } => {
                walk_eval_literals(left, derived, wide_cols, narrow);
                walk_eval_literals(right, derived, wide_cols, narrow);
            }
            EvalExpression::FunctionCall { args, .. } => {
                for a in args {
                    walk_eval_literals(a, derived, wide_cols, narrow);
                }
            }
        }
    }

    fn walk_search_literals(
        e: &SearchExpr,
        derived: &BTreeSet<String>,
        wide_cols: &BTreeSet<String>,
        narrow: &mut BTreeSet<String>,
    ) {
        match e {
            SearchExpr::FieldFilter { field, .. }
            | SearchExpr::InList { field, .. }
            | SearchExpr::InSubsearch { field, .. } => {
                add_literal_if_wide(field, derived, wide_cols, narrow);
            }
            SearchExpr::FieldFunctionFilter {
                field, function, ..
            } => {
                add_literal_if_wide(field, derived, wide_cols, narrow);
                walk_eval_literals(function, derived, wide_cols, narrow);
            }
            SearchExpr::FunctionFilter { function, .. }
            | SearchExpr::BooleanFunction(function)
            | SearchExpr::EvalPredicate(function) => {
                walk_eval_literals(function, derived, wide_cols, narrow);
            }
            SearchExpr::And(l, r) | SearchExpr::Or(l, r) => {
                walk_search_literals(l, derived, wide_cols, narrow);
                walk_search_literals(r, derived, wide_cols, narrow);
            }
            SearchExpr::Not(inner) | SearchExpr::Group(inner) => {
                walk_search_literals(inner, derived, wide_cols, narrow);
            }
            SearchExpr::Keyword(_)
            | SearchExpr::IocMatch { .. }
            | SearchExpr::LiteralComparison { .. } => {}
        }
    }

    for cmd in stages {
        // For `fields - col1, col2` (`keep == false`), do NOT force reading dropped columns in Pass 1!
        if matches!(cmd, Command::Fields { keep: false, .. }) {
            continue;
        }
        // Preserve literal wide column precedence matching `SqlCompileState::resolve_col` BEFORE
        // `collect_cmd_input_cols` updates `derived`!
        match cmd {
            Command::Where { condition } => {
                walk_search_literals(condition, &derived, wide_cols, &mut narrow);
            }
            Command::Eval { assignments } => {
                let mut local_derived = derived.clone();
                for a in assignments {
                    walk_eval_literals(&a.expression, &local_derived, wide_cols, &mut narrow);
                    local_derived.insert(a.field.clone());
                }
            }
            Command::EventStats {
                aggregations,
                group_by,
            } => {
                for agg in aggregations {
                    if let Some(ref f) = agg.field {
                        add_literal_if_wide(f, &derived, wide_cols, &mut narrow);
                    }
                    if let Some(ref fe) = agg.field_expr {
                        walk_eval_literals(fe, &derived, wide_cols, &mut narrow);
                    }
                    if let Some(ref cond) = agg.condition {
                        walk_eval_literals(cond, &derived, wide_cols, &mut narrow);
                    }
                }
                if let Some(gb) = group_by {
                    for g in gb {
                        add_literal_if_wide(g, &derived, wide_cols, &mut narrow);
                    }
                }
            }
            Command::Dedup { fields, .. } => {
                for f in fields {
                    add_literal_if_wide(f, &derived, wide_cols, &mut narrow);
                }
            }
            Command::Sort { fields, .. } => {
                for sf in fields {
                    add_literal_if_wide(&sf.field, &derived, wide_cols, &mut narrow);
                }
            }
            Command::Rename { mappings } => {
                for m in mappings {
                    add_literal_if_wide(&m.from, &derived, wide_cols, &mut narrow);
                }
            }
            Command::Bin {
                field: Some(f), ..
            } => {
                add_literal_if_wide(f, &derived, wide_cols, &mut narrow);
            }
            _ => {}
        }
        collect_cmd_input_cols(
            cmd,
            class_uid_hint,
            &mut derived,
            &mut narrow,
            &mut stage_needs_all_text,
            &mut dummy_narrowing,
        );
    }

    // Always carry `event_time_ms` for default newest-first ordering, `tail`, `reverse`, `dedup`.
    narrow.insert("event_time_ms".to_string());
    (narrow, stage_needs_all_text)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn is_late_materialization_eligible(
    late_mat_mode: LateMatMode,
    select_all_fields: bool,
    is_raw_output: bool,
    stages: &[Command],
    segments: &[Arc<SegmentReader>],
    has_cold: bool,
    wide_cols: &BTreeSet<String>,
    narrow_cols: &BTreeSet<String>,
    result_limit: usize,
) -> bool {
    if !matches!(late_mat_mode, LateMatMode::Auto) {
        return false;
    }
    if !select_all_fields || !is_raw_output || has_cold || segments.is_empty() {
        return false;
    }
    // R3-a5-1: a bare wide select-all (no stages) pushed every column through Arrow and DuckDB
    // (about 1.6 GB peak for one 205-column query). Two-pass reads only `_row_addr` in pass 1
    // and hydrates the winners within the result byte budget. Narrow ones stay single-pass.
    if stages.is_empty() && wide_cols.len() <= LATE_MAT_BARE_SELECT_ALL_MIN_COLS {
        return false;
    }
    if result_limit == 0 || result_limit > LATE_MAT_MAX_RESULT_LIMIT {
        return false;
    }
    if wide_cols.len() <= LATE_MAT_MIN_WIDE_COLS {
        return false;
    }
    if wide_cols.len() < narrow_cols.len().saturating_add(LATE_MAT_MIN_SAVED_COLS) {
        return false;
    }
    if wide_cols.contains(ROW_ADDR_COL) || narrow_cols.contains(ROW_ADDR_COL) {
        return false;
    }
    if !stages.iter().all(command_preserves_row_addr_identity) {
        return false;
    }
    // Verify 64-bit `(seg_idx:32 | stripe_idx:16 | row_idx:16)` addressing fits losslessly.
    if segments.len() > u32::MAX as usize {
        return false;
    }
    for seg in segments {
        let stripes = &seg.footer().stripes;
        if stripes.len() > u16::MAX as usize {
            return false;
        }
        for s_dir in stripes {
            if s_dir.stripe_idx > u16::MAX as u32 || s_dir.row_count > u16::MAX as u32 {
                return false;
            }
        }
    }
    true
}

/// Replay row-preserving stage schema mutations over `wide_logical_cols` to compute the EXACT
/// final column list and set of dropped original wide columns matching single-pass pushdown.
pub(super) fn compute_wide_output_columns_and_drops(
    wide_logical_cols: &[String],
    stages: &[Command],
    class_uid_hint: Option<u32>,
) -> (Vec<String>, HashSet<String>) {
    let mut cur_cols: Vec<String> = wide_logical_cols.to_vec();
    let mut derived: BTreeSet<String> = BTreeSet::new();
    let mut explicitly_dropped: HashSet<String> = HashSet::new();

    let resolve = |raw: &str, cols: &[String], der: &BTreeSet<String>| -> String {
        let t = raw.trim();
        if der.contains(t) || cols.iter().any(|c| c == t) {
            t.to_string()
        } else {
            map_udm_to_ocsf_field_for_class(t, class_uid_hint).into_owned()
        }
    };

    for cmd in stages {
        match cmd {
            Command::Eval { assignments } => {
                for a in assignments {
                    if !cur_cols.iter().any(|c| c == &a.field) {
                        cur_cols.push(a.field.clone());
                    }
                    derived.insert(a.field.clone());
                    explicitly_dropped.remove(&a.field);
                }
            }
            Command::EventStats { aggregations, .. } => {
                let mut disambig = aggregations.clone();
                Aggregation::disambiguate_default_aliases(&mut disambig);
                for a in &disambig {
                    let alias = a.output_alias();
                    if !cur_cols.iter().any(|c| c == &alias) {
                        cur_cols.push(alias.clone());
                    }
                    derived.insert(alias.clone());
                    explicitly_dropped.remove(&alias);
                }
            }
            Command::Bin {
                span: BinSpan::Time(_),
                alias,
                ..
            } => {
                let out_col = alias.clone().unwrap_or_else(|| "time_bucket".to_string());
                if !cur_cols.iter().any(|c| c == &out_col) {
                    cur_cols.push(out_col.clone());
                }
                derived.insert(out_col.clone());
                explicitly_dropped.remove(&out_col);
            }
            Command::Rename { mappings } => {
                let mut rename_map: BTreeMap<String, String> = BTreeMap::new();
                let mut overwritten: BTreeSet<String> = BTreeSet::new();
                for m in mappings {
                    let from = resolve(&m.from, &cur_cols, &derived);
                    if from != m.to {
                        overwritten.insert(m.to.clone());
                        explicitly_dropped.insert(from.clone());
                        explicitly_dropped.remove(&m.to);
                    }
                    rename_map.insert(from, m.to.clone());
                }
                let mut next_cols: Vec<String> = Vec::with_capacity(cur_cols.len());
                for c in &cur_cols {
                    if let Some(new_name) = rename_map.get(c) {
                        if !next_cols.iter().any(|n| n == new_name) {
                            next_cols.push(new_name.clone());
                        }
                        derived.insert(new_name.clone());
                    } else if overwritten.contains(c) {
                        continue;
                    } else if !next_cols.iter().any(|n| n == c) {
                        next_cols.push(c.clone());
                    }
                }
                cur_cols = next_cols;
            }
            Command::Fields { fields, keep: false } => {
                let drop_set: HashSet<String> = fields
                    .iter()
                    .map(|f| resolve(f, &cur_cols, &derived))
                    .collect();
                explicitly_dropped.extend(drop_set.iter().cloned());
                cur_cols.retain(|c| !drop_set.contains(c));
            }
            _ => {}
        }
    }

    let surviving: HashSet<&str> = cur_cols.iter().map(String::as_str).collect();
    let mut dropped_orig: HashSet<String> = wide_logical_cols
        .iter()
        .filter(|c| !surviving.contains(c.as_str()))
        .cloned()
        .collect();
    for d in explicitly_dropped {
        if !surviving.contains(d.as_str()) {
            dropped_orig.insert(d);
        }
    }
    (cur_cols, dropped_orig)
}

/// Gate `can_topk_time_prune` on `event_time_ms` remaining projected AND unmodified across every
/// stage so newest-first stripe pruning is 100% lossless (NAN-6099).
///
/// `input_cols` is the schema of `_scan`: if a segment physically contains a column named
/// `"timestamp"`, `"_time"`, or `"time"`, DuckDB's `resolve_col` prefers that physical column over
/// the envelope `event_time_ms` alias — so shadowed aliases MUST NOT be treated as envelope
/// `event_time_ms`!
pub(crate) fn stages_allow_topk_time_prune(
    stages: &[Command],
    class_uid_hint: Option<u32>,
    input_cols: &[String],
) -> bool {
    let is_time_col = |raw: &str| -> bool {
        let t = raw.trim();
        matches!(t, "event_time_ms" | "timestamp" | "_time" | "time")
            || map_udm_to_ocsf_field_for_class(t, class_uid_hint) == "event_time_ms"
    };
    // Resolves strictly to the envelope `event_time_ms` column without being shadowed by an
    // ingested scalar field with the same alias name (`"timestamp"`, `"_time"`, `"time"`, etc.).
    let resolves_to_envelope_time = |raw: &str| -> bool {
        let t = raw.trim();
        if t == "event_time_ms" {
            return true;
        }
        if !is_time_col(t) {
            return false;
        }
        !input_cols.iter().any(|c| c == t)
    };

    let mut seen_sort = false;
    let mut seen_head = false;
    for cmd in stages {
        if seen_head {
            return false;
        }
        match cmd {
            Command::Sort { fields, .. } => {
                // Allow a single trailing `sort -event_time_ms[, <tie-breakers>]` (such as
                // `deep_page_raw_stages` `[Sort(-event_time_ms, -_id), Head(page_limit)]`):
                // newest-first stripe pruning drops stripes strictly below `cutoff` (`<`, never
                // `<=`), so equal-millisecond tie-breakers remain 100% lossless.
                if seen_sort {
                    return false;
                }
                let Some(primary) = fields.first() else {
                    return false;
                };
                if !primary.descending || !resolves_to_envelope_time(&primary.field) {
                    return false;
                }
                seen_sort = true;
            }
            Command::Head { .. } => {
                // Only safe after an approved descending envelope-time `Sort`: bare `Head` without
                // a preceding `Sort` suppresses `default_order` in `compile_duckdb_pipeline_paged`,
                // so it is an unordered `LIMIT` and MUST NOT pay/rely on Top-K time pruning.
                if !seen_sort {
                    return false;
                }
                seen_head = true;
            }
            Command::Table { fields } => {
                if seen_sort {
                    return false;
                }
                // `Command::Table` only acts as pass-through wildcard when `fields` is solely `["*"]`.
                if fields.len() == 1 && fields[0].name.trim() == "*" {
                    continue;
                }
                let mut keeps_unmodified_time = false;
                for tf in fields {
                    let name = tf.name.trim();
                    let alias = tf.alias.as_deref().map(str::trim);
                    if name == "*" {
                        continue;
                    }
                    let src_is_env_time = resolves_to_envelope_time(name);
                    if src_is_env_time {
                        if alias.is_none_or(|a| a == "event_time_ms") {
                            keeps_unmodified_time = true;
                        }
                    } else if alias.is_some_and(is_time_col) {
                        // A non-time (or shadowed-alias) column aliased onto `event_time_ms` mutates the sort column.
                        return false;
                    }
                }
                if !keeps_unmodified_time {
                    return false;
                }
            }
            Command::Fields { fields, keep } => {
                if seen_sort {
                    return false;
                }
                if *keep {
                    let keeps_time = fields.iter().any(|f| resolves_to_envelope_time(f));
                    if !keeps_time {
                        return false;
                    }
                } else if fields.iter().any(|f| is_time_col(f)) {
                    return false;
                }
            }
            Command::Rename { mappings } => {
                if seen_sort {
                    return false;
                }
                for m in mappings {
                    let from = m.from.trim();
                    let to = m.to.trim();
                    // Reject any rename touching a time alias (including `rename timestamp AS
                    // timestamp`, which resolves `from` to `"event_time_ms"` and renames it away
                    // to `"timestamp"`!) except a true no-op `event_time_ms AS event_time_ms`.
                    if (is_time_col(from) || is_time_col(to))
                        && !(from == "event_time_ms" && to == "event_time_ms")
                    {
                        return false;
                    }
                }
            }
            Command::Eval { assignments } => {
                if seen_sort {
                    return false;
                }
                if assignments.iter().any(|a| is_time_col(&a.field)) {
                    return false;
                }
            }
            Command::Bin { alias, .. } => {
                if seen_sort {
                    return false;
                }
                if alias.as_deref().is_some_and(is_time_col) {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

pub(super) struct HotStripeTask {
    pub(super) seg_idx: usize,
    pub(super) stripe_idx: u32,
    pub(super) max_event_time_ms: i64,
    pub(super) rbac_rows: Option<Vec<u32>>,
}

pub(super) enum HotStripeDecodeOutcome {
    Cancelled,
    Pruned,
    Empty {
        rows_scanned: usize,
    },
    Batch {
        batch: RecordBatch,
        rows_scanned: usize,
        hit_count: usize,
        min_event_time_ms: i64,
    },
}

pub(super) fn collect_hot_stripe_tasks(
    segments: &[Arc<SegmentReader>],
    rbac: &RbacScope,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
    newest_first: bool,
) -> Vec<HotStripeTask> {
    let mut tasks = Vec::new();
    for (seg_idx, seg) in segments.iter().enumerate() {
        let meta = seg.meta();
        if !rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids) {
            continue;
        }
        if rbac
            .segment_row_mask(&meta.segment_id, seg.file_len(), seg.expected_sha256())
            .is_some_and(|m| m.visible_rows == 0)
        {
            continue;
        }
        if let Some(s) = start_ms {
            if meta.max_event_time_ms < s {
                continue;
            }
        }
        if let Some(e) = end_ms {
            if meta.min_event_time_ms > e {
                continue;
            }
        }
        for s_dir in &seg.footer().stripes {
            if let Some(s) = start_ms {
                if s_dir.max_event_time_ms < s {
                    continue;
                }
            }
            if let Some(e) = end_ms {
                if s_dir.min_event_time_ms > e {
                    continue;
                }
            }
            let rbac_rows = stripe_rbac_active_rows(seg, s_dir.stripe_idx, rbac);
            if let Some(ref r) = rbac_rows {
                if r.is_empty() {
                    continue;
                }
            }
            tasks.push(HotStripeTask {
                seg_idx,
                stripe_idx: s_dir.stripe_idx,
                max_event_time_ms: s_dir.max_event_time_ms,
                rbac_rows,
            });
        }
    }
    if newest_first {
        tasks.sort_by(|a, b| b.max_event_time_ms.cmp(&a.max_event_time_ms));
    }
    tasks
}

fn pushdown_stripe_filter_proven_true(
    scan_filter: &FilterExpr,
    seg: &SegmentReader,
    s_dir: &nano_spool::storage::writer::StripeDirectory,
) -> bool {
    if matches!(scan_filter, FilterExpr::True) {
        return true;
    }
    let Some(pmf) = analyze_pure_meta_filter(scan_filter) else {
        return false;
    };
    if !pmf.matches_class_uid(seg.meta().class_uid) {
        return false;
    }
    if pmf.min_time_ms.is_some() || pmf.max_time_ms.is_some() {
        if s_dir.row_count == 0 || s_dir.min_event_time_ms > s_dir.max_event_time_ms {
            return false;
        }
        if let Some(lo) = pmf.min_time_ms {
            if s_dir.min_event_time_ms < lo {
                return false;
            }
        }
        if let Some(hi) = pmf.max_time_ms {
            if s_dir.max_event_time_ms > hi {
                return false;
            }
        }
    }
    if let Some(ref allowed) = pmf.allowed_sources {
        if pmf.uses_metadata_log_source {
            return false;
        }
        if s_dir.source_type_ids.is_empty() {
            return false;
        }
        let all_match = s_dir.source_type_ids.iter().all(|id| {
            seg.meta()
                .source_type_names
                .get(id)
                .is_some_and(|name| allowed.iter().any(|a| name.eq_ignore_ascii_case(a)))
        });
        if !all_match {
            return false;
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
pub(super) fn decode_hot_stripe_task(
    task: &HotStripeTask,
    segments: &[Arc<SegmentReader>],
    scan_filter: &FilterExpr,
    compiled_filter: &CiCompiledFilter,
    filter_arrays: &BTreeSet<String>,
    filter_scalars: &BTreeSet<String>,
    col_specs: &[ScanColSpec],
    needs_all_text: bool,
    include_row_addr: bool,
    cancel: Option<&AgentLaneCancelToken>,
    stop_flag: &AtomicBool,
    telemetry: Option<&Arc<QueryTelemetry>>,
) -> Result<HotStripeDecodeOutcome, String> {
    decode_hot_stripe_task_with_row_addr_seg(
        task,
        segments,
        scan_filter,
        compiled_filter,
        filter_arrays,
        filter_scalars,
        col_specs,
        needs_all_text,
        include_row_addr.then_some(task.seg_idx),
        cancel,
        stop_flag,
        telemetry,
    )
}

#[allow(clippy::too_many_arguments)]
fn decode_hot_stripe_task_with_row_addr_seg(
    task: &HotStripeTask,
    segments: &[Arc<SegmentReader>],
    scan_filter: &FilterExpr,
    compiled_filter: &CiCompiledFilter,
    filter_arrays: &BTreeSet<String>,
    filter_scalars: &BTreeSet<String>,
    col_specs: &[ScanColSpec],
    needs_all_text: bool,
    row_addr_seg_idx: Option<usize>,
    cancel: Option<&AgentLaneCancelToken>,
    stop_flag: &AtomicBool,
    telemetry: Option<&Arc<QueryTelemetry>>,
) -> Result<HotStripeDecodeOutcome, String> {
    if stop_flag.load(Ordering::Relaxed) {
        return Ok(HotStripeDecodeOutcome::Cancelled);
    }
    check_cancel(cancel)?;

    let seg = &segments[task.seg_idx];
    let s_dir = &seg.footer().stripes[task.stripe_idx as usize];
    let proven_true = pushdown_stripe_filter_proven_true(scan_filter, seg, s_dir);

    // Stripe `id_filter` (0-I/O) + BinaryFuse8 pruning (skipped when header metadata already
    // proves every row matches!).
    if !proven_true {
        let pruning_cf = compiled_filter.pruning_compiled();
        let seg_may_spill = seg.may_have_spilled_root_columns();
        if !pruning_cf.may_match_stripe_id_filter_zero_io(seg, s_dir, seg_may_spill) {
            if let Some(t) = telemetry {
                t.record_stripe(0, 0);
            }
            return Ok(HotStripeDecodeOutcome::Pruned);
        }
        if let Ok(filters) = seg.read_stripe_filters(s_dir.stripe_idx) {
            let may_hit = nano_spool::query::filter_eval::eval_stripe_pruning_with_schema_for_segment(
                s_dir,
                pruning_cf,
                &filters,
                seg.trigram_index_version(),
                seg_may_spill,
            ) && pruning_cf.may_match_stripe_id_filter_with_filters(
                seg,
                s_dir,
                &filters,
                seg_may_spill,
            );
            if !may_hit {
                if let Some(t) = telemetry {
                    t.record_stripe(0, s_dir.filter_len as u64);
                }
                return Ok(HotStripeDecodeOutcome::Pruned);
            }
        }
    }

    if stop_flag.load(Ordering::Relaxed) {
        return Ok(HotStripeDecodeOutcome::Cancelled);
    }
    check_cancel(cancel)?;

    // Phase A: read filter scalar columns + Dremel array_struct_stripes ONLY (skipped when
    // `proven_true` and `!needs_all_text`, saving bloom + filter column decompression on `CP-5`!).
    let mut filter_phys: BTreeSet<String> = BTreeSet::new();
    let mut filter_arr_paths: BTreeSet<String> = BTreeSet::new();
    if needs_all_text || (!proven_true && compiled_filter.needs_all_text()) {
        for k in s_dir.columns.keys() {
            filter_phys.insert(k.clone());
        }
        for ap in s_dir.arrays.keys() {
            filter_arr_paths.insert(ap.clone());
        }
    } else if !proven_true {
        for ap in filter_arrays {
            let norm = normalize_array_path(ap).to_string();
            if s_dir.arrays.contains_key(&norm) {
                filter_arr_paths.insert(norm);
            }
        }
        for f in filter_scalars {
            push_physical_cols_for_logical(f, seg, s_dir, None, &mut filter_phys);
            push_array_paths_for_logical(f, s_dir, &mut filter_arr_paths);
            if needs_unmapped_tail_for_logical(f, seg, s_dir) {
                filter_phys.insert(UNMAPPED_TAIL_COLUMN.to_string());
            }
        }
    }
    let filter_phys_refs: Vec<&str> = filter_phys.iter().map(String::as_str).collect();
    let mut batch = if filter_phys_refs.is_empty() {
        StripeBatch {
            stripe_idx: s_dir.stripe_idx,
            row_start: s_dir.row_start,
            row_count: s_dir.row_count as usize,
            columns: BTreeMap::new(),
        }
    } else {
        seg.read_stripe_columns(s_dir.stripe_idx, &filter_phys_refs)
            .map_err(|e| format!("segment stripe read failed: {e}"))?
    };

    let mut arrays: HashMap<String, ArrayStructStripe> = HashMap::new();
    for norm in filter_arr_paths {
        if let Ok(loaded) = seg.read_array_struct_stripe(s_dir.stripe_idx, &norm) {
            arrays.insert(norm, loaded);
        }
    }

    let (single_st, row_sts) = build_row_source_type_lookup(seg, s_dir.stripe_idx);
    let scanned_in_stripe = task
        .rbac_rows
        .as_ref()
        .map(|r| r.len())
        .unwrap_or(s_dir.row_count as usize);
    let hits: Vec<u32> = if proven_true {
        match task.rbac_rows {
            Some(ref r) => r.clone(),
            None => (0..s_dir.row_count).collect(),
        }
    } else {
        let view = PushdownStripeView::new(
            &batch,
            &arrays,
            seg.ocsf_version(),
            seg.class_uid(),
            single_st,
            row_sts.as_deref(),
            filter_scalars.iter().map(String::as_str),
        );
        compiled_filter.eval_stripe(
            &view,
            s_dir.row_count as usize,
            task.rbac_rows.as_deref(),
        )
    };

    if hits.is_empty() {
        if let Some(t) = telemetry {
            let decomp = estimate_stripe_decompressed_bytes(s_dir, &batch, &arrays);
            t.record_stripe(scanned_in_stripe as u64, decomp);
        }
        return Ok(HotStripeDecodeOutcome::Empty {
            rows_scanned: scanned_in_stripe,
        });
    }

    if stop_flag.load(Ordering::Relaxed) {
        return Ok(HotStripeDecodeOutcome::Cancelled);
    }
    check_cancel(cancel)?;

    // Phase B: read remaining projected scalar + array-leaf columns ONLY for stripes with hits!
    let mut extra_phys: BTreeSet<String> = BTreeSet::new();
    let mut extra_arr_paths: BTreeSet<String> = BTreeSet::new();
    for spec in col_specs {
        if spec.name == ROW_ADDR_COL {
            continue;
        }
        push_physical_cols_for_logical(
            &spec.name,
            seg,
            s_dir,
            Some(&batch.columns),
            &mut extra_phys,
        );
        push_array_paths_for_logical(&spec.name, s_dir, &mut extra_arr_paths);
        if needs_unmapped_tail_for_logical(&spec.name, seg, s_dir)
            && !batch.columns.contains_key(UNMAPPED_TAIL_COLUMN)
        {
            extra_phys.insert(UNMAPPED_TAIL_COLUMN.to_string());
        }
    }
    if !extra_phys.is_empty() {
        let refs: Vec<&str> = extra_phys.iter().map(String::as_str).collect();
        let extra = seg
            .read_stripe_columns(s_dir.stripe_idx, &refs)
            .map_err(|e| format!("segment projection read failed: {e}"))?;
        for (k, v) in extra.columns {
            batch.columns.insert(k, v);
        }
    }
    for norm in extra_arr_paths {
        if !arrays.contains_key(&norm) {
            if let Ok(loaded) = seg.read_array_struct_stripe(s_dir.stripe_idx, &norm) {
                arrays.insert(norm, loaded);
            }
        }
    }

    let view = PushdownStripeView::new(
        &batch,
        &arrays,
        seg.ocsf_version(),
        seg.class_uid(),
        single_st,
        row_sts.as_deref(),
        col_specs
            .iter()
            .filter(|s| s.name != ROW_ADDR_COL)
            .map(|s| s.name.as_str()),
    );
    let rb = build_stripe_record_batch_with_row_addr(
        &view,
        col_specs,
        &hits,
        needs_all_text,
        row_addr_seg_idx.map(|sidx| (sidx, task.stripe_idx)),
    )?;

    if let Some(t) = telemetry {
        let decomp = estimate_stripe_decompressed_bytes(s_dir, &batch, &arrays);
        t.record_stripe(scanned_in_stripe as u64, decomp);
    }

    Ok(HotStripeDecodeOutcome::Batch {
        batch: rb,
        rows_scanned: scanned_in_stripe,
        hit_count: hits.len(),
        min_event_time_ms: s_dir.min_event_time_ms,
    })
}

pub(super) fn stripe_view_cell_to_json(view: &PushdownStripeView<'_>, spec: &ScanColSpec, row_idx: usize) -> Value {
    match (&spec.dtype, spec.nullable) {
        (DataType::Int64, false) => Value::from(view.resolve_opt_i64(&spec.name, row_idx).unwrap_or(0)),
        (DataType::Int64, true) => view
            .resolve_opt_i64(&spec.name, row_idx)
            .map(Value::from)
            .unwrap_or(Value::Null),
        (DataType::UInt64, _) => view
            .resolve_opt_u64(&spec.name, row_idx)
            .map(Value::from)
            .unwrap_or(Value::Null),
        (DataType::Float64, _) => view
            .resolve_opt_f64(&spec.name, row_idx)
            .and_then(|f| {
                if f.is_finite() {
                    if f.fract() == 0.0 && f >= i64::MIN as f64 && f <= i64::MAX as f64 {
                        Some(Value::from(f as i64))
                    } else {
                        Number::from_f64(f).map(Value::Number)
                    }
                } else {
                    None
                }
            })
            .unwrap_or(Value::Null),
        (DataType::Boolean, _) => view
            .resolve_opt_bool(&spec.name, row_idx)
            .map(Value::Bool)
            .unwrap_or(Value::Null),
        _ => decode_array_leaf_json_value(
            Value::String(view.resolve_scalar(&spec.name, row_idx)),
            spec.is_array_leaf,
        ),
    }
}

/// Pass 2 (Targeted Point Hydration): group winning `_row_addr`s by `(seg_idx, stripe_idx)`,
/// point-read wide OCSF fields ONLY for those winning stripes on `QUERY_CPU_POOL`, overlay any
/// derived/renamed columns computed in Pass 1, and return rows in exact Pass 1 output order!
#[allow(clippy::too_many_arguments)]
fn hydrate_winning_rows_from_segments(
    pass1_batches: &[RecordBatch],
    result_limit: usize,
    segments: &[Arc<SegmentReader>],
    wide_col_specs: &[ScanColSpec],
    final_cols: &[String],
    dropped_orig_cols: &HashSet<String>,
    pass1_output_array_leaf_cols: &HashSet<String>,
    output_duckdb_to_logical: &HashMap<String, String>,
    byte_budget: usize,
    cancel: Option<&AgentLaneCancelToken>,
) -> Result<(Vec<Value>, bool, bool), String> {
    let total_fetched: usize = pass1_batches.iter().map(|b| b.num_rows()).sum();
    let truncated = total_fetched > result_limit;
    let win_count = total_fetched.min(result_limit);
    if win_count == 0 {
        return Ok((Vec::new(), truncated, false));
    }

    // 1. Decode Pass 1 winning `_row_addr`s and per-row derived column overlays.
    let mut overlay_col_names: Vec<String> = Vec::new();
    let mut overlays: Vec<HashMap<String, Value>> = Vec::with_capacity(win_count);
    // (seg_idx, stripe_idx, row_idx) per winner, in result order (R3-a5-1: hydrated in budgeted
    // chunks so wide rows cannot exceed the per-query result byte budget).
    let mut targets: Vec<(usize, u32, u32)> = Vec::with_capacity(win_count);

    for batch in pass1_batches {
        if overlays.len() >= win_count {
            break;
        }
        let schema = batch.schema();
        let addr_idx = schema
            .fields()
            .iter()
            .position(|f| f.name() == ROW_ADDR_COL)
            .ok_or_else(|| "Two-Pass late materialization missing `_row_addr` column".to_string())?;
        let addr_arr = batch
            .column(addr_idx)
            .as_any()
            .downcast_ref::<UInt64Array>()
            .ok_or_else(|| "Two-Pass `_row_addr` column has non-UInt64 Arrow type".to_string())?;

        if overlay_col_names.is_empty() {
            for f in schema.fields() {
                let raw_name = f.name().as_str();
                if raw_name != ROW_ADDR_COL && raw_name != "_all_text_leaves" {
                    let logical_name = output_duckdb_to_logical
                        .get(raw_name)
                        .map(String::as_str)
                        .unwrap_or(raw_name);
                    overlay_col_names.push(logical_name.to_string());
                }
            }
        }

        let overlay_indices: Vec<(usize, String, bool)> = schema
            .fields()
            .iter()
            .enumerate()
            .filter_map(|(i, f)| {
                let raw_name = f.name().as_str();
                if raw_name == ROW_ADDR_COL || raw_name == "_all_text_leaves" {
                    None
                } else {
                    let logical_name = output_duckdb_to_logical
                        .get(raw_name)
                        .map(String::as_str)
                        .unwrap_or(raw_name);
                    let is_arr_leaf = pass1_output_array_leaf_cols.contains(raw_name)
                        || pass1_output_array_leaf_cols.contains(logical_name);
                    Some((i, logical_name.to_string(), is_arr_leaf))
                }
            })
            .collect();

        let n = batch.num_rows();
        for r in 0..n {
            if overlays.len() >= win_count {
                break;
            }
            if addr_arr.is_null(r) {
                return Err("Two-Pass late materialization received NULL `_row_addr`".to_string());
            }
            let addr = addr_arr.value(r);
            let (seg_idx, stripe_idx, row_idx) = decode_row_addr(addr);
            if seg_idx >= segments.len() {
                return Err(format!(
                    "Two-Pass `_row_addr` seg_idx {seg_idx} out of bounds (len={})",
                    segments.len()
                ));
            }
            let pos = overlays.len();
            let mut row_overlay = HashMap::with_capacity(overlay_indices.len());
            for &(col_i, ref col_name, is_arr_leaf) in &overlay_indices {
                let val = decode_array_leaf_json_value(
                    arrow_cell_to_json(batch.column(col_i).as_ref(), r),
                    is_arr_leaf,
                );
                row_overlay.insert(col_name.clone(), val);
            }
            overlays.push(row_overlay);
            let _ = pos;
            targets.push((seg_idx, stripe_idx, row_idx));
        }
    }

    let overlay_set: HashSet<&str> = overlay_col_names.iter().map(String::as_str).collect();
    let spec_by_name: HashMap<&str, &ScanColSpec> = wide_col_specs
        .iter()
        .map(|s| (s.name.as_str(), s))
        .collect();

    #[inline]
    fn is_hydrate_envelope_col(name: &str) -> bool {
        matches!(
            name,
            "_id"
                | "id"
                | "event_time_ms"
                | "_event_time_ms"
                | "source_type"
                | "_source_type"
                | "class_uid"
                | "_class_uid"
                | "metadata.log_source"
                | "metadata.uid"
                | "ocsf_version"
                | "_ocsf_version"
        )
    }

    // Narrow hydration metadata to the union of winning segments ONLY so multi-class deep pages
    // across hundreds of heterogeneous segments never scan non-winning schemas per stripe/row.
    let winning_seg_indices: HashSet<usize> =
        targets.iter().map(|&(seg_idx, _, _)| seg_idx).collect();
    let mut winning_seg_cols: HashSet<&str> = HashSet::new();
    let mut any_winning_has_arrays = false;
    for &seg_idx in &winning_seg_indices {
        let seg = &segments[seg_idx];
        for c in seg.scalar_columns() {
            winning_seg_cols.insert(c.as_str());
        }
        for a in seg.array_paths() {
            if !a.is_empty() {
                winning_seg_cols.insert(a.as_str());
                any_winning_has_arrays = true;
            }
        }
    }

    // Only hydrate wide columns that actually survive in `final_cols`, aren't overwritten by Pass 1,
    // exist on at least one winning segment, and are needed for raw JSON formatting (keeping `_id`,
    // `event_time_ms`, and `unmapped_tail` so unshredded `unmapped.*` and `__spilled_root__` keys
    // are unpacked losslessly!).
    let winning_hydrate_specs: Vec<&ScanColSpec> = wide_col_specs
        .iter()
        .filter(|s| {
            let n = s.name.as_str();
            if dropped_orig_cols.contains(n) || overlay_set.contains(n) {
                return false;
            }
            if !(n == "_id"
                || n == "event_time_ms"
                || n == UNMAPPED_TAIL_COLUMN
                || !is_internal_storage_column(n))
            {
                return false;
            }
            is_hydrate_envelope_col(n)
                || winning_seg_cols.contains(n)
                || (any_winning_has_arrays && s.is_array_leaf)
        })
        .collect();
    let winning_final_cols: Vec<&String> = final_cols
        .iter()
        .filter(|col_name| {
            let n = col_name.as_str();
            overlay_set.contains(n)
                || is_hydrate_envelope_col(n)
                || winning_seg_cols.contains(n)
                || (any_winning_has_arrays
                    && spec_by_name.get(n).is_some_and(|s| s.is_array_leaf))
        })
        .collect();

    let mut rows: Vec<Value> = Vec::with_capacity(win_count.min(65_536));
    let mut row_bytes = 0usize;
    let mut budget_hit = false;
    for chunk_start in (0..targets.len()).step_by(HYDRATE_CHUNK_ROWS) {
        let chunk_end = (chunk_start + HYDRATE_CHUNK_ROWS).min(targets.len());
        let mut by_stripe: BTreeMap<(usize, u32), Vec<(usize, u32)>> = BTreeMap::new();
        for (pos, &(seg_idx, stripe_idx, row_idx)) in targets[chunk_start..chunk_end].iter().enumerate() {
            by_stripe.entry((seg_idx, stripe_idx)).or_default().push((chunk_start + pos, row_idx));
        }
        let stripe_groups: Vec<((usize, u32), Vec<(usize, u32)>)> = by_stripe.into_iter().collect();

    // 2. Point-read ONLY winning stripes (in parallel across `QUERY_CPU_POOL` when >1 stripe!).
    let hydrated_chunks: Vec<Result<Vec<(usize, Value)>, String>> =
        query_cpu_pool_par_map(&stripe_groups, |&((seg_idx, stripe_idx), ref row_targets)| {
            check_cancel(cancel)?;
            let seg = &segments[seg_idx];
            let s_dir = seg.stripe_dir(stripe_idx).ok_or_else(|| {
                format!("Two-Pass hydration missing stripe {stripe_idx} in seg {seg_idx}")
            })?;

            // Filter winning-segment specs and output columns further to ONLY columns present on
            // this specific winning stripe (`s_dir`), keeping Pass-1 overlays & envelope fields.
            let stripe_has_col = |n: &str| -> bool {
                is_hydrate_envelope_col(n)
                    || s_dir.columns.contains_key(n)
                    || (!s_dir.arrays.is_empty()
                        && (s_dir.arrays.contains_key(normalize_array_path(n))
                            || resolve_array_leaf_in_stripe(n, s_dir).is_some()))
            };
            let stripe_hydrate_specs: Vec<&ScanColSpec> = winning_hydrate_specs
                .iter()
                .copied()
                .filter(|s| stripe_has_col(s.name.as_str()))
                .collect();
            let stripe_final_cols: Vec<&String> = winning_final_cols
                .iter()
                .copied()
                .filter(|col_name| {
                    let n = col_name.as_str();
                    overlay_set.contains(n) || stripe_has_col(n)
                })
                .collect();

            let mut phys_cols: BTreeSet<String> = BTreeSet::new();
            let mut arr_paths: BTreeSet<String> = BTreeSet::new();
            for spec in &stripe_hydrate_specs {
                push_physical_cols_for_logical(&spec.name, seg, s_dir, None, &mut phys_cols);
                push_array_paths_for_logical(&spec.name, s_dir, &mut arr_paths);
                if needs_unmapped_tail_for_logical(&spec.name, seg, s_dir) {
                    phys_cols.insert(UNMAPPED_TAIL_COLUMN.to_string());
                }
            }
            let phys_refs: Vec<&str> = phys_cols.iter().map(String::as_str).collect();
            let batch = seg
                .read_stripe_columns(stripe_idx, &phys_refs)
                .map_err(|e| format!("Two-Pass hydration stripe read failed: {e}"))?;
            let mut arrays: HashMap<String, ArrayStructStripe> = HashMap::new();
            for norm in arr_paths {
                if let Ok(loaded) = seg.read_array_struct_stripe(stripe_idx, &norm) {
                    arrays.insert(norm, loaded);
                }
            }

            let (single_st, row_sts) = build_row_source_type_lookup(seg, stripe_idx);
            let view = PushdownStripeView::new(
                &batch,
                &arrays,
                seg.ocsf_version(),
                seg.class_uid(),
                single_st,
                row_sts.as_deref(),
                stripe_hydrate_specs.iter().map(|s| s.name.as_str()),
            );

            let mut out = Vec::with_capacity(row_targets.len());
            for &(result_pos, row_idx_u32) in row_targets {
                let r = row_idx_u32 as usize;
                let row_overlay = &overlays[result_pos];

                let mut obj = Map::with_capacity(stripe_final_cols.len() + 4);
                let mut raw_id: Option<String> = None;
                let mut meta_uid: Option<String> = None;
                let mut event_ms: Option<i64> = None;
                let mut source_type: Option<String> = None;
                let mut class_uid: Option<i64> = None;
                let mut unmapped_tail_raw: Option<String> = None;

                for &col_name in &stripe_final_cols {
                    let name = col_name.as_str();
                    let val = if let Some(ov) = row_overlay.get(name) {
                        ov.clone()
                    } else if name == "_id"
                        || name == "event_time_ms"
                        || name == UNMAPPED_TAIL_COLUMN
                        || !is_internal_storage_column(name)
                    {
                        if let Some(spec) = spec_by_name.get(name) {
                            stripe_view_cell_to_json(&view, spec, r)
                        } else {
                            Value::Null
                        }
                    } else {
                        continue;
                    };

                    if name == "_id" {
                        if let Value::String(ref s) = val {
                            if !s.is_empty() {
                                raw_id = Some(s.clone());
                            }
                        }
                        continue;
                    }
                    if name == "event_time_ms" {
                        event_ms = val_to_i64(&val);
                        continue;
                    }
                    if name == UNMAPPED_TAIL_COLUMN {
                        if let Value::String(s) = val {
                            if !s.is_empty() {
                                unmapped_tail_raw = Some(s);
                            }
                        }
                        continue;
                    }
                    if is_internal_storage_column(name) {
                        continue;
                    }
                    if name == "metadata.uid" {
                        if let Value::String(ref s) = val {
                            if !s.is_empty() {
                                meta_uid = Some(s.clone());
                            }
                        }
                    } else if name == "source_type" || name == "metadata.log_source" {
                        if source_type.is_none() {
                            if let Value::String(ref s) = val {
                                if !s.is_empty() {
                                    source_type = Some(s.clone());
                                }
                            }
                        }
                    } else if name == "class_uid" {
                        class_uid = val_to_i64(&val);
                    }
                    if is_non_empty_json(&val) {
                        if col_name.contains("[]") {
                            let norm = col_name.replace("[].", ".").replace("[]", "");
                            obj.entry(norm).or_insert(val);
                        } else {
                            obj.insert(col_name.clone(), val);
                        }
                    }
                }

                if let Some(ref tail_str) = unmapped_tail_raw {
                    unpack_unmapped_tail_into_row(
                        tail_str,
                        &mut obj,
                        Some(dropped_orig_cols),
                        Some(&overlay_set),
                    );
                }

                let id_dropped =
                    dropped_orig_cols.contains("_id") || dropped_orig_cols.contains("id");
                if let Some(id_val) =
                    raw_id.or_else(|| (!id_dropped).then_some(meta_uid).flatten())
                {
                    obj.insert("id".to_string(), Value::String(id_val));
                } else if !id_dropped {
                    obj.insert("id".to_string(), Value::String(String::new()));
                }
                obj.insert(
                    "timestamp".to_string(),
                    Value::String(format_epoch_ms_rfc3339(event_ms.unwrap_or(0))),
                );
                obj.insert(
                    "source_type".to_string(),
                    Value::String(source_type.unwrap_or_default()),
                );
                obj.insert(
                    "class_uid".to_string(),
                    Value::Number(class_uid.unwrap_or(0).into()),
                );

                out.push((result_pos, Value::Object(obj)));
            }
            Ok(out)
        });

        let mut ordered_slots: Vec<Option<Value>> = vec![None; chunk_end - chunk_start];
        for chunk_res in hydrated_chunks {
            for (pos, val) in chunk_res? {
                ordered_slots[pos - chunk_start] = Some(val);
            }
        }
        for slot in ordered_slots {
            let v = slot.unwrap_or_else(|| Value::Object(Map::new()));
            let cost = json_value_cost(&v);
            if byte_budget > 0 && row_bytes.saturating_add(cost) > byte_budget {
                budget_hit = true;
                break;
            }
            row_bytes = row_bytes.saturating_add(cost);
            rows.push(v);
        }
        if budget_hit {
            break;
        }
    }
    Ok((rows, truncated || budget_hit, budget_hit))
}

/// Winners hydrated per budget check in two-pass late materialization (R3-a5-1).
pub(super) const HYDRATE_CHUNK_ROWS: usize = 1024;

/// Approximate heap bytes of a JSON result row (strings, map entries, key copies), charged
/// against the Gear-2 result byte budget (R3-a5-1: the budget counted Arrow bytes only, while the
/// JSON rows built from them cost several times more).
pub(crate) fn json_value_cost(v: &Value) -> usize {
    match v {
        Value::String(s) => 32 + s.len(),
        Value::Array(items) => 32 + items.iter().map(json_value_cost).sum::<usize>(),
        Value::Object(m) => {
            48 + m
                .iter()
                .map(|(k, v)| 48 + k.len() + json_value_cost(v))
                .sum::<usize>()
        }
        _ => 16,
    }
}

/// Like [`execute_duckdb_pushdown`] with an optional cooperative + DuckDB `InterruptHandle`
/// cancellation token (`NEW-P1-8`), native columnar cold `read_parquet(...)` (`NEW-P1-7`),
/// pinned `NvmeLruCache` RAII guards (`NEW-P1-5`), Dremel `array_struct_stripes` decoding
/// (`NEW-P1-7`), and bounded `global_duckdb_concurrency_gate()` acquisition (`NEW-P1-8`).
#[allow(clippy::too_many_arguments)]
pub fn execute_duckdb_pushdown_with_cancel(
    scan_filter: &FilterExpr,
    stages: &[Command],
    segments: &[Arc<SegmentReader>],
    cold_segments: &[ColdSegmentRef],
    cold_store: Option<&Arc<dyn ObjectStore>>,
    cold_cache_dir: Option<&Path>,
    rbac: &RbacScope,
    scope: &ScopeSet,
    duckdb_cfg: DuckDbConfig,
    now_ms: i64,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
    class_uid_hint: Option<u32>,
    is_raw_output: bool,
    is_timechart: bool,
    result_limit: usize,
    cancel: Option<&AgentLaneCancelToken>,
) -> Result<DuckDbPushdownResult, String> {
    execute_duckdb_pushdown_with_cancel_and_lane(
        scan_filter,
        stages,
        segments,
        cold_segments,
        cold_store,
        cold_cache_dir,
        rbac,
        scope,
        duckdb_cfg,
        now_ms,
        start_ms,
        end_ms,
        class_uid_hint,
        is_raw_output,
        is_timechart,
        result_limit,
        cancel,
        SearchLane::Interactive,
    )
}

/// Like [`execute_duckdb_pushdown_with_cancel`] with an explicit [`SearchLane`]
/// selecting either the interactive or isolated Heavy Long-Haul DuckDB gate & pool.
#[allow(clippy::too_many_arguments)]
pub fn execute_duckdb_pushdown_with_cancel_and_lane(
    scan_filter: &FilterExpr,
    stages: &[Command],
    segments: &[Arc<SegmentReader>],
    cold_segments: &[ColdSegmentRef],
    cold_store: Option<&Arc<dyn ObjectStore>>,
    cold_cache_dir: Option<&Path>,
    rbac: &RbacScope,
    scope: &ScopeSet,
    duckdb_cfg: DuckDbConfig,
    now_ms: i64,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
    class_uid_hint: Option<u32>,
    is_raw_output: bool,
    is_timechart: bool,
    result_limit: usize,
    cancel: Option<&AgentLaneCancelToken>,
    lane: SearchLane,
) -> Result<DuckDbPushdownResult, String> {
    execute_duckdb_pushdown_with_telemetry(
        scan_filter,
        stages,
        segments,
        cold_segments,
        cold_store,
        cold_cache_dir,
        rbac,
        scope,
        duckdb_cfg,
        now_ms,
        start_ms,
        end_ms,
        class_uid_hint,
        is_raw_output,
        is_timechart,
        result_limit,
        cancel,
        lane,
        None,
    )
}

/// Like [`execute_duckdb_pushdown_with_cancel_and_lane`] with optional lock-free per-stripe
/// [`QueryTelemetry`] recording.
#[allow(clippy::too_many_arguments)]
pub fn execute_duckdb_pushdown_with_telemetry(
    scan_filter: &FilterExpr,
    stages: &[Command],
    segments: &[Arc<SegmentReader>],
    cold_segments: &[ColdSegmentRef],
    cold_store: Option<&Arc<dyn ObjectStore>>,
    cold_cache_dir: Option<&Path>,
    rbac: &RbacScope,
    scope: &ScopeSet,
    duckdb_cfg: DuckDbConfig,
    now_ms: i64,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
    class_uid_hint: Option<u32>,
    is_raw_output: bool,
    is_timechart: bool,
    result_limit: usize,
    cancel: Option<&AgentLaneCancelToken>,
    lane: SearchLane,
    telemetry: Option<Arc<QueryTelemetry>>,
) -> Result<DuckDbPushdownResult, String> {
    execute_duckdb_pushdown_inner(
        scan_filter,
        stages,
        segments,
        cold_segments,
        cold_store,
        cold_cache_dir,
        rbac,
        scope,
        duckdb_cfg,
        now_ms,
        start_ms,
        end_ms,
        class_uid_hint,
        is_raw_output,
        is_timechart,
        result_limit,
        cancel,
        lane,
        telemetry,
        LateMatMode::Auto,
    )
}

/// Bounded-RAM wave-scoped deep-pagination raw listing over lazy [`LiveSegment`] handles (`P2-1`):
/// opens segments in bounded parallel waves (`DEFAULT_LIVE_SEGMENT_BATCH_SIZE`) newest-first via
/// `open_live_segment_batch_with_cancel` (honoring BOTH `cancel` and `cancel_ctx` deadlines!),
/// streams only `(_row_addr, event_time_ms, _id)` into DuckDB `ORDER BY event_time_ms DESC, _id DESC
/// LIMIT page_limit OFFSET page_offset`, drops each wave's readers before opening the next wave,
/// prunes older waves once `page_offset + page_limit + 1` strictly newer rows are seen, and in
/// Pass 2 re-opens ONLY the `<= page_limit` winning segments to hydrate the final page!
#[allow(clippy::too_many_arguments)]
pub fn execute_duckdb_deep_page_raw_over_live(
    scan_filter: &FilterExpr,
    live_segments: &[Arc<LiveSegment>],
    rbac: &RbacScope,
    duckdb_cfg: DuckDbConfig,
    now_ms: i64,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
    class_uid_hint: Option<u32>,
    page_offset: usize,
    page_limit: usize,
    cancel_ctx: Option<&QueryCancelContext>,
    cancel: Option<&AgentLaneCancelToken>,
    lane: SearchLane,
    telemetry: Option<Arc<QueryTelemetry>>,
    open_failures: &mut LiveSegmentOpenFailures,
) -> Result<DuckDbPushdownResult, String> {
    let check_all_cancel = || -> Result<(), String> {
        if let Some(ctx) = cancel_ctx {
            ctx.check().map_err(|e| e.to_string())?;
        }
        check_cancel(cancel)
    };
    check_all_cancel()?;
    if page_offset > DEEP_PAGE_MAX_OFFSET || page_limit > DEEP_PAGE_MAX_OFFSET {
        return Err(format!(
            "page OFFSET {page_offset} / LIMIT {page_limit} exceeds the maximum of {DEEP_PAGE_MAX_OFFSET}"
        ));
    }
    if live_segments.len() > u32::MAX as usize {
        return Err(format!(
            "segment count {} exceeds Two-Pass _row_addr limit",
            live_segments.len()
        ));
    }
    if live_segments.is_empty() || page_limit == 0 {
        return Ok(DuckDbPushdownResult {
            columns: Vec::new(),
            rows: Vec::new(),
            rows_scanned: 0,
            executed_gear: EXECUTED_GEAR_GEAR2_DUCKDB.to_string(),
            generated_sql: String::new(),
            is_aggregated: false,
            truncated: false,
            bytes_truncated: false,
            cold_stats: ColdQueryStats::default(),
            late_materialized: true,
            duckdb_input_cols: 0,
            duckdb_streamed_bytes: 0,
            maxout_truncated_caps: Vec::new(),
        });
    }

    let compiled_filter =
        CiCompiledFilter::compile(scan_filter).map_err(|e| format!("filter compile error: {e}"))?;
    let stages = deep_page_raw_stages(page_limit);
    let scan_resistant = live_segments_scan_resistant(live_segments);

    // Order lazy handles newest-first (invalid-bound segments FIRST so early cutoff never skips
    // them), matching `gear1.rs` bounded sort-head wave order.
    let mut ordered_live: Vec<Arc<LiveSegment>> = live_segments.to_vec();
    ordered_live.sort_by(|a, b| {
        let ma = a.meta();
        let mb = b.meta();
        let a_valid = ma.row_count > 0 && ma.min_event_time_ms <= ma.max_event_time_ms;
        let b_valid = mb.row_count > 0 && mb.min_event_time_ms <= mb.max_event_time_ms;
        match (a_valid, b_valid) {
            (false, true) => std::cmp::Ordering::Less,
            (true, false) => std::cmp::Ordering::Greater,
            (false, false) => ma.segment_id.cmp(&mb.segment_id),
            (true, true) => mb
                .max_event_time_ms
                .cmp(&ma.max_event_time_ms)
                .then_with(|| ma.segment_id.cmp(&mb.segment_id)),
        }
    });
    let seg_id_to_global: HashMap<&str, usize> = ordered_live
        .iter()
        .enumerate()
        .map(|(i, s)| (s.meta().segment_id.as_str(), i))
        .collect();

    let pass1_col_specs = vec![
        ScanColSpec {
            name: ROW_ADDR_COL.to_string(),
            duckdb_name: ROW_ADDR_COL.to_string(),
            dtype: DataType::UInt64,
            nullable: false,
            is_array_leaf: false,
        },
        ScanColSpec {
            name: "event_time_ms".to_string(),
            duckdb_name: "event_time_ms".to_string(),
            dtype: DataType::Int64,
            nullable: false,
            is_array_leaf: false,
        },
        ScanColSpec {
            name: "_id".to_string(),
            duckdb_name: "_id".to_string(),
            dtype: DataType::Utf8,
            nullable: false,
            is_array_leaf: false,
        },
    ];
    let schema = Arc::new(Schema::new(
        pass1_col_specs
            .iter()
            .map(|s| Field::new(&s.name, s.dtype.clone(), s.nullable))
            .collect::<Vec<_>>(),
    ));
    let duckdb_input_cols = schema.fields().len();
    let input_cols: Vec<String> = schema.fields().iter().map(|f| f.name().clone()).collect();
    let input_types: HashMap<String, DataType> = schema
        .fields()
        .iter()
        .map(|f| (f.name().clone(), f.data_type().clone()))
        .collect();
    let array_leaf_cols: HashSet<String> = HashSet::new();

    check_all_cancel()?;
    let _duck_permit = acquire_duckdb_gate_with_cancel(lane, cancel, rbac.tenant_id.as_deref())?;
    check_all_cancel()?;

    let effective_byte_budget = nano_spool::query::gear2_duckdb::gear2_max_result_bytes();
    let probe_limit = page_limit.saturating_add(1);
    let mut pooled_exec = lane
        .duckdb_pool()
        .acquire_stream(duckdb_cfg)
        .map_err(|e| format!("failed acquiring pooled Gear-2 DuckDB executor: {e}"))?;
    pooled_exec
        .executor_mut()
        .set_result_limit(probe_limit);
    pooled_exec
        .executor_mut()
        .set_result_byte_cap(effective_byte_budget);
    let _ = pooled_exec.executor().take_result_bytes_capped();
    let _interrupt_scope = PooledInterruptScope::register(cancel, &pooled_exec)?;
    struct DeepPageDeadlineGuard {
        done: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
        handle: Option<std::thread::JoinHandle<()>>,
    }
    impl Drop for DeepPageDeadlineGuard {
        fn drop(&mut self) {
            let (lock, cvar) = &*self.done;
            {
                let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
                *g = true;
                cvar.notify_all();
            }
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }
    let _ctx_deadline_guard = cancel_ctx.and_then(|ctx| {
        let deadline = ctx.deadline()?;
        let done = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let done_bg = Arc::clone(&done);
        let ctx_bg = ctx.clone();
        let ih_bg = pooled_exec.executor().interrupt_handle();
        let dirty_bg = pooled_exec.dirty_flag();
        let handle = std::thread::Builder::new()
            .name("ocsf-deep-page-deadline".to_string())
            .spawn(move || {
                let (lock, cvar) = &*done_bg;
                let mut finished = lock.lock().unwrap_or_else(|e| e.into_inner());
                while !*finished {
                    let rem = deadline.saturating_duration_since(std::time::Instant::now());
                    if rem.is_zero() {
                        dirty_bg.store(true, Ordering::Release);
                        ctx_bg.trigger_timeout();
                        ih_bg.interrupt();
                        break;
                    }
                    let (g, _) = cvar
                        .wait_timeout(finished, rem)
                        .unwrap_or_else(|e| e.into_inner());
                    finished = g;
                }
            })
            .ok()?;
        Some(DeepPageDeadlineGuard {
            done,
            handle: Some(handle),
        })
    });
    let executor = pooled_exec.executor();

    let (tx, rx) =
        std::sync::mpsc::sync_channel::<anyhow::Result<RecordBatch>>(HOT_STRIPE_CHANNEL_CAP);
    let mut compiled_meta: Option<(Vec<String>, HashSet<String>, HashMap<String, String>, bool)> =
        None;
    let stop_flag = AtomicBool::new(false);
    let telemetry_ref = telemetry.as_ref();
    let ordered_ref = &ordered_live;
    let seg_id_map_ref = &seg_id_to_global;
    let pass1_specs_ref = &pass1_col_specs;

    let (query_res, prod_res) = std::thread::scope(|scope_handle| {
        let stop_flag_ref = &stop_flag;
        let producer = scope_handle.spawn(
            move || -> Result<(usize, u64, LiveSegmentOpenFailures), String> {
                let mut local_scanned = 0usize;
                let mut streamed_bytes = 0u64;
                let mut prod_failures = LiveSegmentOpenFailures::default();

                let filter_arrays = compiled_filter.referenced_array_paths();
                let filter_scalars = compiled_filter.referenced_scalar_fields();
                let topk_prune_k = page_offset.saturating_add(probe_limit);
                let can_topk_time_prune = topk_prune_k > 0 && topk_prune_k < i64::MAX as usize;
                let mut topk_ts_counts: BTreeMap<i64, usize> = BTreeMap::new();
                let mut topk_ts_total: usize = 0;

                let stripe_wave_size = hot_stripe_wave_size_for(
                    nano_spool::sizing::effective_container_memory_mib(),
                    pass1_specs_ref.len(),
                    can_topk_time_prune,
                );
                let seg_batch_size = DEFAULT_LIVE_SEGMENT_BATCH_SIZE.max(1);

                'seg_waves: for (chunk_idx, seg_chunk) in
                    ordered_ref.chunks(seg_batch_size).enumerate()
                {
                    if stop_flag_ref.load(Ordering::Relaxed) {
                        break 'seg_waves;
                    }
                    if let Some(ctx) = cancel_ctx {
                        if let Err(e) = ctx.check() {
                            stop_flag_ref.store(true, Ordering::Relaxed);
                            let _ = tx.send(Err(anyhow::anyhow!("{e}")));
                            return Err(e.to_string());
                        }
                    }
                    if let Err(e) = check_cancel(cancel) {
                        stop_flag_ref.store(true, Ordering::Relaxed);
                        let _ = tx.send(Err(anyhow::anyhow!("{e}")));
                        return Err(e);
                    }

                    let chunk_base = chunk_idx * seg_batch_size;
                    let mut filtered_chunk: Vec<Arc<LiveSegment>> =
                        Vec::with_capacity(seg_chunk.len());
                    let mut filtered_gidxs: Vec<usize> = Vec::with_capacity(seg_chunk.len());
                    let cutoff_opt = if can_topk_time_prune && topk_ts_total >= topk_prune_k {
                        topk_ts_counts.first_key_value().map(|(&c, _)| c)
                    } else {
                        None
                    };
                    for (off, s) in seg_chunk.iter().enumerate() {
                        let m = s.meta();
                        let valid = m.row_count > 0 && m.min_event_time_ms <= m.max_event_time_ms;
                        let keep = match cutoff_opt {
                            Some(cutoff) => !valid || m.max_event_time_ms >= cutoff,
                            None => true,
                        };
                        if keep {
                            filtered_chunk.push(Arc::clone(s));
                            filtered_gidxs.push(chunk_base + off);
                        }
                    }
                    if filtered_chunk.is_empty() {
                        // Ordered newest-first: every subsequent wave is strictly older too.
                        break 'seg_waves;
                    }

                    let opened = open_live_segment_batch_with_cancel(
                        &filtered_chunk,
                        scan_resistant,
                        cancel_ctx,
                        Some(stop_flag_ref),
                    );
                    if let Some(ctx) = cancel_ctx {
                        if let Err(e) = ctx.check() {
                            stop_flag_ref.store(true, Ordering::Relaxed);
                            let _ = tx.send(Err(anyhow::anyhow!("{e}")));
                            return Err(e.to_string());
                        }
                    }
                    if let Err(e) = check_cancel(cancel) {
                        stop_flag_ref.store(true, Ordering::Relaxed);
                        let _ = tx.send(Err(anyhow::anyhow!("{e}")));
                        return Err(e);
                    }
                    prod_failures.record(&opened);
                    if opened.readers.is_empty() {
                        continue;
                    }

                    let mut local_to_global: Vec<usize> = Vec::with_capacity(opened.readers.len());
                    let mut cursor = 0usize;
                    for reader in &opened.readers {
                        let stripes = &reader.footer().stripes;
                        if stripes.len() > u16::MAX as usize
                            || stripes
                                .iter()
                                .any(|s| s.stripe_idx > u16::MAX as u32 || s.row_count > u16::MAX as u32)
                        {
                            let msg = format!(
                                "segment {} exceeds Two-Pass _row_addr stripe/row bounds",
                                reader.meta().segment_id
                            );
                            stop_flag_ref.store(true, Ordering::Relaxed);
                            let _ = tx.send(Err(anyhow::anyhow!("{msg}")));
                            return Err(msg);
                        }
                        let rid = &reader.meta().segment_id;
                        let mut found = None;
                        while cursor < filtered_gidxs.len() {
                            let gidx = filtered_gidxs[cursor];
                            cursor += 1;
                            if ordered_ref[gidx].meta().segment_id == *rid {
                                found = Some(gidx);
                                break;
                            }
                        }
                        let Some(gidx) = found
                            .or_else(|| seg_id_map_ref.get(rid.as_str()).copied())
                        else {
                            let msg = format!(
                                "deep-page segment reader {rid} missing from catalog wave mapping"
                            );
                            stop_flag_ref.store(true, Ordering::Relaxed);
                            let _ = tx.send(Err(anyhow::anyhow!("{msg}")));
                            return Err(msg);
                        };
                        local_to_global.push(gidx);
                    }

                    let tasks = collect_hot_stripe_tasks(
                        &opened.readers,
                        rbac,
                        start_ms,
                        end_ms,
                        can_topk_time_prune,
                    );
                    if let Some(t) = telemetry_ref {
                        t.add_stripes_total(tasks.len() as u64);
                    }

                    for wave in tasks.chunks(stripe_wave_size) {
                        if stop_flag_ref.load(Ordering::Relaxed) {
                            break 'seg_waves;
                        }
                        if let Some(ctx) = cancel_ctx {
                            if let Err(e) = ctx.check() {
                                stop_flag_ref.store(true, Ordering::Relaxed);
                                let _ = tx.send(Err(anyhow::anyhow!("{e}")));
                                return Err(e.to_string());
                            }
                        }
                        if let Err(e) = check_cancel(cancel) {
                            stop_flag_ref.store(true, Ordering::Relaxed);
                            let _ = tx.send(Err(anyhow::anyhow!("{e}")));
                            return Err(e);
                        }

                        let active_wave: &[HotStripeTask] =
                            if can_topk_time_prune && topk_ts_total >= topk_prune_k {
                                if let Some((&cutoff, _)) = topk_ts_counts.first_key_value() {
                                    if wave[0].max_event_time_ms < cutoff {
                                        break;
                                    }
                                    let keep_n = wave
                                        .iter()
                                        .take_while(|t| t.max_event_time_ms >= cutoff)
                                        .count();
                                    &wave[..keep_n]
                                } else {
                                    wave
                                }
                            } else {
                                wave
                            };
                        if active_wave.is_empty() {
                            break;
                        }

                        let readers_ref = &opened.readers;
                        let l2g_ref = &local_to_global;
                        let outcomes = query_cpu_pool_par_map(active_wave, |task| {
                            decode_hot_stripe_task_with_row_addr_seg(
                                task,
                                readers_ref,
                                scan_filter,
                                &compiled_filter,
                                &filter_arrays,
                                &filter_scalars,
                                pass1_specs_ref,
                                false,
                                Some(l2g_ref[task.seg_idx]),
                                cancel,
                                stop_flag_ref,
                                telemetry_ref,
                            )
                        });

                        for outcome in outcomes {
                            if let Some(ctx) = cancel_ctx {
                                if let Err(e) = ctx.check() {
                                    stop_flag_ref.store(true, Ordering::Relaxed);
                                    let _ = tx.send(Err(anyhow::anyhow!("{e}")));
                                    return Err(e.to_string());
                                }
                            }
                            if let Err(e) = check_cancel(cancel) {
                                stop_flag_ref.store(true, Ordering::Relaxed);
                                let _ = tx.send(Err(anyhow::anyhow!("{e}")));
                                return Err(e);
                            }
                            match outcome {
                                Ok(HotStripeDecodeOutcome::Cancelled) => break 'seg_waves,
                                Ok(HotStripeDecodeOutcome::Pruned) => {}
                                Ok(HotStripeDecodeOutcome::Empty { rows_scanned: n }) => {
                                    local_scanned = local_scanned.saturating_add(n);
                                }
                                Ok(HotStripeDecodeOutcome::Batch {
                                    batch,
                                    rows_scanned: n,
                                    hit_count,
                                    min_event_time_ms,
                                }) => {
                                    local_scanned = local_scanned.saturating_add(n);
                                    if batch.num_rows() > 0 {
                                        streamed_bytes = streamed_bytes
                                            .saturating_add(batch.get_array_memory_size() as u64);
                                        if tx.send(Ok(batch)).is_err() {
                                            stop_flag_ref.store(true, Ordering::Relaxed);
                                            break 'seg_waves;
                                        }
                                    }
                                    if can_topk_time_prune && hit_count > 0 {
                                        *topk_ts_counts.entry(min_event_time_ms).or_insert(0) +=
                                            hit_count;
                                        topk_ts_total = topk_ts_total.saturating_add(hit_count);
                                        while topk_ts_total > topk_prune_k {
                                            let Some(mut first) = topk_ts_counts.first_entry()
                                            else {
                                                break;
                                            };
                                            let excess = topk_ts_total - topk_prune_k;
                                            if *first.get() <= excess {
                                                topk_ts_total -= *first.get();
                                                first.remove();
                                            } else {
                                                *first.get_mut() -= excess;
                                                topk_ts_total -= excess;
                                            }
                                        }
                                    }
                                }
                                Err(e) => {
                                    stop_flag_ref.store(true, Ordering::Relaxed);
                                    let _ = tx.send(Err(anyhow::anyhow!("{e}")));
                                    return Err(e);
                                }
                            }
                        }
                    }
                    drop(opened);
                }

                Ok((local_scanned, streamed_bytes, prod_failures))
            },
        );

        let stream_cancel = cancel_ctx
            .map(|c| Arc::clone(c.cancel_flag()))
            .or_else(|| cancel.map(AgentLaneCancelToken::cancel_flag_arc));
        let qres = executor.query_sql_over_stream_limited_with_cancel(
            Arc::clone(&schema),
            rx,
            |base_rel| {
                let c = compile_duckdb_pipeline_paged(
                    base_rel,
                    &input_cols,
                    &input_types,
                    &array_leaf_cols,
                    &stages,
                    now_ms,
                    start_ms,
                    end_ms,
                    class_uid_hint,
                    Some(probe_limit),
                    true,
                    page_offset,
                )
                .map_err(|e| anyhow::anyhow!("{e}"))?;
                compiled_meta = Some((
                    c.output_cols,
                    c.output_array_leaf_cols,
                    c.output_duckdb_to_logical,
                    c.is_aggregated,
                ));
                Ok(c.sql)
            },
            probe_limit,
            stream_cancel,
        );

        stop_flag_ref.store(true, Ordering::Relaxed);
        let pres = producer
            .join()
            .unwrap_or_else(|_| Err("Gear-2 deep-page Arrow stream producer panicked".to_string()));
        (qres, pres)
    });

    let mut rows_scanned = 0usize;
    let mut duckdb_streamed_bytes = 0u64;
    match prod_res {
        Ok((p_scanned, p_bytes, prod_failures)) => {
            rows_scanned = p_scanned;
            duckdb_streamed_bytes = p_bytes;
            open_failures.merge(&prod_failures);
        }
        Err(prod_err) => {
            pooled_exec.mark_dirty();
            if query_res.is_ok() {
                return Err(prod_err);
            }
        }
    }

    let (batches, executed_sql) = match query_res {
        Ok(pair) => pair,
        Err(e) => {
            pooled_exec.mark_dirty();
            if let Some(ctx) = cancel_ctx {
                if let Err(ce) = ctx.check() {
                    return Err(ce.to_string());
                }
            }
            return Err(if cancel.is_some_and(AgentLaneCancelToken::is_cancelled) {
                "Query cancelled or timed out".to_string()
            } else {
                format!("Gear-2 DuckDB SQL execution error: {e}")
            });
        }
    };
    if let Err(e) = check_all_cancel() {
        pooled_exec.mark_dirty();
        return Err(e);
    }

    drop(_ctx_deadline_guard);
    drop(_interrupt_scope);
    let result_bytes_capped = executor.take_result_bytes_capped();
    if rows_scanned >= nano_spool::query::DUCKDB_DROP_AFTER_SCAN_ROWS {
        pooled_exec.mark_dirty();
    }
    drop(pooled_exec);
    drop(_duck_permit);

    let (_compiled_output_cols, output_array_leaf_cols, output_duckdb_to_logical, is_aggregated) =
        compiled_meta.unwrap_or_else(|| (Vec::new(), HashSet::new(), HashMap::new(), false));

    // Pass 2: collect ONLY the unique winning global segment indices from `<= page_limit` rows,
    // re-open ONLY those winning handles in bounded parallel chunks, remap `_row_addr`, and
    // hydrate the final page!
    let mut win_global_indices: BTreeSet<usize> = BTreeSet::new();
    let mut seen_rows = 0usize;
    for batch in &batches {
        if seen_rows >= page_limit {
            break;
        }
        let b_schema = batch.schema();
        let addr_idx = b_schema
            .fields()
            .iter()
            .position(|f| f.name() == ROW_ADDR_COL)
            .ok_or_else(|| "Two-Pass deep-page missing `_row_addr` column".to_string())?;
        let addr_arr = batch
            .column(addr_idx)
            .as_any()
            .downcast_ref::<UInt64Array>()
            .ok_or_else(|| "Two-Pass `_row_addr` column has non-UInt64 Arrow type".to_string())?;
        let take = batch.num_rows().min(page_limit - seen_rows);
        for r in 0..take {
            if !addr_arr.is_null(r) {
                let (gidx, _, _) = decode_row_addr(addr_arr.value(r));
                if gidx < ordered_live.len() {
                    win_global_indices.insert(gidx);
                }
            }
        }
        seen_rows += take;
    }

    let winning_handles: Vec<(usize, Arc<LiveSegment>)> = win_global_indices
        .into_iter()
        .map(|gidx| (gidx, Arc::clone(&ordered_live[gidx])))
        .collect();
    let mut winning_readers: Vec<Arc<SegmentReader>> = Vec::with_capacity(winning_handles.len());
    let mut global_to_compact: HashMap<usize, usize> = HashMap::with_capacity(winning_handles.len());
    let p2_batch_size = DEFAULT_LIVE_SEGMENT_BATCH_SIZE.max(1);
    for chunk in winning_handles.chunks(p2_batch_size) {
        check_all_cancel()?;
        let segs_only: Vec<Arc<LiveSegment>> = chunk.iter().map(|(_, s)| Arc::clone(s)).collect();
        let reopened = open_live_segment_batch_with_cancel(&segs_only, scan_resistant, cancel_ctx, None);
        check_all_cancel()?;
        open_failures.record(&reopened);
        let mut cursor = 0usize;
        for reader in reopened.readers {
            let rid = &reader.meta().segment_id;
            let mut found = None;
            while cursor < chunk.len() {
                let (gidx, ref h) = chunk[cursor];
                cursor += 1;
                if h.meta().segment_id == *rid {
                    found = Some(gidx);
                    break;
                }
            }
            let gidx = found.or_else(|| seg_id_to_global.get(rid.as_str()).copied());
            if let Some(g) = gidx {
                let cidx = winning_readers.len();
                winning_readers.push(reader);
                global_to_compact.insert(g, cidx);
            }
        }
    }

    let remapped_batches: Vec<RecordBatch> = batches
        .into_iter()
        .filter_map(|batch| {
            let b_schema = batch.schema();
            let addr_idx = b_schema
                .fields()
                .iter()
                .position(|f| f.name() == ROW_ADDR_COL)?;
            let addr_arr = batch
                .column(addr_idx)
                .as_any()
                .downcast_ref::<UInt64Array>()?;
            let mut keep_indices: Vec<u32> = Vec::with_capacity(batch.num_rows());
            let mut new_addrs: Vec<u64> = Vec::with_capacity(batch.num_rows());
            for r in 0..batch.num_rows() {
                if addr_arr.is_null(r) {
                    continue;
                }
                let (gidx, stripe_idx, row_idx) = decode_row_addr(addr_arr.value(r));
                if let Some(&cidx) = global_to_compact.get(&gidx) {
                    keep_indices.push(r as u32);
                    new_addrs.push(encode_row_addr(cidx, stripe_idx, row_idx));
                }
            }
            if keep_indices.is_empty() {
                return None;
            }
            let take_idx = UInt32Array::from(keep_indices);
            let mut cols: Vec<ArrayRef> = Vec::with_capacity(batch.num_columns());
            for (ci, col) in batch.columns().iter().enumerate() {
                if ci == addr_idx {
                    cols.push(Arc::new(UInt64Array::from(new_addrs.clone())));
                } else if let Ok(taken) = nano_spool::arrow::compute::take(col.as_ref(), &take_idx, None) {
                    cols.push(taken);
                } else {
                    return None;
                }
            }
            RecordBatch::try_new(b_schema, cols).ok()
        })
        .collect();

    let (mut required_cols, select_all_fields, _) =
        collect_required_columns_for_duckdb(scan_filter, &stages, class_uid_hint, true);
    let mut max_single_seg_cols = 0usize;
    if select_all_fields {
        let mut seg_visible_cols: HashSet<&str> = HashSet::new();
        for seg in &winning_readers {
            seg_visible_cols.clear();
            let masked_visible_cols =
                nano_spool::query::gear1::visible_columns_for_scope(seg, rbac);
            for c in seg.scalar_columns() {
                if !is_internal_envelope_disk_col(c)
                    && masked_visible_cols
                        .as_ref()
                        .is_none_or(|vis| vis.contains(c.as_str()))
                {
                    required_cols.insert(c.clone());
                    seg_visible_cols.insert(c.as_str());
                }
            }
            for arr_path in seg.array_paths() {
                if !arr_path.is_empty()
                    && masked_visible_cols
                        .as_ref()
                        .is_none_or(|vis| vis.contains(arr_path.as_str()))
                {
                    required_cols.insert(arr_path.clone());
                    seg_visible_cols.insert(arr_path.as_str());
                }
            }
            max_single_seg_cols = max_single_seg_cols.max(seg_visible_cols.len());
        }
    }
    if required_cols.is_empty() {
        required_cols.insert("event_time_ms".to_string());
    }
    let allow_multiclass_deep_page_two_pass = page_offset > 0
        && max_single_seg_cols
            <= nano_spool::query::gear2_duckdb::MAX_CROSS_TENANT_SELECT_ALL_COLS
        && required_cols.len() <= MAX_TWO_PASS_DEEP_PAGE_UNION_COLS;
    if !allow_multiclass_deep_page_two_pass {
        nano_spool::query::gear2_duckdb::check_cross_tenant_select_all_width(
            select_all_fields,
            rbac.tenant_id.is_none(),
            required_cols.len(),
        )?;
    }

    let wide_logical_cols: Vec<String> = required_cols.into_iter().collect();
    let wide_col_specs = infer_column_specs(&winning_readers, &wide_logical_cols, None);
    let (wide_final_cols, dropped_orig_cols) =
        compute_wide_output_columns_and_drops(&wide_logical_cols, &stages, class_uid_hint);
    let (hydrated_rows, is_trunc, budget_hit) = hydrate_winning_rows_from_segments(
        &remapped_batches,
        page_limit,
        &winning_readers,
        &wide_col_specs,
        &wide_final_cols,
        &dropped_orig_cols,
        &output_array_leaf_cols,
        &output_duckdb_to_logical,
        effective_byte_budget,
        cancel,
    )?;
    check_all_cancel()?;
    let any_byte_stop = result_bytes_capped || budget_hit;
    if any_byte_stop && hydrated_rows.is_empty() {
        return Err(format!(
            "Result byte limit exceeded: matching row exceeds max_result_bytes ({effective_byte_budget} bytes); \
             project fewer columns with `| table` or narrow the query"
        ));
    }

    Ok(DuckDbPushdownResult {
        columns: wide_final_cols,
        rows: hydrated_rows,
        rows_scanned,
        executed_gear: EXECUTED_GEAR_GEAR2_DUCKDB.to_string(),
        generated_sql: executed_sql,
        is_aggregated,
        truncated: is_trunc || any_byte_stop,
        bytes_truncated: any_byte_stop,
        cold_stats: ColdQueryStats::default(),
        late_materialized: true,
        duckdb_input_cols,
        duckdb_streamed_bytes,
        maxout_truncated_caps: Vec::new(),
    })
}

/// Deep-pagination raw listing (`>>` last page on >1M-row tables, 2026-12-05): executes
/// `ORDER BY event_time_ms DESC, _id DESC LIMIT page_limit OFFSET page_offset` INSIDE DuckDB over
/// the hot segments, hydrating only the `page_limit` winning rows (late materialization), instead
/// of a Gear-1 Top-K of `offset + limit` rows capped at `DEFAULT_RESULT_LIMIT` (which returned
/// zero rows past 1M and materialized every preceding row as JSON).
#[allow(clippy::too_many_arguments)]
pub fn execute_duckdb_deep_page_raw(
    scan_filter: &FilterExpr,
    segments: &[Arc<SegmentReader>],
    rbac: &RbacScope,
    scope: &ScopeSet,
    duckdb_cfg: DuckDbConfig,
    now_ms: i64,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
    class_uid_hint: Option<u32>,
    page_offset: usize,
    page_limit: usize,
    cancel: Option<&AgentLaneCancelToken>,
    lane: SearchLane,
    telemetry: Option<Arc<QueryTelemetry>>,
) -> Result<DuckDbPushdownResult, String> {
    execute_duckdb_deep_page_raw_federated(
        scan_filter,
        segments,
        &[],
        None,
        None,
        rbac,
        scope,
        duckdb_cfg,
        now_ms,
        start_ms,
        end_ms,
        class_uid_hint,
        page_offset,
        page_limit,
        cancel,
        lane,
        telemetry,
    )
}

/// [`execute_duckdb_deep_page_raw`] over hot segments PLUS overlapping cold Parquet segments
/// (P1-3, 2026-12-05): the federated raw listing streams both tiers into one DuckDB `_scan` and
/// applies the exact `LIMIT page OFFSET n`, instead of a single-pass Top-K of `offset + limit`
/// rows that materialized every preceding row as JSON.
///
/// `page_offset` must fit DuckDB's signed 64-bit `OFFSET` (callers short-circuit an offset past
/// the match count before reaching here).
#[allow(clippy::too_many_arguments)]
pub fn execute_duckdb_deep_page_raw_federated(
    scan_filter: &FilterExpr,
    segments: &[Arc<SegmentReader>],
    cold_segments: &[ColdSegmentRef],
    cold_store: Option<&Arc<dyn ObjectStore>>,
    cold_cache_dir: Option<&Path>,
    rbac: &RbacScope,
    scope: &ScopeSet,
    duckdb_cfg: DuckDbConfig,
    now_ms: i64,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
    class_uid_hint: Option<u32>,
    page_offset: usize,
    page_limit: usize,
    cancel: Option<&AgentLaneCancelToken>,
    lane: SearchLane,
    telemetry: Option<Arc<QueryTelemetry>>,
) -> Result<DuckDbPushdownResult, String> {
    if page_offset > DEEP_PAGE_MAX_OFFSET || page_limit > DEEP_PAGE_MAX_OFFSET {
        return Err(format!(
            "page OFFSET {page_offset} / LIMIT {page_limit} exceeds the maximum of {DEEP_PAGE_MAX_OFFSET}"
        ));
    }
    let stages = deep_page_raw_stages(page_limit);
    execute_duckdb_pushdown_inner_paged(
        scan_filter,
        &stages,
        segments,
        cold_segments,
        cold_store,
        cold_cache_dir,
        rbac,
        scope,
        duckdb_cfg,
        now_ms,
        start_ms,
        end_ms,
        class_uid_hint,
        true,
        false,
        page_limit,
        cancel,
        lane,
        telemetry,
        LateMatMode::Auto,
        page_offset,
        None,
    )
}

/// Largest `OFFSET` / `LIMIT` DuckDB accepts (a signed 64-bit `BIGINT`).
pub(crate) const DEEP_PAGE_MAX_OFFSET: usize = i64::MAX as usize;

/// `sort -event_time_ms, -_id | head limit`; with `page_offset` the compiler turns the fused stage
/// into `ORDER BY "event_time_ms" DESC NULLS LAST, "_id" DESC NULLS LAST LIMIT limit OFFSET offset`.
///
/// P1-3: `_id` (the spool-minted UUIDv8, a non-null `Utf8` scan column on every hot and cold row)
/// is the deterministic secondary key. Without it DuckDB's Top-N breaks `event_time_ms` ties in
/// arbitrary (thread-dependent) order, so adjacent pages over equal-millisecond events could
/// repeat some rows and skip others.
fn deep_page_raw_stages(page_limit: usize) -> Vec<Command> {
    vec![
        Command::Sort {
            fields: vec![
                nanosiem_core::query::SortField {
                    field: "event_time_ms".to_string(),
                    descending: true,
                },
                nanosiem_core::query::SortField {
                    field: "_id".to_string(),
                    descending: true,
                },
            ],
            limit: None,
        },
        Command::Head { count: page_limit },
    ]
}

#[allow(clippy::too_many_arguments)]
fn execute_duckdb_pushdown_inner(
    scan_filter: &FilterExpr,
    stages: &[Command],
    segments: &[Arc<SegmentReader>],
    cold_segments: &[ColdSegmentRef],
    cold_store: Option<&Arc<dyn ObjectStore>>,
    cold_cache_dir: Option<&Path>,
    rbac: &RbacScope,
    scope: &ScopeSet,
    duckdb_cfg: DuckDbConfig,
    now_ms: i64,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
    class_uid_hint: Option<u32>,
    is_raw_output: bool,
    is_timechart: bool,
    result_limit: usize,
    cancel: Option<&AgentLaneCancelToken>,
    lane: SearchLane,
    telemetry: Option<Arc<QueryTelemetry>>,
    late_mat_mode: LateMatMode,
) -> Result<DuckDbPushdownResult, String> {
    execute_duckdb_pushdown_inner_paged(
        scan_filter,
        stages,
        segments,
        cold_segments,
        cold_store,
        cold_cache_dir,
        rbac,
        scope,
        duckdb_cfg,
        now_ms,
        start_ms,
        end_ms,
        class_uid_hint,
        is_raw_output,
        is_timechart,
        result_limit,
        cancel,
        lane,
        telemetry,
        late_mat_mode,
        0,
        None,
    )
}

/// [`execute_duckdb_pushdown_inner`] with an exact page `OFFSET` applied inside DuckDB's
/// trailing `ORDER BY ... LIMIT n` (deep pagination P0, 2026-12-05). `page_offset == 0` is the
/// legacy behavior. With late materialization only the page's winning rows are hydrated, so a
/// `>>` jump to row 1,500,000 never materializes the preceding rows as JSON.
#[allow(clippy::too_many_arguments)]
fn execute_duckdb_pushdown_inner_paged(
    scan_filter: &FilterExpr,
    stages: &[Command],
    segments: &[Arc<SegmentReader>],
    cold_segments: &[ColdSegmentRef],
    cold_store: Option<&Arc<dyn ObjectStore>>,
    cold_cache_dir: Option<&Path>,
    rbac: &RbacScope,
    scope: &ScopeSet,
    duckdb_cfg: DuckDbConfig,
    now_ms: i64,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
    class_uid_hint: Option<u32>,
    is_raw_output: bool,
    is_timechart: bool,
    result_limit: usize,
    cancel: Option<&AgentLaneCancelToken>,
    lane: SearchLane,
    telemetry: Option<Arc<QueryTelemetry>>,
    late_mat_mode: LateMatMode,
    page_offset: usize,
    result_byte_cap_override: Option<usize>,
) -> Result<DuckDbPushdownResult, String> {
    check_cancel(cancel)?;
    // Defense-in-depth (P0-2): fail fast if a native `.seg` cold segment was routed into
    // DuckDB Parquet pushdown instead of the Gear-1 SegmentReader hot/cold path.
    if let Some(seg_ref) = cold_segments.iter().find(|c| c.is_native_seg()) {
        return Err(format!(
            "native .seg cold segment {:?} ({}) cannot be read by DuckDB Parquet pushdown; \
             route native cold .seg segments through Gear-1 SegmentReader instead",
            seg_ref.segment_id, seg_ref.object_key
        ));
    }
    let compiled_filter =
        CiCompiledFilter::compile(scan_filter).map_err(|e| format!("filter compile error: {e}"))?;
    let (mut required_cols, select_all_fields, needs_all_text) =
        collect_required_columns_for_duckdb(scan_filter, stages, class_uid_hint, is_raw_output);

    let mut max_single_seg_cols = 0usize;
    if select_all_fields {
        let mut seg_visible_cols: HashSet<&str> = HashSet::new();
        for seg in segments {
            seg_visible_cols.clear();
            let masked_visible_cols =
                nano_spool::query::gear1::visible_columns_for_scope(seg, rbac);
            for c in seg.scalar_columns() {
                if !is_internal_envelope_disk_col(c)
                    && masked_visible_cols
                        .as_ref()
                        .is_none_or(|vis| vis.contains(c.as_str()))
                {
                    required_cols.insert(c.clone());
                    seg_visible_cols.insert(c.as_str());
                }
            }
            for arr_path in seg.array_paths() {
                if !arr_path.is_empty()
                    && masked_visible_cols
                        .as_ref()
                        .is_none_or(|vis| vis.contains(arr_path.as_str()))
                {
                    required_cols.insert(arr_path.clone());
                    seg_visible_cols.insert(arr_path.as_str());
                }
            }
            max_single_seg_cols = max_single_seg_cols.max(seg_visible_cols.len());
        }
    }
    if required_cols.is_empty() {
        required_cols.insert("event_time_ms".to_string());
    }

    // ------------------------------------------------------------------------
    // Step 1 (NEW-P1-5 + NEW-P1-7 + W10-P1-9): Partition overlapping cold Parquet
    // segments and run a lightweight schema probe (`Head(1)` / `Head(64)`) BEFORE
    // streaming cold segments slice-by-slice directly into DuckDB `_scan` (ZERO
    // 1,000,000-row pre-truncation, ZERO >1M raw-event RAM buffer, ZERO gate deadlock!).
    // ------------------------------------------------------------------------
    let mut rows_scanned = 0usize;
    let mut cold_stats = ColdQueryStats::default();
    let mut normal_cold_to_stream: Vec<ColdSegmentRef> = Vec::new();
    let mut cold_types: HashMap<String, DataType> = HashMap::new();
    let mut restricted_2004_buf: Vec<(Value, String, i64, u32, String)> = Vec::new();

    if !cold_segments.is_empty() {
        let (surviving_cold, pruned_stats) =
            prune_cold_segments(cold_segments, class_uid_hint, (start_ms, end_ms), rbac);
        cold_stats = pruned_stats;
        if !surviving_cold.is_empty() {
            if let (Some(cstore), Some(cdir)) = (cold_store, cold_cache_dir) {
                let mut normal_cold: Vec<ColdSegmentRef> = Vec::new();
                let mut restricted_2004_cold: Vec<ColdSegmentRef> = Vec::new();
                for cref in surviving_cold {
                    if cref.class_uid == 2004 {
                        if scope.signals_denied()
                            && !cref.source_type_names.is_empty()
                            && cref.source_type_names.values().all(|n| {
                                is_detection_finding_source_name(&n.trim().to_ascii_lowercase())
                            })
                        {
                            continue;
                        }
                        if scope.signals_denied() || scope.is_restricted() {
                            restricted_2004_cold.push(cref.clone());
                            continue;
                        }
                    }
                    normal_cold.push(cref.clone());
                }

                if !normal_cold.is_empty() {
                    let (probed_types, extra_cols) = probe_cold_parquet_schema(
                        scan_filter,
                        &normal_cold,
                        cstore,
                        cdir,
                        rbac,
                        &duckdb_cfg,
                        lane,
                        start_ms,
                        end_ms,
                        class_uid_hint,
                        select_all_fields,
                        needs_all_text,
                        &required_cols,
                        cancel,
                    )?;
                    cold_types = probed_types;
                    if select_all_fields {
                        required_cols.extend(extra_cols);
                    }
                    normal_cold_to_stream = normal_cold;
                }

                if !restricted_2004_cold.is_empty() {
                    restricted_2004_buf = collect_restricted_2004_cold_rows(
                        &restricted_2004_cold,
                        cstore,
                        cdir,
                        &compiled_filter,
                        scan_filter,
                        rbac,
                        scope,
                        start_ms,
                        end_ms,
                        select_all_fields,
                        &mut required_cols,
                        &mut cold_stats,
                        &mut rows_scanned,
                        cancel,
                    )?;
                }
            }
        }
    }

    // ------------------------------------------------------------------------
    // Step 2 (NAN-6092 P1 #6): Two-Pass `_row_addr` Late Materialization plan.
    // On wide `select_all_fields` row-preserving pipelines (`eventstats`, `eval | where`,
    // `sort`, `dedup`, `tail`, `bin`), NEVER push 227 wide columns through Arrow FFI!
    // Pass 1 streams ONLY `_row_addr` + narrow referenced cols -> DuckDB returns
    // `(_row_addr, <derived_cols>)` for the `<= probe_limit` winners -> Pass 2 point-reads
    // full wide OCSF fields ONLY for those winning `(seg_idx, stripe_idx, row_idx)` rows!
    // ------------------------------------------------------------------------
    let has_cold_rows = !normal_cold_to_stream.is_empty() || !restricted_2004_buf.is_empty();
    let (narrow_late_mat_cols, stage_needs_all_text) = if select_all_fields && !has_cold_rows {
        collect_narrow_late_mat_columns(scan_filter, stages, class_uid_hint, &required_cols)
    } else {
        (BTreeSet::new(), needs_all_text)
    };
    let use_two_pass = is_late_materialization_eligible(
        late_mat_mode,
        select_all_fields,
        is_raw_output,
        stages,
        segments,
        has_cold_rows,
        &required_cols,
        &narrow_late_mat_cols,
        result_limit,
    );

    // R2 A-5: the same cross-tenant width limit as the engine's federated plan.
    // Multi-class deep raw pagination (`page_offset > 0`) under Two-Pass `_row_addr` late
    // materialization is exempt when every individual segment stays within the single-segment
    // visible-column bound AND the cross-segment union stays within `MAX_TWO_PASS_DEEP_PAGE_UNION_COLS`:
    // Pass 1 streams only the narrow ordering/addressing columns (`_row_addr`, `event_time_ms`,
    // `_id`, plus its OCSF alias `metadata.uid`) into DuckDB, and Pass 2 hydrates at most
    // `result_limit` winning rows using only each winning stripe's present columns under
    // `gear2_max_result_bytes()`, so no wide 512+ column union ever enters DuckDB or Arrow.
    let allow_multiclass_deep_page_two_pass = page_offset > 0
        && use_two_pass
        && max_single_seg_cols
            <= nano_spool::query::gear2_duckdb::MAX_CROSS_TENANT_SELECT_ALL_COLS
        && required_cols.len() <= MAX_TWO_PASS_DEEP_PAGE_UNION_COLS;
    if !allow_multiclass_deep_page_two_pass {
        nano_spool::query::gear2_duckdb::check_cross_tenant_select_all_width(
            select_all_fields,
            rbac.tenant_id.is_none(),
            required_cols.len(),
        )?;
    }
    let cold_needed_cols: BTreeSet<String> = required_cols.clone();
    let wide_logical_cols: Vec<String> = required_cols.into_iter().collect();
    let wide_col_specs = infer_column_specs(
        segments,
        &wide_logical_cols,
        (!cold_types.is_empty()).then_some(&cold_types),
    );

    let (mut pass1_col_specs, pass1_needs_all_text) = if use_two_pass {
        let mut p1_cols: Vec<String> = Vec::with_capacity(narrow_late_mat_cols.len() + 1);
        p1_cols.push(ROW_ADDR_COL.to_string());
        p1_cols.extend(narrow_late_mat_cols);
        (infer_column_specs(segments, &p1_cols, None), stage_needs_all_text)
    } else {
        (wide_col_specs.clone(), needs_all_text)
    };

    let (schema, logical_to_duckdb, duckdb_to_logical) =
        finalize_scan_col_specs_and_schema(&mut pass1_col_specs, pass1_needs_all_text);
    let array_leaf_cols: HashSet<String> = pass1_col_specs
        .iter()
        .filter(|s| s.is_array_leaf)
        .map(|s| s.duckdb_name.clone())
        .collect();
    let duckdb_input_cols = schema.fields().len();

    // Acquire concurrency gate UNCONDITIONALLY before borrowing a pooled DuckDB executor so active
    // connections stay strictly bounded per lane + per-tenant cap (NEVER bypassing on contention!).
    // When `normal_cold_to_stream` is non-empty, both the outer executor and inner cold Parquet
    // slice executor run concurrently under this single permit, so split `duckdb_cfg.memory_limit`
    // across them and pass `cold_slice_gate = None` to prevent self-deadlock at `max_concurrent=1`
    // (Carbon #482 #1).
    check_cancel(cancel)?;
    let _duck_permit = acquire_duckdb_gate_with_cancel(lane, cancel, rbac.tenant_id.as_deref())?;
    let cold_slice_gate: Option<&Arc<DuckDbConcurrencyGate>> = None;
    let (outer_duckdb_cfg, cold_stream_duckdb_cfg) = if normal_cold_to_stream.is_empty() {
        (duckdb_cfg.clone(), duckdb_cfg)
    } else {
        let (outer_mem, cold_mem) = split_duckdb_memory_limit(&duckdb_cfg.memory_limit);
        let mut outer_cfg = duckdb_cfg.clone();
        outer_cfg.memory_limit = outer_mem;
        let mut cold_cfg = duckdb_cfg;
        cold_cfg.memory_limit = cold_mem;
        (outer_cfg, cold_cfg)
    };
    check_cancel(cancel)?;

    let effective_byte_budget = result_byte_cap_override
        .unwrap_or_else(nano_spool::query::gear2_duckdb::gear2_max_result_bytes);
    let mut pooled_exec = lane
        .duckdb_pool()
        .acquire_stream(outer_duckdb_cfg)
        .map_err(|e| format!("failed acquiring pooled Gear-2 DuckDB executor: {e}"))?;
    pooled_exec
        .executor_mut()
        .set_result_limit(result_limit.saturating_add(1));
    pooled_exec
        .executor_mut()
        .set_result_byte_cap(effective_byte_budget);
    let _ = pooled_exec.executor().take_result_bytes_capped();
    let _interrupt_scope = PooledInterruptScope::register(cancel, &pooled_exec)?;
    let executor = pooled_exec.executor();

    let input_cols: Vec<String> = schema.fields().iter().map(|f| f.name().clone()).collect();
    let input_types: HashMap<String, DataType> = schema
        .fields()
        .iter()
        .map(|f| (f.name().clone(), f.data_type().clone()))
        .collect();
    let probe_limit = result_limit.saturating_add(1);
    let stages_allow_prune = stages_allow_topk_time_prune(stages, class_uid_hint, &input_cols);

    let (tx, rx) =
        std::sync::mpsc::sync_channel::<anyhow::Result<RecordBatch>>(HOT_STRIPE_CHANNEL_CAP);
    let mut compiled_meta: Option<(Vec<String>, HashSet<String>, HashMap<String, String>, bool)> =
        None;
    let stop_flag = AtomicBool::new(false);
    let telemetry_ref = telemetry.as_ref();

    let (query_res, prod_res) = std::thread::scope(|scope_handle| {
        let stop_flag_ref = &stop_flag;
        let producer = scope_handle.spawn(move || -> Result<(ColdQueryStats, usize, u64), String> {
            let mut local_cold_stats = ColdQueryStats::default();
            let mut local_scanned = 0usize;
            let mut streamed_bytes = 0u64;

            let mut send_batch = |rb: RecordBatch| -> Result<bool, String> {
                if rb.num_rows() == 0 {
                    return Ok(true);
                }
                streamed_bytes = streamed_bytes.saturating_add(rb.get_array_memory_size() as u64);
                Ok(tx.send(Ok(rb)).is_ok())
            };

            if !normal_cold_to_stream.is_empty() {
                if let (Some(cstore), Some(cdir)) = (cold_store, cold_cache_dir) {
                    if let Some(t) = telemetry_ref {
                        t.add_stripes_total(normal_cold_to_stream.len() as u64);
                    }
                    match stream_cold_parquet_into_channel(
                        &mut send_batch,
                        &pass1_col_specs,
                        scan_filter,
                        &normal_cold_to_stream,
                        cstore,
                        cdir,
                        rbac,
                        &cold_stream_duckdb_cfg,
                        cold_slice_gate,
                        lane.cold_parquet_pool(),
                        start_ms,
                        end_ms,
                        class_uid_hint,
                        select_all_fields,
                        pass1_needs_all_text,
                        &cold_needed_cols,
                        cancel,
                    ) {
                        Ok((cstats, c_scanned, stopped_early)) => {
                            if let Some(t) = telemetry_ref {
                                let cold_units = (cstats.cold_segments_read as u64).max(1);
                                t.record_stripe(c_scanned as u64, 0);
                                for _ in 1..cold_units {
                                    t.record_stripe(0, 0);
                                }
                            }
                            local_cold_stats.cold_segments_read += cstats.cold_segments_read;
                            local_cold_stats.cold_cache_hits += cstats.cold_cache_hits;
                            local_cold_stats.cold_remote_fetches += cstats.cold_remote_fetches;
                            local_cold_stats.cold_rows_scanned = local_cold_stats
                                .cold_rows_scanned
                                .saturating_add(cstats.cold_rows_scanned);
                            local_cold_stats.cold_rows_matched = local_cold_stats
                                .cold_rows_matched
                                .saturating_add(cstats.cold_rows_matched);
                            if cstats.truncated {
                                local_cold_stats.truncated = true;
                            }
                            local_scanned = local_scanned.saturating_add(c_scanned);
                            if stopped_early {
                                stop_flag_ref.store(true, Ordering::Relaxed);
                                return Ok((local_cold_stats, local_scanned, streamed_bytes));
                            }
                        }
                        Err(e) => {
                            stop_flag_ref.store(true, Ordering::Relaxed);
                            let _ = tx.send(Err(anyhow::anyhow!("{e}")));
                            return Err(e);
                        }
                    }
                }
            }

            let filter_arrays = compiled_filter.referenced_array_paths();
            let filter_scalars = compiled_filter.referenced_scalar_fields();

            // Pure row-preserving streaming pipelines (and deep-page `sort -event_time_ms[, ...] |
            // head K` with `OFFSET page_offset`) where `event_time_ms` remains projected and
            // unmodified sort by `event_time_ms DESC LIMIT probe_limit OFFSET page_offset`.
            // Scanning hot stripes newest-first and pruning older stripes once
            // `topk_prune_k = page_offset + probe_limit` surviving rows have
            // `min_event_time_ms > stripe.max_event_time_ms` (strictly `<` keeps ties!) is 100% lossless!
            // Tracking `(min_event_time_ms -> row_count)` in a `BTreeMap` costs O(#stripes) memory
            // and O(log(#stripes)) time per stripe regardless of `page_offset`.
            let topk_prune_k = page_offset.saturating_add(probe_limit);
            let can_topk_time_prune = normal_cold_to_stream.is_empty()
                && restricted_2004_buf.is_empty()
                && topk_prune_k > 0
                && topk_prune_k < i64::MAX as usize
                && stages_allow_prune;

            let tasks =
                collect_hot_stripe_tasks(segments, rbac, start_ms, end_ms, can_topk_time_prune);
            if let Some(t) = telemetry_ref {
                t.add_stripes_total(tasks.len() as u64);
            }

            let mut topk_ts_counts: BTreeMap<i64, usize> = BTreeMap::new();
            let mut topk_ts_total: usize = 0;
            let wave_size = hot_stripe_wave_size_for(
                nano_spool::sizing::effective_container_memory_mib(),
                pass1_col_specs.len(),
                can_topk_time_prune,
            );

            // NAN-6092 P1 #7: Bounded parallel hot stripe decompression on `QUERY_CPU_POOL`,
            // keeping all blocking `tx.send(...)` calls strictly OFF `QUERY_CPU_POOL`!
            'waves: for wave in tasks.chunks(wave_size) {
                if stop_flag_ref.load(Ordering::Relaxed) {
                    break 'waves;
                }
                if let Err(e) = check_cancel(cancel) {
                    stop_flag_ref.store(true, Ordering::Relaxed);
                    let _ = tx.send(Err(anyhow::anyhow!("{e}")));
                    return Err(e);
                }

                let active_wave: &[HotStripeTask] =
                    if can_topk_time_prune && topk_ts_total >= topk_prune_k {
                        if let Some((&cutoff, _)) = topk_ts_counts.first_key_value() {
                            if wave[0].max_event_time_ms < cutoff {
                                break 'waves;
                            }
                            let keep_n = wave
                                .iter()
                                .take_while(|t| t.max_event_time_ms >= cutoff)
                                .count();
                            &wave[..keep_n]
                        } else {
                            wave
                        }
                    } else {
                        wave
                    };

                if active_wave.is_empty() {
                    break 'waves;
                }

                let outcomes = query_cpu_pool_par_map(active_wave, |task| {
                    decode_hot_stripe_task(
                        task,
                        segments,
                        scan_filter,
                        &compiled_filter,
                        &filter_arrays,
                        &filter_scalars,
                        &pass1_col_specs,
                        pass1_needs_all_text,
                        use_two_pass,
                        cancel,
                        stop_flag_ref,
                        telemetry_ref,
                    )
                });

                for outcome in outcomes {
                    if let Err(e) = check_cancel(cancel) {
                        stop_flag_ref.store(true, Ordering::Relaxed);
                        let _ = tx.send(Err(anyhow::anyhow!("{e}")));
                        return Err(e);
                    }
                    match outcome {
                        Ok(HotStripeDecodeOutcome::Cancelled) => {
                            break 'waves;
                        }
                        Ok(HotStripeDecodeOutcome::Pruned) => {}
                        Ok(HotStripeDecodeOutcome::Empty { rows_scanned: n }) => {
                            local_scanned = local_scanned.saturating_add(n);
                        }
                        Ok(HotStripeDecodeOutcome::Batch {
                            batch,
                            rows_scanned: n,
                            hit_count,
                            min_event_time_ms,
                        }) => {
                            local_scanned = local_scanned.saturating_add(n);
                            if !send_batch(batch)? {
                                stop_flag_ref.store(true, Ordering::Relaxed);
                                break 'waves;
                            }
                            if can_topk_time_prune && hit_count > 0 {
                                *topk_ts_counts.entry(min_event_time_ms).or_insert(0) += hit_count;
                                topk_ts_total = topk_ts_total.saturating_add(hit_count);
                                while topk_ts_total > topk_prune_k {
                                    let Some(mut first) = topk_ts_counts.first_entry() else {
                                        break;
                                    };
                                    let excess = topk_ts_total - topk_prune_k;
                                    if *first.get() <= excess {
                                        topk_ts_total -= *first.get();
                                        first.remove();
                                    } else {
                                        *first.get_mut() -= excess;
                                        topk_ts_total -= excess;
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            stop_flag_ref.store(true, Ordering::Relaxed);
                            let _ = tx.send(Err(anyhow::anyhow!("{e}")));
                            return Err(e);
                        }
                    }
                }
            }

            // Stream any restricted-scope cold `2004` rows verified by origin provenance.
            if !stop_flag_ref.load(Ordering::Relaxed) {
                for chunk in restricted_2004_buf.chunks(8_192) {
                    if let Err(e) = check_cancel(cancel) {
                        stop_flag_ref.store(true, Ordering::Relaxed);
                        let _ = tx.send(Err(anyhow::anyhow!("{e}")));
                        return Err(e);
                    }
                    let rb = match build_cold_json_record_batch(
                        chunk,
                        &pass1_col_specs,
                        pass1_needs_all_text,
                    ) {
                        Ok(rb) => rb,
                        Err(e) => {
                            stop_flag_ref.store(true, Ordering::Relaxed);
                            let _ = tx.send(Err(anyhow::anyhow!("{e}")));
                            return Err(e);
                        }
                    };
                    if !send_batch(rb)? {
                        break;
                    }
                }
            }
            drop(restricted_2004_buf);
            Ok((local_cold_stats, local_scanned, streamed_bytes))
        });

        let qres = executor.query_sql_over_stream_limited_with_cancel(
            Arc::clone(&schema),
            rx,
            |base_rel| {
                let c = compile_duckdb_pipeline_paged_with_aliases(
                    base_rel,
                    &input_cols,
                    &input_types,
                    &array_leaf_cols,
                    &logical_to_duckdb,
                    &duckdb_to_logical,
                    stages,
                    now_ms,
                    start_ms,
                    end_ms,
                    class_uid_hint,
                    Some(probe_limit),
                    use_two_pass,
                    page_offset,
                )
                .map_err(|e| anyhow::anyhow!("{e}"))?;
                compiled_meta = Some((
                    c.output_cols,
                    c.output_array_leaf_cols,
                    c.output_duckdb_to_logical,
                    c.is_aggregated,
                ));
                Ok(c.sql)
            },
            probe_limit,
            cancel.map(AgentLaneCancelToken::cancel_flag_arc),
        );

        stop_flag_ref.store(true, Ordering::Relaxed);
        let pres = producer
            .join()
            .unwrap_or_else(|_| Err("Gear-2 Arrow stream producer panicked".to_string()));
        (qres, pres)
    });

    let mut duckdb_streamed_bytes = 0u64;
    if let Ok((cstats, p_scanned, p_bytes)) = prod_res {
        cold_stats.cold_segments_read += cstats.cold_segments_read;
        cold_stats.cold_cache_hits += cstats.cold_cache_hits;
        cold_stats.cold_remote_fetches += cstats.cold_remote_fetches;
        cold_stats.cold_rows_scanned = cold_stats
            .cold_rows_scanned
            .saturating_add(cstats.cold_rows_scanned);
        cold_stats.cold_rows_matched = cold_stats
            .cold_rows_matched
            .saturating_add(cstats.cold_rows_matched);
        if cstats.truncated {
            cold_stats.truncated = true;
        }
        rows_scanned = rows_scanned.saturating_add(p_scanned);
        duckdb_streamed_bytes = p_bytes;
    } else if let Err(prod_err) = prod_res {
        pooled_exec.mark_dirty();
        if query_res.is_ok() {
            return Err(prod_err);
        }
    }

    let (batches, executed_sql) = match query_res {
        Ok(pair) => pair,
        Err(e) => {
            pooled_exec.mark_dirty();
            return Err(if cancel.is_some_and(AgentLaneCancelToken::is_cancelled) {
                "Query cancelled or timed out".to_string()
            } else {
                format!("Gear-2 DuckDB SQL execution error: {e}")
            });
        }
    };
    if cancel.is_some_and(AgentLaneCancelToken::is_cancelled) {
        pooled_exec.mark_dirty();
        return Err("Query cancelled or timed out".to_string());
    }

    // Disarm interrupt callback BEFORE returning pooled DuckDB connection and concurrency permit,
    // so late cancellations on this request can never affect a future borrower!
    drop(_interrupt_scope);
    // R2 A-4: the result read may have stopped at the Gear-2 result byte budget.
    let result_bytes_capped = executor.take_result_bytes_capped();
    // Fable H1: drop executors after large scans (>= 500k rows) so DuckDB's grown glibc C++
    // arenas are freed and `malloc_trim(0)`'d instead of staying pinned inside 2G/4G cgroups.
    if rows_scanned >= nano_spool::query::DUCKDB_DROP_AFTER_SCAN_ROWS {
        pooled_exec.mark_dirty();
    }
    drop(pooled_exec);
    drop(_duck_permit);

    let (compiled_output_cols, output_array_leaf_cols, output_duckdb_to_logical, is_aggregated) =
        compiled_meta.unwrap_or_else(|| (Vec::new(), HashSet::new(), HashMap::new(), false));

    let (final_cols, rows, truncated, bytes_truncated) = if use_two_pass {
        let (wide_final_cols, dropped_orig_cols) =
            compute_wide_output_columns_and_drops(&wide_logical_cols, stages, class_uid_hint);
        let (hydrated_rows, is_trunc, budget_hit) = hydrate_winning_rows_from_segments(
            &batches,
            result_limit,
            segments,
            &wide_col_specs,
            &wide_final_cols,
            &dropped_orig_cols,
            &output_array_leaf_cols,
            &output_duckdb_to_logical,
            effective_byte_budget,
            cancel,
        )?;
        let any_byte_stop = result_bytes_capped || budget_hit;
        (wide_final_cols, hydrated_rows, is_trunc || any_byte_stop, any_byte_stop)
    } else {
        let total_fetched: usize = batches.iter().map(|b| b.num_rows()).sum();
        let is_trunc = total_fetched > result_limit || result_bytes_capped;
        let has_explicit_projection = stages.iter().any(|c| {
            matches!(c, Command::Fields { keep: true, .. })
                || matches!(
                    c,
                    Command::Table { fields } if !(fields.len() == 1 && fields[0].name == "*")
                )
        });
        let format_as_raw_events = select_all_fields && !is_aggregated;
        let is_explicit_projection = is_raw_output && has_explicit_projection && !is_aggregated;
        let has_explicit_timestamp_col = compiled_output_cols.iter().any(|c| {
            output_duckdb_to_logical
                .get(c)
                .map(String::as_str)
                .unwrap_or(c.as_str())
                == "timestamp"
        });
        let (_, dropped_cols) = if format_as_raw_events {
            compute_wide_output_columns_and_drops(&wide_logical_cols, stages, class_uid_hint)
        } else {
            (Vec::new(), HashSet::new())
        };
        // R3-a5-1: convert one Arrow batch at a time, freeing it afterwards, and charge the JSON
        // rows against the same per-query byte budget the Arrow read used.
        let byte_budget = effective_byte_budget;
        let mut columns: Vec<String> = Vec::new();
        let mut out_rows: Vec<Value> = Vec::new();
        let mut row_bytes = 0usize;
        let mut budget_hit = false;
        let restore_map = (!output_duckdb_to_logical.is_empty()).then_some(&output_duckdb_to_logical);
        for batch in batches {
            if out_rows.len() >= result_limit {
                break;
            }
            let (cols_b, rows_b) = arrow_batches_to_json_rows_with_array_leaves_drops_and_restore(
                std::slice::from_ref(&batch),
                result_limit - out_rows.len(),
                format_as_raw_events,
                is_timechart,
                &output_array_leaf_cols,
                &dropped_cols,
                restore_map,
            );
            drop(batch);
            if columns.is_empty() {
                columns = cols_b;
            }
            for mut v in rows_b {
                if is_explicit_projection && !has_explicit_timestamp_col {
                    if let Some(obj) = v.as_object_mut() {
                        if !obj.contains_key("timestamp") {
                            if let Some(ms) = obj.get("event_time_ms").and_then(val_to_i64) {
                                obj.remove("event_time_ms");
                                obj.insert(
                                    "timestamp".to_string(),
                                    Value::String(format_epoch_ms_rfc3339(ms)),
                                );
                            }
                        }
                    }
                }
                let cost = json_value_cost(&v);
                if byte_budget > 0 && row_bytes.saturating_add(cost) > byte_budget {
                    budget_hit = true;
                    break;
                }
                row_bytes = row_bytes.saturating_add(cost);
                out_rows.push(v);
            }
            if budget_hit {
                break;
            }
        }
        let mut cols = if columns.is_empty() {
            result_column_names(
                restore_duckdb_col_names(compiled_output_cols, &output_duckdb_to_logical),
                format_as_raw_events,
            )
        } else {
            columns
        };
        if is_explicit_projection {
            cols = super::fields::normalize_ui_column_order(cols);
        }
        let any_byte_stop = result_bytes_capped || budget_hit;
        (cols, out_rows, is_trunc || any_byte_stop, any_byte_stop)
    };

    // NEW-P1-07 / P2-09: If the result byte cap excluded every matching row (0 rows fit under
    // `max_result_bytes`), return an explicit size-limit error rather than returning 0 rows
    // that could bypass non-aggregating paged warning predicates!
    if bytes_truncated && rows.is_empty() {
        return Err(format!(
            "Result byte limit exceeded: matching row exceeds max_result_bytes ({effective_byte_budget} bytes); \
             project fewer columns with `| table` or narrow the query"
        ));
    }

    Ok(DuckDbPushdownResult {
        columns: final_cols,
        rows,
        rows_scanned,
        executed_gear: EXECUTED_GEAR_GEAR2_DUCKDB.to_string(),
        generated_sql: executed_sql,
        is_aggregated,
        truncated: truncated || cold_stats.truncated,
        bytes_truncated,
        cold_stats,
        late_materialized: use_two_pass,
        duckdb_input_cols,
        duckdb_streamed_bytes,
        maxout_truncated_caps: Vec::new(),
    })
}

/// Execute a single-pass hot + cold federated raw search, reading overlapping cold Parquet
/// segments ONCE into DuckDB and answering rows + histogram + exact total count from that
/// single scan instead of running 2–3 separate cold scans!
#[allow(clippy::too_many_arguments)]
pub fn execute_single_pass_federated_raw(
    scan_filter: &FilterExpr,
    hot_segments: &[Arc<SegmentReader>],
    cold_segments: &[ColdSegmentRef],
    cold_store: &Arc<dyn ObjectStore>,
    cold_cache_dir: &Path,
    rbac: &RbacScope,
    scope: &ScopeSet,
    duckdb_cfg: DuckDbConfig,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
    class_uid_hint: Option<u32>,
    fetch_k: usize,
    want_histogram: bool,
    hist_span_ms: i64,
    projected_table_cols: Option<&[String]>,
) -> Result<SinglePassFederatedRawResult, String> {
    execute_single_pass_federated_raw_with_cancel(
        scan_filter,
        hot_segments,
        cold_segments,
        cold_store,
        cold_cache_dir,
        rbac,
        scope,
        duckdb_cfg,
        start_ms,
        end_ms,
        class_uid_hint,
        fetch_k,
        want_histogram,
        hist_span_ms,
        projected_table_cols,
        None,
    )
}

/// Like [`execute_single_pass_federated_raw`] with cooperative + DuckDB `InterruptHandle`
/// cancellation (`NEW-P1-8`), native columnar cold `read_parquet(...)` (`NEW-P1-7`), pinned
/// `NvmeLruCache` guards (`NEW-P1-5`), Dremel `array_struct_stripes` decoding, and global
/// DuckDB concurrency gating!
#[allow(clippy::too_many_arguments)]
pub fn execute_single_pass_federated_raw_with_cancel(
    scan_filter: &FilterExpr,
    hot_segments: &[Arc<SegmentReader>],
    cold_segments: &[ColdSegmentRef],
    cold_store: &Arc<dyn ObjectStore>,
    cold_cache_dir: &Path,
    rbac: &RbacScope,
    scope: &ScopeSet,
    duckdb_cfg: DuckDbConfig,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
    class_uid_hint: Option<u32>,
    fetch_k: usize,
    want_histogram: bool,
    hist_span_ms: i64,
    projected_table_cols: Option<&[String]>,
    cancel: Option<&AgentLaneCancelToken>,
) -> Result<SinglePassFederatedRawResult, String> {
    execute_single_pass_federated_raw_with_cancel_and_lane(
        scan_filter,
        hot_segments,
        cold_segments,
        cold_store,
        cold_cache_dir,
        rbac,
        scope,
        duckdb_cfg,
        start_ms,
        end_ms,
        class_uid_hint,
        fetch_k,
        want_histogram,
        hist_span_ms,
        projected_table_cols,
        cancel,
        SearchLane::Interactive,
    )
}

/// Like [`execute_single_pass_federated_raw_with_cancel`] with an explicit [`SearchLane`]
/// selecting either the interactive or isolated Heavy Long-Haul DuckDB concurrency gate & pool.
#[allow(clippy::too_many_arguments)]
pub fn execute_single_pass_federated_raw_with_cancel_and_lane(
    scan_filter: &FilterExpr,
    hot_segments: &[Arc<SegmentReader>],
    cold_segments: &[ColdSegmentRef],
    cold_store: &Arc<dyn ObjectStore>,
    cold_cache_dir: &Path,
    rbac: &RbacScope,
    scope: &ScopeSet,
    duckdb_cfg: DuckDbConfig,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
    class_uid_hint: Option<u32>,
    fetch_k: usize,
    want_histogram: bool,
    hist_span_ms: i64,
    projected_table_cols: Option<&[String]>,
    cancel: Option<&AgentLaneCancelToken>,
    lane: SearchLane,
) -> Result<SinglePassFederatedRawResult, String> {
    execute_single_pass_federated_raw_with_telemetry(
        scan_filter,
        hot_segments,
        cold_segments,
        cold_store,
        cold_cache_dir,
        rbac,
        scope,
        duckdb_cfg,
        start_ms,
        end_ms,
        class_uid_hint,
        fetch_k,
        want_histogram,
        hist_span_ms,
        projected_table_cols,
        cancel,
        lane,
        None,
    )
}

/// Like [`execute_single_pass_federated_raw_with_cancel_and_lane`] with optional lock-free
/// per-stripe [`QueryTelemetry`] recording.
#[allow(clippy::too_many_arguments)]
pub fn execute_single_pass_federated_raw_with_telemetry(
    scan_filter: &FilterExpr,
    hot_segments: &[Arc<SegmentReader>],
    cold_segments: &[ColdSegmentRef],
    cold_store: &Arc<dyn ObjectStore>,
    cold_cache_dir: &Path,
    rbac: &RbacScope,
    scope: &ScopeSet,
    duckdb_cfg: DuckDbConfig,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
    class_uid_hint: Option<u32>,
    fetch_k: usize,
    want_histogram: bool,
    hist_span_ms: i64,
    projected_table_cols: Option<&[String]>,
    cancel: Option<&AgentLaneCancelToken>,
    lane: SearchLane,
    telemetry: Option<Arc<QueryTelemetry>>,
) -> Result<SinglePassFederatedRawResult, String> {
    execute_single_pass_federated_raw_inner(
        scan_filter,
        hot_segments,
        cold_segments,
        cold_store,
        cold_cache_dir,
        rbac,
        scope,
        duckdb_cfg,
        start_ms,
        end_ms,
        class_uid_hint,
        fetch_k,
        want_histogram,
        hist_span_ms,
        projected_table_cols,
        cancel,
        lane,
        telemetry,
        None,
    )
}

/// Lightweight candidate kept inside the bounded `fetch_k` top-K heap during Pass 1 of
/// federated non-piped raw searches (Finding #9: `O(fetch_k)` RAM, zero DuckDB `_fed_scan` spill).
///
/// Ordered *worst-first* so Rust's max-[`BinaryHeap`] exposes the current cutoff at `.peek()`
/// and evicts the oldest (smallest `event_time_ms`, with `NULLS LAST`) candidate in `O(log K)`.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
struct FedHotTopKCandidate {
    event_time_ms: Option<i64>,
    seg_idx: usize,
    stripe_idx: u32,
    row_idx: u32,
}

impl FedHotTopKCandidate {
    #[inline]
    fn best_cmp(&self, other: &Self) -> std::cmp::Ordering {
        // `Some(ts)` always beats `None` (`DESC NULLS LAST`), then larger `ts` wins.
        // Tie-break: smaller `(seg_idx, stripe_idx, row_idx)` wins, matching
        // `FedMergedCandidate::cmp_desc_nulls_last` (`self.tie_key.cmp(&other.tie_key)`) 100%
        // so heap eviction and paginated slices agree across equal-timestamp rows!
        match (self.event_time_ms, other.event_time_ms) {
            (Some(a), Some(b)) => a.cmp(&b),
            (Some(_), None) => std::cmp::Ordering::Greater,
            (None, Some(_)) => std::cmp::Ordering::Less,
            (None, None) => std::cmp::Ordering::Equal,
        }
        .then_with(|| {
            (other.seg_idx, other.stripe_idx, other.row_idx).cmp(&(
                self.seg_idx,
                self.stripe_idx,
                self.row_idx,
            ))
        })
    }
}

impl Ord for FedHotTopKCandidate {
    #[inline]
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // Reversed so the worst kept candidate sits on top of `BinaryHeap`.
        other.best_cmp(self)
    }
}

impl PartialOrd for FedHotTopKCandidate {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[inline]
fn push_bounded_fed_hot_topk(
    heap: &mut BinaryHeap<FedHotTopKCandidate>,
    cand: FedHotTopKCandidate,
    k: usize,
) {
    if k == 0 {
        return;
    }
    if heap.len() < k {
        heap.push(cand);
    } else if let Some(worst) = heap.peek() {
        if cand.best_cmp(worst) == std::cmp::Ordering::Greater {
            heap.pop();
            heap.push(cand);
        }
    }
}

#[inline]
fn fed_hot_heap_cutoff_ms(heap: &BinaryHeap<FedHotTopKCandidate>, k: usize) -> Option<i64> {
    if k == 0 || heap.len() < k {
        return None;
    }
    heap.peek().and_then(|c| c.event_time_ms)
}

enum FedHotPass1Outcome {
    Pruned,
    Matched {
        rows_scanned: usize,
        hit_count: u64,
        hist: BTreeMap<i64, u64>,
        topk: Vec<FedHotTopKCandidate>,
    },
}

/// Pass 1 of federated non-piped raw search over a single hot stripe: evaluates only filter
/// columns + `event_time_ms` (or uses an `O(1)` stripe-header shortcut when the stripe is
/// filter-proven and cannot enter top-`fetch_k`), returning exact hit count, optional histogram
/// buckets, and at most `fetch_k` `(seg_idx, stripe_idx, row_idx)` winning coordinates.
#[allow(clippy::too_many_arguments)]
fn scan_hot_stripe_raw_pass1(
    task: &HotStripeTask,
    segments: &[Arc<SegmentReader>],
    scan_filter: &FilterExpr,
    compiled_filter: &CiCompiledFilter,
    filter_arrays: &BTreeSet<String>,
    filter_scalars: &BTreeSet<String>,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
    fetch_k: usize,
    hot_cutoff_ms: Option<i64>,
    want_histogram: bool,
    hist_span_ms: i64,
    cancel: Option<&AgentLaneCancelToken>,
    telemetry: Option<&Arc<QueryTelemetry>>,
) -> Result<FedHotPass1Outcome, String> {
    check_cancel(cancel)?;

    let seg = &segments[task.seg_idx];
    let s_dir = &seg.footer().stripes[task.stripe_idx as usize];
    let proven_true = pushdown_stripe_filter_proven_true(scan_filter, seg, s_dir);
    let scanned_in_stripe = task
        .rbac_rows
        .as_ref()
        .map(|r| r.len())
        .unwrap_or(s_dir.row_count as usize);

    let valid_bounds =
        s_dir.row_count > 0 && s_dir.min_event_time_ms <= s_dir.max_event_time_ms;
    let stripe_time_fully_inside = match (start_ms, end_ms) {
        (None, None) => true,
        (lo, hi) => {
            valid_bounds
                && lo.is_none_or(|s| s_dir.min_event_time_ms >= s)
                && hi.is_none_or(|e| s_dir.max_event_time_ms <= e)
        }
    };
    let can_beat_topk = fetch_k > 0
        && (!valid_bounds || hot_cutoff_ms.is_none_or(|cut| s_dir.max_event_time_ms >= cut));
    let single_hist_bucket: Option<i64> = if want_histogram && valid_bounds {
        let lo_b = s_dir
            .min_event_time_ms
            .div_euclid(hist_span_ms)
            .saturating_mul(hist_span_ms);
        let hi_b = s_dir
            .max_event_time_ms
            .div_euclid(hist_span_ms)
            .saturating_mul(hist_span_ms);
        (lo_b == hi_b).then_some(lo_b)
    } else {
        None
    };

    // O(1) header-only shortcut: stripe filter & caller `[start_ms, end_ms]` bounds are proven
    // true for 100% of rows, no row can enter top-`fetch_k`, and histogram either isn't requested
    // or the entire stripe lands in a single bucket.
    if proven_true
        && stripe_time_fully_inside
        && !can_beat_topk
        && (!want_histogram || single_hist_bucket.is_some())
    {
        let cnt = scanned_in_stripe as u64;
        let mut hist = BTreeMap::new();
        if let Some(b) = single_hist_bucket {
            if cnt > 0 {
                hist.insert(b, cnt);
            }
        }
        if let Some(t) = telemetry {
            t.record_stripe(cnt, 0);
        }
        return Ok(FedHotPass1Outcome::Matched {
            rows_scanned: scanned_in_stripe,
            hit_count: cnt,
            hist,
            topk: Vec::new(),
        });
    }

    // Stripe `id_filter` (0-I/O) + BinaryFuse8 pruning (skipped when header metadata already
    // proves every row matches).
    if !proven_true {
        let pruning_cf = compiled_filter.pruning_compiled();
        let seg_may_spill = seg.may_have_spilled_root_columns();
        if !pruning_cf.may_match_stripe_id_filter_zero_io(seg, s_dir, seg_may_spill) {
            if let Some(t) = telemetry {
                t.record_stripe(0, 0);
            }
            return Ok(FedHotPass1Outcome::Pruned);
        }
        if let Ok(filters) = seg.read_stripe_filters(s_dir.stripe_idx) {
            let may_hit = nano_spool::query::filter_eval::eval_stripe_pruning_with_schema_for_segment(
                s_dir,
                pruning_cf,
                &filters,
                seg.trigram_index_version(),
                seg_may_spill,
            ) && pruning_cf.may_match_stripe_id_filter_with_filters(
                seg,
                s_dir,
                &filters,
                seg_may_spill,
            );
            if !may_hit {
                if let Some(t) = telemetry {
                    t.record_stripe(0, s_dir.filter_len as u64);
                }
                return Ok(FedHotPass1Outcome::Pruned);
            }
        }
    }

    check_cancel(cancel)?;

    // Phase A: read filter columns ONLY (plus `event_time_ms` if proven_true & needed below).
    let mut filter_phys: BTreeSet<String> = BTreeSet::new();
    let mut filter_arr_paths: BTreeSet<String> = BTreeSet::new();
    if !proven_true && compiled_filter.needs_all_text() {
        for k in s_dir.columns.keys() {
            filter_phys.insert(k.clone());
        }
        for ap in s_dir.arrays.keys() {
            filter_arr_paths.insert(ap.clone());
        }
    } else if !proven_true {
        for ap in filter_arrays {
            let norm = normalize_array_path(ap).to_string();
            if s_dir.arrays.contains_key(&norm) {
                filter_arr_paths.insert(norm);
            }
        }
        for f in filter_scalars {
            push_physical_cols_for_logical(f, seg, s_dir, None, &mut filter_phys);
            push_array_paths_for_logical(f, s_dir, &mut filter_arr_paths);
            if needs_unmapped_tail_for_logical(f, seg, s_dir) {
                filter_phys.insert(UNMAPPED_TAIL_COLUMN.to_string());
            }
        }
    }

    let filter_phys_refs: Vec<&str> = filter_phys.iter().map(String::as_str).collect();
    let mut batch = if filter_phys_refs.is_empty() {
        StripeBatch {
            stripe_idx: s_dir.stripe_idx,
            row_start: s_dir.row_start,
            row_count: s_dir.row_count as usize,
            columns: BTreeMap::new(),
        }
    } else {
        seg.read_stripe_columns(s_dir.stripe_idx, &filter_phys_refs)
            .map_err(|e| format!("segment stripe read failed: {e}"))?
    };

    let mut arrays: HashMap<String, ArrayStructStripe> = HashMap::new();
    for norm in filter_arr_paths {
        let loaded = seg
            .read_array_struct_stripe(s_dir.stripe_idx, &norm)
            .map_err(|e| format!("segment array stripe read failed ({norm}): {e}"))?;
        arrays.insert(norm, loaded);
    }

    let (single_st, row_sts) = build_row_source_type_lookup(seg, s_dir.stripe_idx);
    let hits: Vec<u32> = if proven_true {
        match task.rbac_rows {
            Some(ref r) => r.clone(),
            None => (0..s_dir.row_count).collect(),
        }
    } else {
        let view = PushdownStripeView::new(
            &batch,
            &arrays,
            seg.ocsf_version(),
            seg.class_uid(),
            single_st,
            row_sts.as_deref(),
            filter_scalars.iter().map(String::as_str),
        );
        compiled_filter.eval_stripe(
            &view,
            s_dir.row_count as usize,
            task.rbac_rows.as_deref(),
        )
    };

    if hits.is_empty() {
        if let Some(t) = telemetry {
            let decomp = estimate_stripe_decompressed_bytes(s_dir, &batch, &arrays);
            t.record_stripe(scanned_in_stripe as u64, decomp);
        }
        return Ok(FedHotPass1Outcome::Matched {
            rows_scanned: scanned_in_stripe,
            hit_count: 0,
            hist: BTreeMap::new(),
            topk: Vec::new(),
        });
    }

    // If every row is inside `[start_ms, end_ms]`, this stripe cannot enter top-`fetch_k`, AND
    // either no histogram is requested or the whole stripe maps to a single histogram bucket,
    // skip decompressing even `event_time_ms`!
    if stripe_time_fully_inside
        && !can_beat_topk
        && (!want_histogram || single_hist_bucket.is_some())
    {
        let hit_count = hits.len() as u64;
        let mut hist = BTreeMap::new();
        if let Some(b) = single_hist_bucket {
            hist.insert(b, hit_count);
        }
        if let Some(t) = telemetry {
            let decomp = estimate_stripe_decompressed_bytes(s_dir, &batch, &arrays);
            t.record_stripe(scanned_in_stripe as u64, decomp);
        }
        return Ok(FedHotPass1Outcome::Matched {
            rows_scanned: scanned_in_stripe,
            hit_count,
            hist,
            topk: Vec::new(),
        });
    }

    check_cancel(cancel)?;

    // Phase B (Pass 1): load ONLY `event_time_ms` (never wide payload columns!).
    let mut ts_phys = BTreeSet::new();
    push_physical_cols_for_logical(
        "event_time_ms",
        seg,
        s_dir,
        Some(&batch.columns),
        &mut ts_phys,
    );
    if !ts_phys.is_empty() {
        let refs: Vec<&str> = ts_phys.iter().map(String::as_str).collect();
        let extra = seg
            .read_stripe_columns(s_dir.stripe_idx, &refs)
            .map_err(|e| format!("segment event_time_ms read failed: {e}"))?;
        for (k, v) in extra.columns {
            batch.columns.insert(k, v);
        }
    }

    let mut hist: BTreeMap<i64, u64> = BTreeMap::new();
    let mut local_heap: BinaryHeap<FedHotTopKCandidate> = if can_beat_topk {
        BinaryHeap::with_capacity(fetch_k.min(hits.len()).saturating_add(1))
    } else {
        BinaryHeap::new()
    };

    let has_direct_ts =
        batch.columns.contains_key("_event_time_ms") || batch.columns.contains_key("event_time_ms");
    let ts_view = (!has_direct_ts).then(|| {
        PushdownStripeView::new(
            &batch,
            &arrays,
            seg.ocsf_version(),
            seg.class_uid(),
            single_st,
            row_sts.as_deref(),
            std::iter::once("event_time_ms"),
        )
    });

    let mut matched_rows = 0u64;
    for &row_idx in &hits {
        let r = row_idx as usize;
        let ts = if has_direct_ts {
            batch
                .get_i64("_event_time_ms", r)
                .or_else(|| batch.get_i64("event_time_ms", r))
        } else {
            ts_view
                .as_ref()
                .and_then(|v| v.resolve_opt_i64("event_time_ms", r))
        };
        if !stripe_time_fully_inside {
            let in_window = match ts {
                Some(ms) => {
                    start_ms.is_none_or(|s| ms >= s) && end_ms.is_none_or(|e| ms <= e)
                }
                None => false,
            };
            if !in_window {
                continue;
            }
        }
        matched_rows = matched_rows.saturating_add(1);
        if want_histogram {
            if let Some(ms) = ts {
                let b = ms.div_euclid(hist_span_ms).saturating_mul(hist_span_ms);
                *hist.entry(b).or_insert(0) += 1;
            }
        }
        if can_beat_topk {
            if let Some(cut) = hot_cutoff_ms {
                if ts.is_none_or(|ms| ms < cut) {
                    continue;
                }
            }
            push_bounded_fed_hot_topk(
                &mut local_heap,
                FedHotTopKCandidate {
                    event_time_ms: ts,
                    seg_idx: task.seg_idx,
                    stripe_idx: task.stripe_idx,
                    row_idx,
                },
                fetch_k,
            );
        }
    }

    if let Some(t) = telemetry {
        let decomp = estimate_stripe_decompressed_bytes(s_dir, &batch, &arrays);
        t.record_stripe(scanned_in_stripe as u64, decomp);
    }

    Ok(FedHotPass1Outcome::Matched {
        rows_scanned: scanned_in_stripe,
        hit_count: matched_rows,
        hist,
        topk: local_heap.into_vec(),
    })
}

/// Extract `event_time_ms` from a cold Arrow `RecordBatch` row without JSON conversion on the
/// fast `Int64Array` path.
fn extract_arrow_batch_event_time_ms(batch: &RecordBatch, row_idx: usize) -> Option<i64> {
    let schema = batch.schema();
    let col_idx = schema
        .index_of("event_time_ms")
        .or_else(|_| schema.index_of("_event_time_ms"))
        .ok()?;
    let arr = batch.column(col_idx);
    if arr.is_null(row_idx) {
        return None;
    }
    if let Some(a) = arr.as_any().downcast_ref::<Int64Array>() {
        return Some(a.value(row_idx));
    }
    let val = arrow_cell_to_json(arr.as_ref(), row_idx);
    val_to_i64(&val)
}

/// Extract `_id` (or `id`) from a cold Arrow `RecordBatch` row for deterministic equal-timestamp
/// tie-breaking across paginated cold top-K fetches (`P2-6`).
fn extract_arrow_batch_id(batch: &RecordBatch, row_idx: usize) -> Option<String> {
    let schema = batch.schema();
    let col_idx = schema
        .index_of("_id")
        .or_else(|_| schema.index_of("id"))
        .ok()?;
    let arr = batch.column(col_idx);
    if arr.is_null(row_idx) {
        return None;
    }
    if let Some(a) = arr.as_any().downcast_ref::<StringArray>() {
        let s = a.value(row_idx);
        return (!s.is_empty()).then(|| s.to_string());
    }
    match arrow_cell_to_json(arr.as_ref(), row_idx) {
        Value::String(s) if !s.is_empty() => Some(s),
        Value::Null => None,
        other => Some(other.to_string()),
    }
}

#[derive(Debug, Clone, Copy)]
enum FedMergedCandidateSource {
    Hot {
        seg_idx: usize,
        stripe_idx: u32,
        row_idx: u32,
    },
    Cold {
        batch_idx: usize,
        row_idx: usize,
    },
    Restricted2004 {
        idx: usize,
    },
}

#[derive(Debug, Clone)]
struct FedMergedCandidate {
    event_time_ms: Option<i64>,
    source_rank: u8,
    tie_id: Option<String>,
    tie_key: (usize, usize, usize),
    source: FedMergedCandidateSource,
}

impl FedMergedCandidate {
    #[inline]
    fn cmp_desc_nulls_last(&self, other: &Self) -> std::cmp::Ordering {
        // Descending by `event_time_ms` (`NULLS LAST`), deterministic tie-break on
        // `(source_rank, tie_id ASC, tie_key)` so equal-timestamp cold pages never duplicate or skip.
        match (self.event_time_ms, other.event_time_ms) {
            (Some(a), Some(b)) => b.cmp(&a),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        }
        .then_with(|| self.source_rank.cmp(&other.source_rank))
        .then_with(|| match (&self.tie_id, &other.tie_id) {
            (Some(a), Some(b)) => a.cmp(b),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        })
        .then_with(|| self.tie_key.cmp(&other.tie_key))
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_single_pass_federated_raw_inner(
    scan_filter: &FilterExpr,
    hot_segments: &[Arc<SegmentReader>],
    cold_segments: &[ColdSegmentRef],
    cold_store: &Arc<dyn ObjectStore>,
    cold_cache_dir: &Path,
    rbac: &RbacScope,
    scope: &ScopeSet,
    duckdb_cfg: DuckDbConfig,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
    class_uid_hint: Option<u32>,
    fetch_k: usize,
    want_histogram: bool,
    hist_span_ms: i64,
    projected_table_cols: Option<&[String]>,
    cancel: Option<&AgentLaneCancelToken>,
    lane: SearchLane,
    telemetry: Option<Arc<QueryTelemetry>>,
    result_byte_cap_override: Option<usize>,
) -> Result<SinglePassFederatedRawResult, String> {
    check_cancel(cancel)?;
    // Defense-in-depth (P0-2): fail fast if a native `.seg` cold segment was routed into the
    // Parquet federated raw pushdown instead of the Gear-1 SegmentReader hot/cold path.
    if let Some(seg_ref) = cold_segments.iter().find(|c| c.is_native_seg()) {
        return Err(format!(
            "native .seg cold segment {:?} ({}) cannot be read by Parquet federated raw pushdown; \
             route native cold .seg segments through Gear-1 SegmentReader instead",
            seg_ref.segment_id, seg_ref.object_key
        ));
    }
    let compiled_filter =
        CiCompiledFilter::compile(scan_filter).map_err(|e| format!("filter compile error: {e}"))?;
    let select_all_fields = projected_table_cols.is_none();
    let span = hist_span_ms.max(1_000);

    let mut required_cols: BTreeSet<String> = BTreeSet::new();
    required_cols.extend(compiled_filter.referenced_scalar_fields());
    for c in ["_id", "event_time_ms", "class_uid", "source_type"] {
        required_cols.insert(c.to_string());
    }
    if let Some(tcols) = projected_table_cols {
        for c in tcols {
            required_cols.insert(c.clone());
        }
    } else {
        for seg in hot_segments {
            let masked_visible_cols =
                nano_spool::query::gear1::visible_columns_for_scope(seg, rbac);
            for c in seg.scalar_columns() {
                if !is_internal_envelope_disk_col(c)
                    && masked_visible_cols
                        .as_ref()
                        .is_none_or(|vis| vis.contains(c.as_str()))
                {
                    required_cols.insert(c.clone());
                }
            }
            for arr_path in seg.array_paths() {
                if !arr_path.is_empty()
                    && masked_visible_cols
                        .as_ref()
                        .is_none_or(|vis| vis.contains(arr_path.as_str()))
                {
                    required_cols.insert(arr_path.clone());
                }
            }
        }
    }

    // Step 1 (Finding #9 — Pure-Rust Hot Pass 1, O(fetch_k) RAM, ZERO DuckDB `_fed_scan` spill!):
    // Scan hot stripes newest-first in parallel waves on `QUERY_CPU_POOL`, reading ONLY filter
    // columns + `event_time_ms` (and skipping even `event_time_ms` via O(1) stripe bounds once
    // the top-`fetch_k` cutoff is tighter than older stripes).
    let mut rows_scanned = 0usize;
    let mut hot_total: u64 = 0;
    let mut hot_hist_buckets: BTreeMap<i64, u64> = BTreeMap::new();
    let mut hot_heap: BinaryHeap<FedHotTopKCandidate> =
        BinaryHeap::with_capacity(fetch_k.saturating_add(1));

    if !hot_segments.is_empty() {
        let filter_arrays = compiled_filter.referenced_array_paths();
        let filter_scalars = compiled_filter.referenced_scalar_fields();
        let mut tasks = collect_hot_stripe_tasks(hot_segments, rbac, start_ms, end_ms, true);
        if let Some(ch) = class_uid_hint {
            tasks.retain(|t| hot_segments[t.seg_idx].class_uid() == ch);
        }
        if let Some(ref t) = telemetry {
            t.add_stripes_total(tasks.len() as u64);
        }
        let wave_size = hot_stripe_wave_size_for(
            nano_spool::sizing::effective_container_memory_mib(),
            filter_scalars.len().max(2),
            false,
        );

        for wave in tasks.chunks(wave_size) {
            check_cancel(cancel)?;
            let cutoff_ms = fed_hot_heap_cutoff_ms(&hot_heap, fetch_k);
            let outcomes = query_cpu_pool_par_map(wave, |task| {
                scan_hot_stripe_raw_pass1(
                    task,
                    hot_segments,
                    scan_filter,
                    &compiled_filter,
                    &filter_arrays,
                    &filter_scalars,
                    start_ms,
                    end_ms,
                    fetch_k,
                    cutoff_ms,
                    want_histogram,
                    span,
                    cancel,
                    telemetry.as_ref(),
                )
            });
            for outcome in outcomes {
                check_cancel(cancel)?;
                match outcome? {
                    FedHotPass1Outcome::Pruned => {}
                    FedHotPass1Outcome::Matched {
                        rows_scanned: n,
                        hit_count,
                        hist,
                        topk,
                    } => {
                        rows_scanned = rows_scanned.saturating_add(n);
                        hot_total = hot_total.saturating_add(hit_count);
                        for (b, c) in hist {
                            *hot_hist_buckets.entry(b).or_insert(0) += c;
                        }
                        for cand in topk {
                            push_bounded_fed_hot_topk(&mut hot_heap, cand, fetch_k);
                        }
                    }
                }
            }
        }
    }

    // Step 2: Prune + query cold Parquet segments (`normal_cold` pushes top-K & exact summary
    // directly into cold Parquet; when hot already filled `fetch_k` strictly newer than every
    // cold segment, pass `cold_fetch_k = 0` so only the summary count/histogram runs!).
    let (surviving_cold, mut cold_stats) =
        prune_cold_segments(cold_segments, class_uid_hint, (start_ms, end_ms), rbac);
    let effective_byte_budget = result_byte_cap_override
        .unwrap_or_else(nano_spool::query::gear2_duckdb::gear2_max_result_bytes);
    let cold_duckdb_cfg = duckdb_cfg.clone();

    let mut cold_executed = false;
    let mut cold_used_duckdb = false;
    let mut cold_topk_truncated_incomplete = false;
    let mut cold_topk_batches: Vec<RecordBatch> = Vec::new();
    let mut cold_hist_buckets: BTreeMap<i64, u64> = BTreeMap::new();
    let mut cold_exact_total: u64 = 0;
    let mut cold_types: HashMap<String, DataType> = HashMap::new();
    let mut restricted_2004_buf: Vec<(Value, String, i64, u32, String)> = Vec::new();

    if !surviving_cold.is_empty() {
        let mut normal_cold: Vec<ColdSegmentRef> = Vec::new();
        let mut restricted_2004_cold: Vec<ColdSegmentRef> = Vec::new();
        for cref in surviving_cold {
            if cref.class_uid == 2004 {
                if scope.signals_denied()
                    && !cref.source_type_names.is_empty()
                    && cref.source_type_names.values().all(|n| {
                        is_detection_finding_source_name(&n.trim().to_ascii_lowercase())
                    })
                {
                    continue;
                }
                if scope.signals_denied() || scope.is_restricted() {
                    restricted_2004_cold.push(cref.clone());
                    continue;
                }
            }
            normal_cold.push(cref.clone());
        }

        if !normal_cold.is_empty() {
            cold_executed = true;
            if let Some(ref t) = telemetry {
                t.add_stripes_total(normal_cold.len() as u64);
            }
            let hot_beats_all_normal_cold = fetch_k == 0
                || fed_hot_heap_cutoff_ms(&hot_heap, fetch_k).is_some_and(|hot_cut| {
                    normal_cold.iter().all(|c| {
                        c.row_count > 0
                            && c.min_event_time_ms <= c.max_event_time_ms
                            && c.max_event_time_ms < hot_cut
                    })
                });
            let cold_fetch_k = if hot_beats_all_normal_cold { 0 } else { fetch_k };
            let (batches, chist, ctotal, cstats, c_scanned, used_duck, cold_topk_trunc) =
                execute_cold_raw_topk_and_summary(
                    scan_filter,
                    &normal_cold,
                    cold_store,
                    cold_cache_dir,
                    rbac,
                    &cold_duckdb_cfg,
                    lane,
                    start_ms,
                    end_ms,
                    class_uid_hint,
                    cold_fetch_k,
                    want_histogram,
                    span,
                    projected_table_cols,
                    cancel,
                    result_byte_cap_override,
                )?;
            cold_used_duckdb |= used_duck;
            if let Some(ref t) = telemetry {
                let cold_units = (cstats.cold_segments_read as u64).max(1);
                t.record_stripe(c_scanned as u64, 0);
                for _ in 1..cold_units {
                    t.record_stripe(0, 0);
                }
            }
            cold_stats.cold_segments_read += cstats.cold_segments_read;
            cold_stats.cold_cache_hits += cstats.cold_cache_hits;
            cold_stats.cold_remote_fetches += cstats.cold_remote_fetches;
            cold_stats.cold_rows_scanned = cold_stats
                .cold_rows_scanned
                .saturating_add(cstats.cold_rows_scanned);
            cold_stats.cold_rows_matched = cold_stats
                .cold_rows_matched
                .saturating_add(cstats.cold_rows_matched);
            if cstats.truncated {
                cold_stats.truncated = true;
            }
            if let Some(unscanned_max) = cstats.unscanned_cold_max_event_time_ms {
                cold_stats.unscanned_cold_max_event_time_ms = Some(
                    cold_stats
                        .unscanned_cold_max_event_time_ms
                        .map_or(unscanned_max, |prev| prev.max(unscanned_max)),
                );
            }
            rows_scanned = rows_scanned.saturating_add(c_scanned);
            cold_hist_buckets = chist;
            cold_exact_total = ctotal;

            // NEW-P1-07: If the cold top-K read stopped early due to the result byte cap, NEVER
            // drop the truncation signal or silently promote an older hot row over a dropped
            // higher-ranked cold candidate!
            let cold_topk_rows: usize = batches.iter().map(|b| b.num_rows()).sum();
            let expected_cold_rows =
                cold_fetch_k.min(usize::try_from(cold_exact_total).unwrap_or(usize::MAX));
            if cold_fetch_k > 0
                && (cold_topk_trunc || (expected_cold_rows > 0 && cold_topk_rows == 0))
            {
                if cold_topk_rows == 0 && expected_cold_rows > 0 {
                    return Err(format!(
                        "Result byte limit exceeded: cold top-K candidate exceeds max_result_bytes \
                         ({effective_byte_budget} bytes); cannot certify federated top-K ranking \
                         with missing higher-ranked cold candidates"
                    ));
                }
                if cold_topk_rows < expected_cold_rows {
                    cold_topk_truncated_incomplete = true;
                }
            }

            for batch in &batches {
                for f in batch.schema().fields() {
                    let name = f.name().as_str();
                    if is_internal_envelope_disk_col(name)
                        || matches!(name, "source_type_id" | "_ocsf_json")
                    {
                        continue;
                    }
                    if select_all_fields {
                        required_cols.insert(name.to_string());
                    }
                    cold_types
                        .entry(name.to_string())
                        .and_modify(|prev| *prev = unify_arrow_dtype(prev, f.data_type()))
                        .or_insert_with(|| f.data_type().clone());
                }
            }
            cold_topk_batches = batches;
        }

        if !restricted_2004_cold.is_empty() {
            cold_executed = true;
            cold_used_duckdb = true;
            restricted_2004_buf = collect_restricted_2004_cold_rows(
                &restricted_2004_cold,
                cold_store,
                cold_cache_dir,
                &compiled_filter,
                scan_filter,
                rbac,
                scope,
                start_ms,
                end_ms,
                select_all_fields,
                &mut required_cols,
                &mut cold_stats,
                &mut rows_scanned,
                cancel,
            )?;
        }
    }

    check_cancel(cancel)?;

    // Step 3: Exact unified total count + histogram across Hot + Cold + Restricted-2004
    // (ZERO DuckDB tables, ZERO 1M cap, ZERO double-counting!).
    let restricted_total = restricted_2004_buf.len() as u64;
    let total_count = hot_total
        .saturating_add(cold_exact_total)
        .saturating_add(restricted_total);

    let histogram = if want_histogram {
        let mut merged = hot_hist_buckets;
        for (ms, cnt) in cold_hist_buckets {
            *merged.entry(ms).or_insert(0) += cnt;
        }
        for (_, _, ts, _, _) in &restricted_2004_buf {
            let b = ts.div_euclid(span).saturating_mul(span);
            *merged.entry(b).or_insert(0) += 1;
        }
        let raw_buckets: Vec<HistogramBucket> = merged
            .into_iter()
            .filter_map(|(ms, count)| {
                DateTime::<Utc>::from_timestamp_millis(ms)
                    .map(|time| HistogramBucket { time, count })
            })
            .collect();
        Some(super::backend::fill_histogram_gaps_ms(
            raw_buckets,
            start_ms,
            end_ms,
            span,
        ))
    } else {
        None
    };

    // Step 4: Merge <= `fetch_k` hot candidates + <= `fetch_k` cold top-K rows + restricted-2004
    // candidates in Rust (`ORDER BY event_time_ms DESC NULLS LAST LIMIT fetch_k`).
    let logical_cols: Vec<String> = required_cols.into_iter().collect();
    let col_specs = infer_column_specs(
        hot_segments,
        &logical_cols,
        (!cold_types.is_empty()).then_some(&cold_types),
    );
    let array_leaf_cols: HashSet<String> = col_specs
        .iter()
        .filter(|s| s.is_array_leaf)
        .map(|s| s.name.clone())
        .collect();
    let output_col_specs: Vec<ScanColSpec> = match projected_table_cols.filter(|c| !c.is_empty()) {
        Some(cols) => {
            let by_name: HashMap<&str, &ScanColSpec> =
                col_specs.iter().map(|s| (s.name.as_str(), s)).collect();
            cols.iter()
                .map(|c| {
                    by_name
                        .get(c.as_str())
                        .map(|s| (*s).clone())
                        .unwrap_or_else(|| ScanColSpec {
                            name: c.clone(),
                            duckdb_name: c.clone(),
                            dtype: DataType::Utf8,
                            nullable: true,
                            is_array_leaf: false,
                        })
                })
                .collect()
        }
        None => col_specs,
    };

    let mut candidates: Vec<FedMergedCandidate> = Vec::with_capacity(
        hot_heap
            .len()
            .saturating_add(cold_topk_batches.iter().map(|b| b.num_rows()).sum::<usize>())
            .saturating_add(restricted_2004_buf.len()),
    );
    for c in hot_heap {
        candidates.push(FedMergedCandidate {
            event_time_ms: c.event_time_ms,
            source_rank: 0,
            tie_id: None,
            tie_key: (c.seg_idx, c.stripe_idx as usize, c.row_idx as usize),
            source: FedMergedCandidateSource::Hot {
                seg_idx: c.seg_idx,
                stripe_idx: c.stripe_idx,
                row_idx: c.row_idx,
            },
        });
    }
    for (batch_idx, cbatch) in cold_topk_batches.iter().enumerate() {
        for row_idx in 0..cbatch.num_rows() {
            candidates.push(FedMergedCandidate {
                event_time_ms: extract_arrow_batch_event_time_ms(cbatch, row_idx),
                source_rank: 1,
                tie_id: extract_arrow_batch_id(cbatch, row_idx),
                tie_key: (batch_idx, row_idx, 0),
                source: FedMergedCandidateSource::Cold { batch_idx, row_idx },
            });
        }
    }
    for (idx, (_, id, ts, _, _)) in restricted_2004_buf.iter().enumerate() {
        candidates.push(FedMergedCandidate {
            event_time_ms: Some(*ts),
            source_rank: 2,
            tie_id: Some(id.clone()),
            tie_key: (idx, 0, 0),
            source: FedMergedCandidateSource::Restricted2004 { idx },
        });
    }

    candidates.sort_by(|a, b| a.cmp_desc_nulls_last(b));

    // NEW-P1-07: If cold top-K was byte-truncated before scanning ALL overlapping cold files
    // whose `max_event_time_ms` could outrank the returned hot/cold leaders (e.g. File A returned
    // t100 before hitting the byte cap and stopped widening before File B at t200, while Hot held
    // t150/t125), DO NOT certify the merged ranking with `bytes_truncated = false`! Propagate
    // `bytes_truncated = true` AND `ranking_incomplete_byte_cap = true` (emitting a loud
    // `RANKING_INCOMPLETE_BYTE_CAP` warning!).
    // Additionally, when all cold files WERE scanned (`unscanned_cold_max_event_time_ms == None`)
    // and cold top-K stopped early after returning a true global prefix, clip uncertain
    // hot/restricted rows after `last_cold_pos`.
    let mut rows_bytes_capped = false;
    let mut ranking_incomplete_byte_cap = false;
    let unscanned_cold_can_outrank_leaders = cold_stats
        .unscanned_cold_max_event_time_ms
        .is_some_and(|unscanned_max| {
            fetch_k > 0
                && (candidates.len() < fetch_k
                    || candidates[fetch_k - 1]
                        .event_time_ms
                        .is_none_or(|t| t <= unscanned_max))
        });
    if unscanned_cold_can_outrank_leaders {
        rows_bytes_capped = true;
        ranking_incomplete_byte_cap = true;
    }
    if cold_topk_truncated_incomplete {
        if let Some(last_cold_pos) = candidates
            .iter()
            .rposition(|c| matches!(c.source, FedMergedCandidateSource::Cold { .. }))
        {
            if last_cold_pos + 1 < fetch_k {
                candidates.truncate(last_cold_pos + 1);
                rows_bytes_capped = true;
            }
        } else {
            return Err(format!(
                "Result byte limit exceeded: cold top-K candidate exceeds max_result_bytes \
                 ({effective_byte_budget} bytes); cannot certify federated top-K ranking"
            ));
        }
    }
    candidates.truncate(fetch_k);

    // Step 5 (Pass 2 Targeted Late Materialization, bounded incremental chunks):
    // Hydrate winning rows in bounded chunks of `64`, charging `byte_budget` incrementally so
    // wide results stop hydrating early once capped (zero wasted Pass-2 I/O on large `fetch_k`!)
    // and moving cold rows via `.take()` instead of cloning.
    const HYDRATE_CHUNK_ROWS: usize = 64;
    let byte_budget = effective_byte_budget;
    let win_len = candidates.len();
    let mut rows = Vec::with_capacity(win_len.min(HYDRATE_CHUNK_ROWS));
    let mut row_bytes = 0usize;
    let mut cold_json_cache: Vec<Option<Vec<Option<Value>>>> = vec![None; cold_topk_batches.len()];

    'hydrate_chunks: for chunk in candidates.chunks(HYDRATE_CHUNK_ROWS) {
        check_cancel(cancel)?;
        let chunk_len = chunk.len();
        let mut chunk_slots: Vec<Option<Value>> = vec![None; chunk_len];

        let mut hot_by_stripe: BTreeMap<(usize, u32), Vec<(usize, u32)>> = BTreeMap::new();
        let mut cold_by_batch: BTreeMap<usize, Vec<(usize, usize)>> = BTreeMap::new();
        let mut restricted_winners: Vec<(usize, usize)> = Vec::new();

        for (local_pos, cand) in chunk.iter().enumerate() {
            match cand.source {
                FedMergedCandidateSource::Hot {
                    seg_idx,
                    stripe_idx,
                    row_idx,
                } => {
                    hot_by_stripe
                        .entry((seg_idx, stripe_idx))
                        .or_default()
                        .push((local_pos, row_idx));
                }
                FedMergedCandidateSource::Cold { batch_idx, row_idx } => {
                    cold_by_batch
                        .entry(batch_idx)
                        .or_default()
                        .push((local_pos, row_idx));
                }
                FedMergedCandidateSource::Restricted2004 { idx } => {
                    restricted_winners.push((local_pos, idx));
                }
            }
        }

        // 5a. Hydrate winning hot stripes referenced by this chunk.
        for ((seg_idx, stripe_idx), items) in hot_by_stripe {
            check_cancel(cancel)?;
            let seg = &hot_segments[seg_idx];
            let s_dir = &seg.footer().stripes[stripe_idx as usize];
            let mut phys_cols: BTreeSet<String> = BTreeSet::new();
            let mut arr_paths: BTreeSet<String> = BTreeSet::new();
            for spec in &output_col_specs {
                push_physical_cols_for_logical(&spec.name, seg, s_dir, None, &mut phys_cols);
                push_array_paths_for_logical(&spec.name, s_dir, &mut arr_paths);
                if needs_unmapped_tail_for_logical(&spec.name, seg, s_dir) {
                    phys_cols.insert(UNMAPPED_TAIL_COLUMN.to_string());
                }
            }
            let batch = if phys_cols.is_empty() {
                StripeBatch {
                    stripe_idx: s_dir.stripe_idx,
                    row_start: s_dir.row_start,
                    row_count: s_dir.row_count as usize,
                    columns: BTreeMap::new(),
                }
            } else {
                let refs: Vec<&str> = phys_cols.iter().map(String::as_str).collect();
                seg.read_stripe_columns(s_dir.stripe_idx, &refs)
                    .map_err(|e| format!("federated hot hydration read failed: {e}"))?
            };
            let mut arrays: HashMap<String, ArrayStructStripe> = HashMap::new();
            for norm in arr_paths {
                let loaded = seg
                    .read_array_struct_stripe(s_dir.stripe_idx, &norm)
                    .map_err(|e| format!("federated hot array hydration failed ({norm}): {e}"))?;
                arrays.insert(norm, loaded);
            }
            let (single_st, row_sts) = build_row_source_type_lookup(seg, s_dir.stripe_idx);
            let view = PushdownStripeView::new(
                &batch,
                &arrays,
                seg.ocsf_version(),
                seg.class_uid(),
                single_st,
                row_sts.as_deref(),
                output_col_specs.iter().map(|s| s.name.as_str()),
            );
            let win_row_indices: Vec<u32> = items.iter().map(|&(_, r)| r).collect();
            let rb = build_stripe_record_batch_with_row_addr(
                &view,
                &output_col_specs,
                &win_row_indices,
                false,
                None,
            )?;
            let (_, json_rows) = arrow_batches_to_json_rows_with_array_leaves(
                std::slice::from_ref(&rb),
                win_row_indices.len(),
                select_all_fields,
                false,
                &array_leaf_cols,
            );
            for ((local_pos, _), val) in items.into_iter().zip(json_rows) {
                chunk_slots[local_pos] = Some(val);
            }
        }

        // 5b. Align & convert referenced cold batches lazily and move winners with `.take()`.
        for (batch_idx, items) in cold_by_batch {
            check_cancel(cancel)?;
            if cold_json_cache[batch_idx].is_none() {
                let cbatch = &cold_topk_batches[batch_idx];
                let aligned = align_arrow_batch_to_schema(cbatch, &output_col_specs, false)?;
                let (_, json_rows) = arrow_batches_to_json_rows_with_array_leaves(
                    std::slice::from_ref(&aligned),
                    aligned.num_rows(),
                    select_all_fields,
                    false,
                    &array_leaf_cols,
                );
                cold_json_cache[batch_idx] = Some(json_rows.into_iter().map(Some).collect());
            }
            if let Some(ref mut cached_rows) = cold_json_cache[batch_idx] {
                for (local_pos, row_idx) in items {
                    if let Some(slot) = cached_rows.get_mut(row_idx) {
                        chunk_slots[local_pos] = slot.take();
                    }
                }
            }
        }

        // 5c. Convert winning restricted-2004 cold rows for this chunk.
        if !restricted_winners.is_empty() {
            check_cancel(cancel)?;
            let winning_2004: Vec<(Value, String, i64, u32, String)> = restricted_winners
                .iter()
                .map(|&(_, idx)| restricted_2004_buf[idx].clone())
                .collect();
            let rb = build_cold_json_record_batch(&winning_2004, &output_col_specs, false)?;
            let (_, json_rows) = arrow_batches_to_json_rows_with_array_leaves(
                std::slice::from_ref(&rb),
                winning_2004.len(),
                select_all_fields,
                false,
                &array_leaf_cols,
            );
            for ((local_pos, _), val) in restricted_winners.into_iter().zip(json_rows) {
                chunk_slots[local_pos] = Some(val);
            }
        }

        // 5d. Enforce ONE hard `byte_budget` after hydration with NO first-row exemption (P2-09):
        // stop hydrating remaining chunks immediately once capped, and fail explicitly below if
        // even rank #1 exceeds `byte_budget`.
        for row in chunk_slots.into_iter().flatten() {
            let cost = json_value_cost(&row);
            if byte_budget > 0 && row_bytes.saturating_add(cost) > byte_budget {
                rows_bytes_capped = true;
                break 'hydrate_chunks;
            }
            row_bytes = row_bytes.saturating_add(cost);
            rows.push(row);
        }
    }
    drop(cold_json_cache);
    drop(restricted_2004_buf);
    drop(cold_topk_batches);

    // P2-09 / NEW-P1-07: If even the top-ranked matching row exceeds `byte_budget`, return an
    // explicit size-limit error rather than emitting an oversized row or a silent 0-row page.
    if rows_bytes_capped && rows.is_empty() && win_len > 0 {
        return Err(format!(
            "Result byte limit exceeded: top-ranked matching row exceeds max_result_bytes \
             ({byte_budget} bytes); project fewer columns with `| table` or increase the result byte budget"
        ));
    }

    let columns = if rows.is_empty() {
        Vec::new()
    } else {
        result_column_names(
            output_col_specs.into_iter().map(|s| s.name).collect(),
            select_all_fields,
        )
    };
    let executed_gear = if !cold_executed {
        nano_spool::query::EXECUTED_GEAR_GEAR1_RUST.to_string()
    } else if cold_used_duckdb {
        "gear1-rust+cold-duckdb".to_string()
    } else {
        nano_spool::query::cold_parquet_gear1::EXECUTED_GEAR_GEAR1_COLD_PARQUET.to_string()
    };
    let generated_sql = format!(
        "-- federated bounded top-K (limit={fetch_k}, hot_segments={}, cold_segments={}, zero DuckDB hot spill)",
        hot_segments.len(),
        cold_segments.len()
    );

    Ok(SinglePassFederatedRawResult {
        columns,
        rows,
        total_count,
        histogram,
        rows_scanned,
        executed_gear,
        generated_sql,
        cold_stats,
        truncated: rows_bytes_capped,
        bytes_truncated: rows_bytes_capped,
        ranking_incomplete_byte_cap,
    })
}

fn collect_flattened_json_keys(
    val: &Value,
    prefix: &str,
    out: &mut BTreeSet<String>,
    depth: usize,
) {
    if depth > 6 || out.len() >= 192 {
        return;
    }
    if let Value::Object(map) = val {
        for (k, v) in map {
            if matches!(k.as_str(), "ingest_time_ms" | "_json_meta") {
                continue;
            }
            let full = if prefix.is_empty() {
                k.clone()
            } else {
                format!("{prefix}.{k}")
            };
            match v {
                Value::Object(_) => collect_flattened_json_keys(v, &full, out, depth + 1),
                Value::Null => {}
                _ => {
                    out.insert(full);
                }
            }
        }
    }
}

fn build_stripe_record_batch_with_row_addr(
    view: &PushdownStripeView<'_>,
    col_specs: &[ScanColSpec],
    hits: &[u32],
    needs_all_text: bool,
    row_addr_prefix: Option<(usize, u32)>,
) -> Result<RecordBatch, String> {
    let cap = col_specs.len() + usize::from(needs_all_text);
    if cap == 0 {
        return Err("failed building Arrow stripe batch: cannot build RecordBatch with 0 columns".to_string());
    }
    let mut fields: Vec<Field> = Vec::with_capacity(cap);
    let mut arrays: Vec<ArrayRef> = Vec::with_capacity(cap);
    let mut ip_buf = [0u8; 15];

    for spec in col_specs {
        if spec.name == ROW_ADDR_COL {
            let (seg_idx, stripe_idx) = row_addr_prefix.unwrap_or((0, 0));
            let mut v = Vec::with_capacity(hits.len());
            for &r in hits {
                v.push(encode_row_addr(seg_idx, stripe_idx, r));
            }
            fields.push(Field::new(spec.duckdb_name.clone(), DataType::UInt64, false));
            arrays.push(Arc::new(UInt64Array::from(v)));
            continue;
        }
        match (&spec.dtype, spec.nullable) {
            (DataType::Int64, false) => {
                let mut v = Vec::with_capacity(hits.len());
                for &r in hits {
                    v.push(view.resolve_opt_i64(&spec.name, r as usize).unwrap_or(0));
                }
                fields.push(Field::new(spec.duckdb_name.clone(), DataType::Int64, false));
                arrays.push(Arc::new(Int64Array::from(v)));
            }
            (DataType::Int64, true) => {
                let mut v = Vec::with_capacity(hits.len());
                for &r in hits {
                    v.push(view.resolve_opt_i64(&spec.name, r as usize));
                }
                fields.push(Field::new(spec.duckdb_name.clone(), DataType::Int64, true));
                arrays.push(Arc::new(Int64Array::from(v)));
            }
            (DataType::UInt64, false) => {
                let mut v = Vec::with_capacity(hits.len());
                for &r in hits {
                    v.push(view.resolve_opt_u64(&spec.name, r as usize).unwrap_or(0));
                }
                fields.push(Field::new(spec.duckdb_name.clone(), DataType::UInt64, false));
                arrays.push(Arc::new(UInt64Array::from(v)));
            }
            (DataType::UInt64, true) => {
                let mut v = Vec::with_capacity(hits.len());
                for &r in hits {
                    v.push(view.resolve_opt_u64(&spec.name, r as usize));
                }
                fields.push(Field::new(spec.duckdb_name.clone(), DataType::UInt64, true));
                arrays.push(Arc::new(UInt64Array::from(v)));
            }
            (DataType::Float64, _) => {
                let mut v = Vec::with_capacity(hits.len());
                for &r in hits {
                    v.push(view.resolve_opt_f64(&spec.name, r as usize));
                }
                fields.push(Field::new(spec.duckdb_name.clone(), DataType::Float64, true));
                arrays.push(Arc::new(Float64Array::from(v)));
            }
            (DataType::Boolean, _) => {
                let mut v = Vec::with_capacity(hits.len());
                for &r in hits {
                    v.push(view.resolve_opt_bool(&spec.name, r as usize));
                }
                fields.push(Field::new(spec.duckdb_name.clone(), DataType::Boolean, true));
                arrays.push(Arc::new(BooleanArray::from(v)));
            }
            _ => {
                // Stream directly into Arrow `StringBuilder` from `DictStrings` / `Ipv4` / `String`
                // / constant scalars without allocating an intermediate `Vec<String>` (`CP-4` + `CP-7`)!
                let mut builder = StringBuilder::with_capacity(
                    hits.len(),
                    hits.len().saturating_mul(16),
                );
                if let Some(const_str) = view.resolve_constant_scalar(&spec.name) {
                    for _ in hits {
                        builder.append_value(const_str);
                    }
                } else if let Some(col) = view.resolve_direct_nonpoly_column(&spec.name) {
                    let all_present = col.presence.all_true();
                    match &col.values {
                        ColumnValues::DictStrings { dict, codes } => {
                            for &r in hits {
                                let ri = r as usize;
                                if all_present || col.presence.get(ri) {
                                    let s = codes
                                        .get(ri)
                                        .and_then(|&c| dict.get(c as usize))
                                        .map(|s| s.as_str())
                                        .unwrap_or("");
                                    builder.append_value(s);
                                } else {
                                    builder.append_value("");
                                }
                            }
                        }
                        ColumnValues::Ipv4(ips) => {
                            for &r in hits {
                                let ri = r as usize;
                                if (all_present || col.presence.get(ri)) && ri < ips.len() {
                                    builder.append_value(format_ipv4_buf(ips[ri], &mut ip_buf));
                                } else {
                                    builder.append_value("");
                                }
                            }
                        }
                        ColumnValues::String(vals) => {
                            for &r in hits {
                                let ri = r as usize;
                                if all_present || col.presence.get(ri) {
                                    builder.append_value(
                                        vals.get(ri).map(|s| s.as_str()).unwrap_or(""),
                                    );
                                } else {
                                    builder.append_value("");
                                }
                            }
                        }
                        _ => {
                            for &r in hits {
                                let cow = view.resolve_scalar_cow(&spec.name, r as usize);
                                builder.append_value(cow.as_ref());
                            }
                        }
                    }
                } else {
                    for &r in hits {
                        let cow = view.resolve_scalar_cow(&spec.name, r as usize);
                        builder.append_value(cow.as_ref());
                    }
                }
                fields.push(Field::new(spec.duckdb_name.clone(), DataType::Utf8, false));
                arrays.push(Arc::new(builder.finish()));
            }
        }
    }

    if needs_all_text {
        let mut builder =
            StringBuilder::with_capacity(hits.len(), hits.len().saturating_mul(64));
        let mut row_leaves: Vec<String> = Vec::new();
        for &r in hits {
            row_leaves.clear();
            let ri = r as usize;
            for (name, cdata) in &view.batch.columns {
                if name == "_id" || name == "event_time_ms" || name == "ingest_time_ms" {
                    continue;
                }
                if !cdata.is_present(ri) {
                    continue;
                }
                if name == UNMAPPED_TAIL_COLUMN || name == "_json_meta" {
                    if let Some(raw) = cdata.as_str(ri) {
                        if let Ok(parsed) = serde_json::from_str::<Value>(raw) {
                            collect_json_leaf_values(&parsed, &mut row_leaves);
                        } else if !raw.is_empty() {
                            row_leaves.push(raw.to_string());
                        }
                    }
                    continue;
                }
                if let Some(s) = cdata.as_str(ri) {
                    if !s.is_empty() {
                        row_leaves.push(s.to_string());
                    }
                } else if let Some(ips) = cdata.as_ipv4() {
                    if let Some(&ip) = ips.get(ri) {
                        row_leaves.push(format_ipv4_buf(ip, &mut ip_buf).to_string());
                    }
                } else {
                    let s = cdata.value_as_string(ri);
                    if !s.is_empty() {
                        row_leaves.push(s);
                    }
                }
            }
            for arr in view.arrays.values() {
                let range = arr.row_leaf_range(ri);
                for leaf_idx in range {
                    for leaf_col in arr.columns.keys() {
                        let s = arr.get_value_as_string(leaf_col, leaf_idx);
                        if !s.is_empty() {
                            row_leaves.push(s);
                        }
                    }
                }
            }
            let json_arr =
                serde_json::to_string(&row_leaves).unwrap_or_else(|_| "[]".to_string());
            builder.append_value(&json_arr);
        }
        fields.push(Field::new("_all_text_leaves".to_string(), DataType::Utf8, false));
        arrays.push(Arc::new(builder.finish()));
    }

    let schema = Arc::new(Schema::new(fields));
    RecordBatch::try_new(schema, arrays)
        .map_err(|e| format!("failed building Arrow stripe batch: {e}"))
}

fn extract_json_array_leaf_canonical(doc: &Value, path: &str) -> Option<String> {
    let clean = path.replace("[]", "");
    if clean.is_empty() {
        return None;
    }
    let vals =
        CompatAdapter::extract_values_from_json(doc, &clean, OcsfVersion::V1_9, 0, None);
    match vals.len() {
        0 => None,
        1 => Some(vals.into_iter().next().unwrap()),
        _ => Some(serde_json::to_string(&vals).unwrap_or_default()),
    }
}

pub(super) fn build_cold_json_record_batch(
    rows: &[(Value, String, i64, u32, String)],
    col_specs: &[ScanColSpec],
    needs_all_text: bool,
) -> Result<RecordBatch, String> {
    let mut bufs: Vec<(String, ColumnBuffer)> =
        Vec::with_capacity(col_specs.len() + usize::from(needs_all_text));

    for spec in col_specs {
        let extract_val = |idx: usize| -> Option<Cow<'_, Value>> {
            let (doc, _, _, _, _) = &rows[idx];
            if let Some(v) = doc.get(&spec.name).or_else(|| json_get_path(doc, &spec.name)) {
                if !v.is_null() && v.as_str() != Some("") {
                    return Some(Cow::Borrowed(v));
                }
            }
            let mut owned = extract_json_values_owned(doc, &spec.name);
            if owned.is_empty() && CompatAdapter::is_bare_unmapped_fallback_eligible(&spec.name) {
                owned = extract_json_values_owned(doc, &format!("unmapped.{}", spec.name));
            }
            let non_null: Vec<Value> = owned.into_iter().filter(|v| !v.is_null()).collect();
            match non_null.len() {
                0 => doc
                    .get(&spec.name)
                    .or_else(|| json_get_path(doc, &spec.name))
                    .map(Cow::Borrowed),
                1 => Some(Cow::Owned(non_null.into_iter().next().unwrap())),
                _ => Some(Cow::Owned(Value::Array(non_null))),
            }
        };
        let buf = match (&spec.dtype, spec.nullable) {
            (DataType::Int64, false) => {
                let mut v = Vec::with_capacity(rows.len());
                for (i, (_, _, ts, cls, _)) in rows.iter().enumerate() {
                    let n = if spec.name == "event_time_ms" {
                        *ts
                    } else if spec.name == "class_uid" {
                        *cls as i64
                    } else {
                        extract_val(i).as_deref().and_then(val_to_i64).unwrap_or(0)
                    };
                    v.push(n);
                }
                ColumnBuffer::Int64(v)
            }
            (DataType::Int64, true) => {
                let mut v = Vec::with_capacity(rows.len());
                for i in 0..rows.len() {
                    v.push(extract_val(i).as_deref().and_then(val_to_i64));
                }
                ColumnBuffer::OptInt64(v)
            }
            (DataType::UInt64, _) => {
                let mut v = Vec::with_capacity(rows.len());
                for i in 0..rows.len() {
                    v.push(extract_val(i).as_deref().and_then(val_to_u64));
                }
                ColumnBuffer::OptUInt64(v)
            }
            (DataType::Float64, _) => {
                let mut v = Vec::with_capacity(rows.len());
                for i in 0..rows.len() {
                    v.push(extract_val(i).as_deref().and_then(val_to_f64));
                }
                ColumnBuffer::OptFloat64(v)
            }
            (DataType::Boolean, _) => {
                let mut v = Vec::with_capacity(rows.len());
                for i in 0..rows.len() {
                    v.push(extract_val(i).as_deref().and_then(Value::as_bool));
                }
                ColumnBuffer::OptBool(v)
            }
            _ => {
                let mut v = Vec::with_capacity(rows.len());
                for (i, (doc, id, _, _, st)) in rows.iter().enumerate() {
                    let s = if spec.name == "_id" {
                        id.clone()
                    } else if spec.name == "source_type" {
                        st.clone()
                    } else if let Some(val) = extract_val(i) {
                        json_value_to_canonical_string(val.as_ref())
                    } else {
                        extract_json_array_leaf_canonical(doc, &spec.name).unwrap_or_default()
                    };
                    v.push(s);
                }
                ColumnBuffer::Utf8(v)
            }
        };
        bufs.push((spec.duckdb_name.clone(), buf));
    }

    if needs_all_text {
        let mut leaves = Vec::with_capacity(rows.len());
        let mut row_leaves: Vec<String> = Vec::new();
        for (doc, _, _, _, st) in rows {
            row_leaves.clear();
            collect_json_leaf_values(doc, &mut row_leaves);
            if !st.is_empty() {
                row_leaves.push(st.clone());
            }
            leaves.push(serde_json::to_string(&row_leaves).unwrap_or_else(|_| "[]".to_string()));
        }
        bufs.push(("_all_text_leaves".to_string(), ColumnBuffer::Utf8(leaves)));
    }

    build_arrow_batch(bufs).map_err(|e| format!("failed building cold Arrow batch: {e}"))
}

/// Extract scalar leaf values from a JSON document (strings, numbers, booleans) WITHOUT exposing
/// JSON object keys, so `_all_text_leaves` matches per-leaf identically to Gear-1 and never
/// produces cross-field glob matches or key-name false positives.
fn collect_json_leaf_values(val: &Value, out: &mut Vec<String>) {
    match val {
        Value::Null => {}
        Value::String(s) => {
            if !s.is_empty() {
                out.push(s.clone());
            }
        }
        Value::Bool(b) => out.push(if *b { "true".to_string() } else { "false".to_string() }),
        Value::Number(n) => out.push(n.to_string()),
        Value::Array(arr) => {
            for item in arr {
                collect_json_leaf_values(item, out);
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                collect_json_leaf_values(v, out);
            }
        }
    }
}

// ============================================================================
// DuckDB SQL CTE Compiler (Rich SIEM Functions + Aggs + Predicates)
// ============================================================================

pub(super) struct CompiledDuckDbSql {
    pub(super) sql: String,
    pub(super) output_cols: Vec<String>,
    pub(super) output_array_leaf_cols: HashSet<String>,
    pub(super) output_duckdb_to_logical: HashMap<String, String>,
    pub(super) is_aggregated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SqlValType {
    Str,
    Int,
    Float,
    Bool,
    List,
}

pub(super) fn dtype_to_sql_val_type(dt: &DataType) -> SqlValType {
    match dt {
        DataType::Int8
        | DataType::Int16
        | DataType::Int32
        | DataType::Int64
        | DataType::UInt8
        | DataType::UInt16
        | DataType::UInt32
        | DataType::UInt64 => SqlValType::Int,
        DataType::Float32 | DataType::Float64 => SqlValType::Float,
        DataType::Boolean => SqlValType::Bool,
        DataType::List(_) | DataType::LargeList(_) => SqlValType::List,
        _ => SqlValType::Str,
    }
}

pub(super) struct SqlCompileState {
    pub(super) now_ms: i64,
    pub(super) start_ms: Option<i64>,
    pub(super) end_ms: Option<i64>,
    pub(super) class_uid_hint: Option<u32>,
    pub(super) cur_cols: Vec<String>,
    pub(super) cur_types: HashMap<String, SqlValType>,
    pub(super) array_leaf_cols: HashSet<String>,
    pub(super) derived_fields: BTreeSet<String>,
    pub(super) agg_alias_by_call: HashMap<String, String>,
    pub(super) time_bucket_aliases: HashSet<String>,
    /// Aggregated output columns holding an epoch-ms event time (`earliest()` / `latest()` /
    /// `min(_time)` / `max(_time)`). Kept as BIGINT through later stages (so `eval dur=last-first`
    /// and `where` stay numeric) and formatted as RFC3339 only in the FINAL projection, matching
    /// the in-memory `compute_rich_aggregation` output (NAN-6140).
    pub(super) epoch_ms_cols: HashSet<String>,
    /// Mapping from original case-sensitive logical OCSF field name (e.g. `"unmapped.AUID"`) to
    /// its disambiguated DuckDB column name (`"unmapped.AUID_2"`) when a case-collision occurred.
    pub(super) logical_to_duckdb: HashMap<String, String>,
    /// Reverse mapping from disambiguated DuckDB column name (`"unmapped.AUID_2"`) back to the
    /// original case-sensitive logical OCSF field name (`"unmapped.AUID"`) for JSON output.
    pub(super) duckdb_to_logical: HashMap<String, String>,
}

impl SqlCompileState {
    pub(super) fn logical_name<'a>(&'a self, duckdb_col: &'a str) -> &'a str {
        self.duckdb_to_logical
            .get(duckdb_col)
            .map(String::as_str)
            .unwrap_or(duckdb_col)
    }

    pub(super) fn resolve_col(&self, field: &str) -> String {
        let trimmed = field.trim();
        if self.time_bucket_aliases.contains(trimmed) && self.has_col("_time_bucket_ms") {
            return "_time_bucket_ms".to_string();
        }
        if self.derived_fields.contains(trimmed)
            || self.cur_cols.iter().any(|c| c == trimmed)
        {
            return trimmed.to_string();
        }
        if let Some(mapped) = self.logical_to_duckdb.get(trimmed) {
            if self.cur_cols.iter().any(|c| c == mapped) {
                return mapped.clone();
            }
        }
        if let Some(alias) = self.agg_alias_by_call.get(trimmed) {
            return alias.clone();
        }
        map_udm_to_ocsf_field_for_class(trimmed, self.class_uid_hint).into_owned()
    }

    pub(super) fn resolve_filter_candidates(&self, field: &str) -> Vec<String> {
        let trimmed = field.trim();
        if self.derived_fields.contains(trimmed) || self.has_col(trimmed) {
            return vec![trimmed.to_string()];
        }
        if let Some(mapped) = self.logical_to_duckdb.get(trimmed) {
            if self.has_col(mapped) {
                return vec![mapped.clone()];
            }
        }
        udm_filter_candidate_fields(trimmed, self.class_uid_hint)
            .into_iter()
            .map(|c| {
                let s = c.into_owned();
                if let Some(mapped) = self.logical_to_duckdb.get(&s) {
                    if self.has_col(mapped) {
                        return mapped.clone();
                    }
                }
                s
            })
            .collect()
    }

    pub(super) fn resolve_sort_col(&self, field: &str) -> String {
        let trimmed = field.trim();
        if self.time_bucket_aliases.contains(trimmed) && self.has_col("_time_bucket_ms") {
            return "_time_bucket_ms".to_string();
        }
        if let Some(alias) = self.agg_alias_by_call.get(trimmed) {
            return alias.clone();
        }
        self.resolve_col(trimmed)
    }

    pub(super) fn col_type(&self, col: &str) -> SqlValType {
        self.cur_types.get(col).copied().unwrap_or(SqlValType::Str)
    }

    pub(super) fn has_col(&self, col: &str) -> bool {
        self.cur_cols.iter().any(|c| c == col)
    }

    pub(super) fn should_coalesce_action_with_activity_name(&self, col: &str) -> bool {
        col == "action" && !self.derived_fields.contains("action") && self.has_col("activity_name")
    }

    pub(super) fn col_ref_sql_qualified(&self, col: &str, qualifier: Option<&str>) -> String {
        let q_col = |name: &str| match qualifier {
            Some(alias) => format!("{alias}.{}", quote_ident(name)),
            None => quote_ident(name),
        };
        if self.should_coalesce_action_with_activity_name(col) {
            let act_v = format!("COALESCE(CAST({} AS VARCHAR), '')", q_col("activity_name"));
            if self.has_col("action") {
                return format!(
                    "COALESCE(NULLIF(CAST({} AS VARCHAR), ''), {act_v})",
                    q_col("action")
                );
            }
            return act_v;
        }
        if self.has_col(col) {
            q_col(col)
        } else {
            "''".to_string()
        }
    }

    pub(super) fn col_ref_sql(&self, col: &str) -> String {
        self.col_ref_sql_qualified(col, None)
    }

    pub(super) fn col_as_varchar_sql(&self, col: &str) -> String {
        if self.should_coalesce_action_with_activity_name(col) {
            return self.col_ref_sql(col);
        }
        if !self.has_col(col) {
            return "''".to_string();
        }
        let q = quote_ident(col);
        match self.col_type(col) {
            SqlValType::Str => format!("COALESCE({q}, '')"),
            _ => format!("COALESCE(CAST({q} AS VARCHAR), '')"),
        }
    }

    pub(super) fn col_as_opt_double_sql(&self, col: &str) -> String {
        if !self.has_col(col) {
            return "CAST(NULL AS DOUBLE)".to_string();
        }
        let q = quote_ident(col);
        match self.col_type(col) {
            SqlValType::Bool => format!("(CASE WHEN {q} IS NULL THEN NULL WHEN {q} THEN 1.0 ELSE 0.0 END)"),
            SqlValType::Int | SqlValType::Float => format!("CAST({q} AS DOUBLE)"),
            _ => format!("TRY_CAST({q} AS DOUBLE)"),
        }
    }

    pub(super) fn col_non_empty_sql(&self, col: &str) -> String {
        if self.should_coalesce_action_with_activity_name(col) {
            return format!("NULLIF({}, '')", self.col_ref_sql(col));
        }
        if !self.has_col(col) {
            return "CAST(NULL AS VARCHAR)".to_string();
        }
        let q = quote_ident(col);
        match self.col_type(col) {
            SqlValType::Str => format!("NULLIF({q}, '')"),
            _ => q,
        }
    }
}

pub(super) struct StageLoopOut {
    pub(super) prev_rel: String,
    pub(super) is_aggregated: bool,
    pub(super) has_prior_order: bool,
    pub(super) page_offset_applied: bool,
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_arguments)]
fn compile_duckdb_pipeline_with_opts(
    base_rel: &str,
    input_cols: &[String],
    input_types: &HashMap<String, DataType>,
    input_array_leaf_cols: &HashSet<String>,
    stages: &[Command],
    now_ms: i64,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
    class_uid_hint: Option<u32>,
    outer_limit: Option<usize>,
    late_mat_narrow_output: bool,
) -> Result<CompiledDuckDbSql, String> {
    compile_duckdb_pipeline_paged(
        base_rel,
        input_cols,
        input_types,
        input_array_leaf_cols,
        stages,
        now_ms,
        start_ms,
        end_ms,
        class_uid_hint,
        outer_limit,
        late_mat_narrow_output,
        0,
    )
}

/// [`compile_duckdb_pipeline_with_opts`] applying `page_offset` as `OFFSET` on the pipeline's
/// FINAL `sort` stage (fused `ORDER BY ... LIMIT n OFFSET m`). A non-zero `page_offset` is only
/// valid when the last stage (after `sort`+`head` fusion) is a `sort`; anything else is refused
/// rather than silently returning an unordered page.
#[allow(clippy::too_many_arguments)]
fn compile_duckdb_pipeline_paged(
    base_rel: &str,
    input_cols: &[String],
    input_types: &HashMap<String, DataType>,
    input_array_leaf_cols: &HashSet<String>,
    stages: &[Command],
    now_ms: i64,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
    class_uid_hint: Option<u32>,
    outer_limit: Option<usize>,
    late_mat_narrow_output: bool,
    page_offset: usize,
) -> Result<CompiledDuckDbSql, String> {
    let empty_l2d = HashMap::new();
    let empty_d2l = HashMap::new();
    compile_duckdb_pipeline_paged_with_aliases(
        base_rel,
        input_cols,
        input_types,
        input_array_leaf_cols,
        &empty_l2d,
        &empty_d2l,
        stages,
        now_ms,
        start_ms,
        end_ms,
        class_uid_hint,
        outer_limit,
        late_mat_narrow_output,
        page_offset,
    )
}

#[allow(clippy::too_many_arguments)]
fn compile_duckdb_pipeline_paged_with_aliases(
    base_rel: &str,
    input_cols: &[String],
    input_types: &HashMap<String, DataType>,
    input_array_leaf_cols: &HashSet<String>,
    logical_to_duckdb: &HashMap<String, String>,
    duckdb_to_logical: &HashMap<String, String>,
    stages: &[Command],
    now_ms: i64,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
    class_uid_hint: Option<u32>,
    outer_limit: Option<usize>,
    late_mat_narrow_output: bool,
    page_offset: usize,
) -> Result<CompiledDuckDbSql, String> {
    let cur_types: HashMap<String, SqlValType> = input_types
        .iter()
        .map(|(k, dt)| (k.clone(), dtype_to_sql_val_type(dt)))
        .collect();
    let mut array_leaf_cols = input_array_leaf_cols.clone();
    for col in input_cols {
        if cur_types.get(col).copied() == Some(SqlValType::Str)
            && (col == "unmapped"
                || col.starts_with("unmapped.")
                || col == "ext"
                || col.starts_with("ext.")
                || CompatAdapter::is_bare_unmapped_fallback_eligible(col))
        {
            array_leaf_cols.insert(col.clone());
        }
    }
    let mut st = SqlCompileState {
        now_ms,
        start_ms,
        end_ms,
        class_uid_hint,
        cur_cols: input_cols.to_vec(),
        cur_types,
        array_leaf_cols,
        derived_fields: BTreeSet::new(),
        agg_alias_by_call: HashMap::new(),
        time_bucket_aliases: HashSet::new(),
        epoch_ms_cols: HashSet::new(),
        logical_to_duckdb: logical_to_duckdb.clone(),
        duckdb_to_logical: duckdb_to_logical.clone(),
    };

    if page_offset > 0 && !matches!(stages.last(), Some(Command::Sort { .. } | Command::Head { .. })) {
        return Err("page OFFSET pushdown requires a trailing `sort` (+ `head`) stage".to_string());
    }

    if stages.is_empty() {
        let visible: Vec<String> = st
            .cur_cols
            .iter()
            .filter(|c| c.as_str() != "_all_text_leaves")
            .cloned()
            .collect();
        let proj = if visible.is_empty() {
            "*".to_string()
        } else {
            visible
                .iter()
                .map(|c| quote_ident(c))
                .collect::<Vec<_>>()
                .join(", ")
        };
        return Ok(CompiledDuckDbSql {
            sql: format!("SELECT {proj} FROM {base_rel}"),
            output_cols: visible,
            output_array_leaf_cols: st.array_leaf_cols,
            output_duckdb_to_logical: st.duckdb_to_logical,
            is_aggregated: false,
        });
    }

    let mut ctes: Vec<String> = Vec::new();
    let loop_out = compile_duckdb_stage_sequence(
        &mut st,
        base_rel,
        "_p",
        stages,
        page_offset,
        &mut ctes,
        &mut |_, _, _, _, _, _| {
            Err("Unresolved IN subsearch cannot run in DuckDB pushdown".to_string())
        },
        &mut |_, _, _, cmd, _, _| {
            Err(format!("Command `{cmd:?}` not supported in single-branch DuckDB pushdown"))
        },
    )?;
    let prev_rel = loop_out.prev_rel;
    let is_aggregated = loop_out.is_aggregated;
    let page_offset_applied = loop_out.page_offset_applied;

    let visible: Vec<String> = if late_mat_narrow_output {
        let mut out = Vec::with_capacity(1 + st.derived_fields.len());
        if st.has_col(ROW_ADDR_COL) {
            out.push(ROW_ADDR_COL.to_string());
        }
        for c in &st.cur_cols {
            if c != ROW_ADDR_COL
                && c != "_all_text_leaves"
                && st.derived_fields.contains(c)
            {
                out.push(c.clone());
            }
        }
        out
    } else {
        st.cur_cols
            .iter()
            .filter(|c| c.as_str() != "_all_text_leaves")
            .cloned()
            .collect()
    };
    let has_epoch_out = is_aggregated
        && visible
            .iter()
            .any(|c| st.epoch_ms_cols.contains(c) && st.col_type(c) == SqlValType::Int);
    let final_proj = if has_epoch_out {
        visible
            .iter()
            .map(|c| {
                if st.epoch_ms_cols.contains(c) && st.col_type(c) == SqlValType::Int {
                    format!("{} AS {}", epoch_ms_rfc3339_sql(&quote_ident(c)), quote_ident(c))
                } else {
                    quote_ident(c)
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    } else if !late_mat_narrow_output && (visible.is_empty() || visible.len() == st.cur_cols.len()) {
        "*".to_string()
    } else {
        visible
            .iter()
            .map(|c| quote_ident(c))
            .collect::<Vec<_>>()
            .join(", ")
    };

    let has_explicit_order_or_limit = stages.iter().any(|c| {
        matches!(
            c,
            Command::Sort { .. }
                | Command::Head { .. }
                | Command::Tail { .. }
                | Command::Reverse
                | Command::Sample { .. }
                | Command::Top { .. }
                | Command::Rare { .. }
        )
    });
    let default_order = if !is_aggregated && !has_explicit_order_or_limit && st.has_col("event_time_ms") {
        " ORDER BY \"event_time_ms\" DESC NULLS LAST"
    } else {
        ""
    };
    let final_limit = outer_limit
        .filter(|&n| n < i64::MAX as usize)
        .map(|n| format!(" LIMIT {n}"))
        .unwrap_or_default();
    if !page_offset_applied {
        return Err("page OFFSET pushdown requires the final stage to be `sort` (+ `head`)".to_string());
    }

    Ok(CompiledDuckDbSql {
        sql: format!(
            "WITH {} SELECT {final_proj} FROM {prev_rel}{default_order}{final_limit}",
            ctes.join(", ")
        ),
        output_cols: visible,
        output_array_leaf_cols: if is_aggregated {
            HashSet::new()
        } else {
            st.array_leaf_cols
        },
        output_duckdb_to_logical: st.duckdb_to_logical,
        is_aggregated,
    })
}

/// Shared stage-loop compiler used by both single-branch (`duckdb_pushdown.rs`) and multi-branch
/// (`duckdb_join.rs`) DuckDB SQL pipelines without duplicating stage compilation logic.
#[allow(clippy::too_many_arguments)]
pub(super) fn compile_duckdb_stage_sequence<FI, FJ>(
    st: &mut SqlCompileState,
    base_rel: &str,
    cte_prefix: &str,
    stages: &[Command],
    page_offset: usize,
    ctes: &mut Vec<String>,
    on_in_subsearch: &mut FI,
    on_join: &mut FJ,
) -> Result<StageLoopOut, String>
where
    FI: FnMut(
        &SqlCompileState,
        &str,
        &Query,
        bool,
        Option<Dataset>,
        &mut Vec<String>,
    ) -> Result<String, String>,
    FJ: FnMut(
        &mut SqlCompileState,
        &str,
        &str,
        &Command,
        bool,
        &mut Vec<String>,
    ) -> Result<String, String>,
{
    let mut page_offset_applied = page_offset == 0;
    let mut stream_materialized = !base_rel.contains("ocsf_stream_arrow");
    let mut prev_rel = base_rel.to_string();
    let mut is_aggregated = false;
    let mut has_prior_order = false;
    let mut idx = 0usize;

    let ensure_stream_materialized =
        |ctes: &mut Vec<String>,
         prev_rel: &mut String,
         stream_materialized: &mut bool,
         stage_idx: usize| {
            if *stream_materialized {
                return;
            }
            let mut upgraded = false;
            if let Some(last_cte) = ctes.last_mut() {
                let expected_prefix = format!("{prev_rel} AS (");
                if last_cte.starts_with(&expected_prefix) {
                    *last_cte = format!(
                        "{prev_rel} AS MATERIALIZED ({}",
                        &last_cte[expected_prefix.len()..]
                    );
                    upgraded = true;
                }
            }
            if !upgraded {
                let mat_name = if cte_prefix == "_p" {
                    if ctes.is_empty() {
                        "\"_stream_src\"".to_string()
                    } else {
                        quote_ident(&format!("_mat_{stage_idx}"))
                    }
                } else {
                    quote_ident(&format!("{cte_prefix}_mat_{stage_idx}"))
                };
                ctes.push(format!(
                    "{mat_name} AS MATERIALIZED (SELECT * FROM {prev_rel})"
                ));
                *prev_rel = mat_name;
            }
            *stream_materialized = true;
        };

    while idx < stages.len() {
        let cmd = &stages[idx];
        let cte_name = format!("{cte_prefix}{idx}");
        let cte_q = quote_ident(&cte_name);

        // Fuse `Bin(Time)` + `Stats(... by time_bucket)` -> timechart CTE!
        if let Command::Bin {
            span: BinSpan::Time(dur),
            alias,
            ..
        } = cmd
        {
            if let Some(Command::Stats {
                aggregations,
                group_by,
            }) = stages.get(idx + 1)
            {
                let bucket_col = alias.as_deref().unwrap_or("time_bucket");
                let has_bucket = group_by.as_ref().is_some_and(|gb| {
                    gb.iter()
                        .any(|g| g == bucket_col || g == "_time" || g == "timestamp")
                });
                if has_bucket {
                    let span_ms = (dur.as_millis() as i64).max(1_000);
                    let split_by: Vec<String> = group_by
                        .as_ref()
                        .into_iter()
                        .flatten()
                        .filter(|g| g.as_str() != bucket_col && *g != "_time" && *g != "timestamp")
                        .cloned()
                        .collect();
                    let body = compile_timechart_cte(st, &prev_rel, span_ms, aggregations, &split_by)?;
                    st.time_bucket_aliases.insert(bucket_col.to_string());
                    ctes.push(format!("{cte_q} AS ({body})"));
                    prev_rel = cte_q;
                    is_aggregated = true;
                    idx += 2;
                    continue;
                }
            }
        }

        // Lazily materialize the one-shot Arrow pull stream right BEFORE the first stage that
        // references `prev_rel` more than once (non-windowable `EventStats` companion CTE +
        // self-join) so leading `head N` / `where ...` stages bound the materialized working set.
        // Single-reference `Stats` / `Chart` / `Timechart` stages (including 2-stage per-branch
        // `UNION ALL` over a narrow local streaming-fanout CTE and multi-`COUNT(DISTINCT)`)
        // stream in a single pass over `ocsf_stream_arrow` (`scans=1` with `window_self_join`
        // disabled).
        let stage_needs_materialized_input = match cmd {
            Command::EventStats { aggregations, .. } => !eventstats_is_windowable(aggregations),
            _ => false,
        };
        if stage_needs_materialized_input {
            ensure_stream_materialized(
                ctes,
                &mut prev_rel,
                &mut stream_materialized,
                idx,
            );
        }

        let body = match cmd {
            Command::Where { condition } => {
                let pred = search_expr_to_duckdb_sql_with_in_subsearch(
                    st,
                    condition,
                    &mut |cur_st, field, sub, neg, ds| on_in_subsearch(cur_st, field, sub, neg, ds, ctes),
                )?;
                format!("SELECT * FROM {prev_rel} WHERE {pred}")
            }
            Command::Join { .. } => {
                let prev_ordered = has_prior_order;
                let body = on_join(st, &prev_rel, &cte_name, cmd, prev_ordered, ctes)?;
                has_prior_order = prev_ordered && st.has_col("__nano_left_ord");
                body
            }
            Command::Eval { assignments } => {
                if assignments.is_empty() {
                    format!("SELECT * FROM {prev_rel}")
                } else {
                    let mut final_body = String::new();
                    for (a_i, a) in assignments.iter().enumerate() {
                        let mut proj: Vec<(String, String)> = st
                            .cur_cols
                            .iter()
                            .map(|c| (c.clone(), quote_ident(c)))
                            .collect();
                        let (expr_sql, out_ty) = eval_expr_to_duckdb_sql(st, &a.expression)?;
                        let target_col = if let Some(mapped) = st.logical_to_duckdb.get(&a.field) {
                            if st.cur_cols.iter().any(|c| c == mapped) {
                                mapped.clone()
                            } else {
                                a.field.clone()
                            }
                        } else if !st.cur_cols.iter().any(|c| c == &a.field)
                            && st
                                .cur_cols
                                .iter()
                                .any(|c| c.eq_ignore_ascii_case(&a.field))
                        {
                            let used_lower: HashSet<String> = st
                                .cur_cols
                                .iter()
                                .map(|c| c.to_ascii_lowercase())
                                .collect();
                            let mut suffix = 2usize;
                            let disambig = loop {
                                let cand = format!("{}_{suffix}", a.field);
                                if !used_lower.contains(&cand.to_ascii_lowercase()) {
                                    break cand;
                                }
                                suffix += 1;
                            };
                            st.logical_to_duckdb
                                .insert(a.field.clone(), disambig.clone());
                            st.duckdb_to_logical
                                .insert(disambig.clone(), a.field.clone());
                            disambig
                        } else {
                            a.field.clone()
                        };
                        let alias_expr = format!("{expr_sql} AS {}", quote_ident(&target_col));
                        if let Some(slot) = proj.iter_mut().find(|(n, _)| n == &target_col) {
                            slot.1 = alias_expr;
                        } else {
                            proj.push((target_col.clone(), alias_expr));
                            st.cur_cols.push(target_col.clone());
                        }
                        let is_alias_of_epoch_ms =
                            epoch_ms_timestamp_alias_col(st, &a.expression).is_some()
                                || contextual_epoch_ms_field_col(st, &a.expression).is_some();
                        st.cur_types.insert(target_col.clone(), out_ty);
                        let is_alias_of_array_leaf = match &a.expression {
                            EvalExpression::Field(src_f) => {
                                let src_col = st.resolve_col(src_f);
                                st.array_leaf_cols.contains(&src_col)
                            }
                            _ => false,
                        };
                        if is_alias_of_array_leaf {
                            st.array_leaf_cols.insert(target_col.clone());
                        } else {
                            st.array_leaf_cols.remove(&target_col);
                        }
                        st.derived_fields.insert(target_col.clone());
                        if is_alias_of_epoch_ms {
                            st.epoch_ms_cols.insert(target_col.clone());
                        } else {
                            st.epoch_ms_cols.remove(&target_col);
                        }
                        let cols_sql: Vec<String> = proj.into_iter().map(|(_, s)| s).collect();
                        let step_body = format!("SELECT {} FROM {prev_rel}", cols_sql.join(", "));
                        if a_i + 1 < assignments.len() {
                            let sub_q = quote_ident(&format!("{cte_name}_e{a_i}"));
                            ctes.push(format!("{sub_q} AS ({step_body})"));
                            prev_rel = sub_q;
                        } else {
                            final_body = step_body;
                        }
                    }
                    final_body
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
                is_aggregated = true;
                compile_stats_cte(st, &prev_rel, aggregations, group_by.as_deref())?
            }
            Command::Timechart {
                span,
                bins,
                aggregations,
                split_by,
                ..
            } => {
                is_aggregated = true;
                has_prior_order = true;
                let span_ms = resolve_span_ms(*span, *bins, st.start_ms, st.end_ms);
                compile_timechart_cte(st, &prev_rel, span_ms, aggregations, split_by)?
            }
            Command::EventStats {
                aggregations,
                group_by,
            } => compile_eventstats_cte(st, &prev_rel, &cte_name, aggregations, group_by.as_deref(), ctes)?,
            Command::Top {
                field,
                limit,
                by_fields,
                show_percent,
                inject_bounds,
                ..
            } => {
                is_aggregated = true;
                has_prior_order = true;
                compile_top_rare_cte(
                    st,
                    &prev_rel,
                    field,
                    *limit,
                    by_fields,
                    *show_percent,
                    false,
                    *inject_bounds,
                )
            }
            Command::Rare {
                field,
                limit,
                by_fields,
                inject_bounds,
                ..
            } => {
                is_aggregated = true;
                has_prior_order = true;
                compile_top_rare_cte(
                    st,
                    &prev_rel,
                    field,
                    *limit,
                    by_fields,
                    true,
                    true,
                    *inject_bounds,
                )
            }
            Command::Dedup { fields, keep_first } => {
                let part_cols: Vec<String> = fields
                    .iter()
                    .map(|f| {
                        let c = st.resolve_col(f);
                        st.col_ref_sql(&c)
                    })
                    .collect();
                let out_cols: Vec<String> = st.cur_cols.iter().map(|c| quote_ident(c)).collect();
                if part_cols.is_empty() {
                    format!("SELECT DISTINCT {} FROM {prev_rel}", out_cols.join(", "))
                } else if !*keep_first && st.has_col("event_time_ms") {
                    format!(
                        "SELECT DISTINCT ON ({}) {} FROM {prev_rel} ORDER BY {}, \"event_time_ms\" DESC",
                        part_cols.join(", "),
                        out_cols.join(", "),
                        part_cols.join(", "),
                    )
                } else {
                    format!(
                        "SELECT DISTINCT ON ({}) {} FROM {prev_rel}",
                        part_cols.join(", "),
                        out_cols.join(", "),
                    )
                }
            }
            Command::Sort { fields, limit } => {
                has_prior_order = true;
                let had_left_ord = st.has_col("__nano_left_ord");
                let order_items: Vec<String> = fields
                    .iter()
                    .map(|sf| {
                        let col = st.resolve_sort_col(&sf.field);
                        let dir = if sf.descending { "DESC" } else { "ASC" };
                        format!("{} {dir} NULLS LAST", st.col_ref_sql(&col))
                    })
                    .collect();
                if had_left_ord {
                    st.cur_cols.retain(|c| c != "__nano_left_ord");
                    st.cur_types.remove("__nano_left_ord");
                }
                // Fuse `Sort` (without limit) + `Head(n)` into a single `ORDER BY ... LIMIT n`
                // so DuckDB plans streaming `PhysicalTopN` instead of full-sorting across a CTE!
                let fused_limit = if limit.is_none() {
                    if let Some(Command::Head { count }) = stages.get(idx + 1) {
                        idx += 1;
                        Some(*count)
                    } else {
                        None
                    }
                } else {
                    *limit
                };
                let mut lim = fused_limit.map(|n| format!(" LIMIT {n}")).unwrap_or_default();
                if page_offset > 0 && idx + 1 == stages.len() {
                    // `idx` already points at the fused `head`: this is the final ordering stage.
                    // DuckDB's OFFSET is a signed BIGINT: refuse rather than emit unparseable SQL.
                    if page_offset > DEEP_PAGE_MAX_OFFSET {
                        return Err(format!(
                            "page OFFSET {page_offset} exceeds the maximum of {DEEP_PAGE_MAX_OFFSET}"
                        ));
                    }
                    lim.push_str(&format!(" OFFSET {page_offset}"));
                    page_offset_applied = true;
                }
                let select_star = if had_left_ord {
                    "* EXCLUDE (\"__nano_left_ord\")"
                } else {
                    "*"
                };
                format!(
                    "SELECT {select_star} FROM {prev_rel} ORDER BY {}{lim}",
                    order_items.join(", ")
                )
            }
            Command::Head { count } => {
                if st.has_col("__nano_left_ord") {
                    format!(
                        "SELECT * FROM {prev_rel} ORDER BY \"__nano_left_ord\" ASC NULLS LAST LIMIT {count}"
                    )
                } else {
                    format!("SELECT * FROM {prev_rel} LIMIT {count}")
                }
            }
            Command::Sample { limit } => {
                if *limit == 0 {
                    format!("SELECT * FROM {prev_rel} LIMIT 0")
                } else {
                    format!("SELECT * FROM {prev_rel} USING SAMPLE {limit} ROWS")
                }
            }
            Command::Tail { count } => {
                let had_left_ord = st.has_col("__nano_left_ord");
                if had_left_ord {
                    st.cur_cols.retain(|c| c != "__nano_left_ord");
                    st.cur_types.remove("__nano_left_ord");
                    has_prior_order = true;
                    format!(
                        "SELECT * EXCLUDE (\"__nano_left_ord\") FROM {prev_rel} \
                         ORDER BY \"__nano_left_ord\" DESC NULLS LAST LIMIT {count}"
                    )
                } else if has_prior_order || !st.has_col("event_time_ms") {
                    has_prior_order = true;
                    format!(
                        "SELECT * EXCLUDE (\"__nano_tail_rn\") FROM \
                         (SELECT *, ROW_NUMBER() OVER () AS \"__nano_tail_rn\" FROM {prev_rel}) AS \"_tail_sub\" \
                         ORDER BY \"__nano_tail_rn\" DESC LIMIT {count}"
                    )
                } else {
                    has_prior_order = true;
                    format!("SELECT * FROM {prev_rel} ORDER BY \"event_time_ms\" ASC NULLS LAST LIMIT {count}")
                }
            }
            Command::Reverse => {
                let had_left_ord = st.has_col("__nano_left_ord");
                if had_left_ord {
                    st.cur_cols.retain(|c| c != "__nano_left_ord");
                    st.cur_types.remove("__nano_left_ord");
                    has_prior_order = true;
                    format!(
                        "SELECT * EXCLUDE (\"__nano_left_ord\") FROM {prev_rel} \
                         ORDER BY \"__nano_left_ord\" DESC NULLS LAST"
                    )
                } else if has_prior_order || !st.has_col("event_time_ms") {
                    has_prior_order = true;
                    format!(
                        "SELECT * EXCLUDE (\"__nano_rev_rn\") FROM \
                         (SELECT *, ROW_NUMBER() OVER () AS \"__nano_rev_rn\" FROM {prev_rel}) AS \"_rev_sub\" \
                         ORDER BY \"__nano_rev_rn\" DESC"
                    )
                } else {
                    has_prior_order = true;
                    format!("SELECT * FROM {prev_rel} ORDER BY \"event_time_ms\" ASC NULLS LAST")
                }
            }
            Command::Rename { mappings } => {
                let resolved_pairs: Vec<(String, &str)> = mappings
                    .iter()
                    .map(|m| (st.resolve_col(&m.from), m.to.as_str()))
                    .collect();
                let renamed_froms: HashSet<&str> =
                    resolved_pairs.iter().map(|(f, _)| f.as_str()).collect();
                let exact_targets: HashSet<&str> =
                    resolved_pairs.iter().map(|(_, t)| *t).collect();
                let mut used_lower: HashSet<String> = st
                    .cur_cols
                    .iter()
                    .filter(|c| {
                        !renamed_froms.contains(c.as_str())
                            && !exact_targets.contains(c.as_str())
                            && !exact_targets.contains(st.logical_name(c))
                    })
                    .map(|c| c.to_ascii_lowercase())
                    .collect();
                let mut rename_map: BTreeMap<String, String> = BTreeMap::new();
                let mut overwritten: BTreeSet<String> = BTreeSet::new();
                for (from, raw_to) in resolved_pairs {
                    let resolved_to = if let Some(mapped) = st.logical_to_duckdb.get(raw_to) {
                        if st.has_col(mapped) {
                            let m = mapped.clone();
                            used_lower.insert(m.to_ascii_lowercase());
                            m
                        } else if used_lower.insert(raw_to.to_ascii_lowercase()) {
                            raw_to.to_string()
                        } else {
                            let mut suffix = 2usize;
                            let cand = loop {
                                let c = format!("{raw_to}_{suffix}");
                                if used_lower.insert(c.to_ascii_lowercase()) {
                                    break c;
                                }
                                suffix += 1;
                            };
                            st.logical_to_duckdb
                                .insert(raw_to.to_string(), cand.clone());
                            st.duckdb_to_logical
                                .insert(cand.clone(), raw_to.to_string());
                            cand
                        }
                    } else if st.has_col(raw_to) || used_lower.insert(raw_to.to_ascii_lowercase()) {
                        used_lower.insert(raw_to.to_ascii_lowercase());
                        raw_to.to_string()
                    } else {
                        let mut suffix = 2usize;
                        let cand = loop {
                            let c = format!("{raw_to}_{suffix}");
                            if used_lower.insert(c.to_ascii_lowercase()) {
                                break c;
                            }
                            suffix += 1;
                        };
                        st.logical_to_duckdb
                            .insert(raw_to.to_string(), cand.clone());
                        st.duckdb_to_logical
                            .insert(cand.clone(), raw_to.to_string());
                        cand
                    };
                    if from != resolved_to {
                        overwritten.insert(resolved_to.clone());
                        if st.has_col(&from) {
                            if let Some(old_log) = st.duckdb_to_logical.remove(&from) {
                                if st
                                    .logical_to_duckdb
                                    .get(&old_log)
                                    .is_some_and(|v| v == &from)
                                {
                                    st.logical_to_duckdb.remove(&old_log);
                                }
                            }
                        }
                    }
                    rename_map.insert(from, resolved_to.clone());
                    // Register `resolved_to` as derived unconditionally (even when `m.from` is absent
                    // from `st.cur_cols`) so downstream stages never remap it to `unmapped.<to>`.
                    st.derived_fields.insert(resolved_to);
                }
                let mut entries: Vec<(String, String)> = Vec::new();
                let mut next_types = HashMap::new();
                let mut next_array_leaves = HashSet::new();
                let mut next_epoch = HashSet::new();
                for c in &st.cur_cols {
                    if let Some(new_name) = rename_map.get(c) {
                        let expr = format!("{} AS {}", st.col_ref_sql(c), quote_ident(new_name));
                        if let Some(slot) = entries.iter_mut().find(|(n, _)| n == new_name) {
                            slot.1 = expr;
                        } else {
                            entries.push((new_name.clone(), expr));
                        }
                        if let Some(&ty) = st.cur_types.get(c) {
                            next_types.insert(new_name.clone(), ty);
                        }
                        if st.array_leaf_cols.contains(c) {
                            next_array_leaves.insert(new_name.clone());
                        }
                        if st.epoch_ms_cols.contains(c) {
                            next_epoch.insert(new_name.clone());
                        }
                        st.derived_fields.insert(new_name.clone());
                    } else if overwritten.contains(c) {
                        continue;
                    } else if !entries.iter().any(|(n, _)| n == c) {
                        entries.push((c.clone(), quote_ident(c)));
                        if let Some(&ty) = st.cur_types.get(c) {
                            next_types.insert(c.clone(), ty);
                        }
                        if st.array_leaf_cols.contains(c) {
                            next_array_leaves.insert(c.clone());
                        }
                        if st.epoch_ms_cols.contains(c) {
                            next_epoch.insert(c.clone());
                        }
                    }
                }
                if let Some(new_name) = rename_map.get("action") {
                    if !st.has_col("action") && st.should_coalesce_action_with_activity_name("action") {
                        let expr = format!("{} AS {}", st.col_ref_sql("action"), quote_ident(new_name));
                        if let Some(slot) = entries.iter_mut().find(|(n, _)| n == new_name) {
                            slot.1 = expr;
                        } else {
                            entries.push((new_name.clone(), expr));
                        }
                        next_types.insert(new_name.clone(), SqlValType::Str);
                        st.derived_fields.insert(new_name.clone());
                    }
                }
                st.cur_cols = entries.iter().map(|(n, _)| n.clone()).collect();
                st.cur_types = next_types;
                st.array_leaf_cols = next_array_leaves;
                st.epoch_ms_cols = next_epoch;
                let proj: Vec<String> = entries.into_iter().map(|(_, s)| s).collect();
                format!("SELECT {} FROM {prev_rel}", proj.join(", "))
            }
            Command::Table { fields } => {
                if fields.len() == 1 && fields[0].name == "*" {
                    idx += 1;
                    continue;
                }
                let mut proj = Vec::new();
                let mut next_cols = Vec::new();
                let mut next_types = HashMap::new();
                let mut next_array_leaves = HashSet::new();
                let mut next_epoch = HashSet::new();
                let mut used_out_lower: HashSet<String> = HashSet::with_capacity(fields.len());
                let mut exact_out_seen: HashSet<String> = HashSet::with_capacity(fields.len());
                for tf in fields {
                    if tf.name == "*" {
                        continue;
                    }
                    let src = st.resolve_col(&tf.name);
                    let desired_out = tf.alias.clone().unwrap_or_else(|| src.clone());
                    let out_name = if used_out_lower.insert(desired_out.to_ascii_lowercase()) {
                        desired_out.clone()
                    } else {
                        let mut suffix = 2usize;
                        let cand = loop {
                            let c = format!("{desired_out}_{suffix}");
                            if used_out_lower.insert(c.to_ascii_lowercase()) {
                                break c;
                            }
                            suffix += 1;
                        };
                        if !exact_out_seen.contains(&desired_out) {
                            let logical_lbl = if tf.alias.is_some() {
                                desired_out.clone()
                            } else {
                                st.logical_name(&src).to_string()
                            };
                            st.logical_to_duckdb
                                .insert(logical_lbl.clone(), cand.clone());
                            st.duckdb_to_logical.insert(cand.clone(), logical_lbl);
                        }
                        cand
                    };
                    exact_out_seen.insert(desired_out);
                    let expr = if out_name != src
                        || !st.has_col(&src)
                        || st.should_coalesce_action_with_activity_name(&src)
                    {
                        format!("{} AS {}", st.col_ref_sql(&src), quote_ident(&out_name))
                    } else {
                        quote_ident(&src)
                    };
                    proj.push(expr);
                    next_cols.push(out_name.clone());
                    next_types.insert(out_name.clone(), st.col_type(&src));
                    if st.array_leaf_cols.contains(&src) {
                        next_array_leaves.insert(out_name.clone());
                    }
                    if st.epoch_ms_cols.contains(&src) && st.has_col(&src) {
                        next_epoch.insert(out_name.clone());
                    }
                    if tf.alias.is_some() {
                        st.derived_fields.insert(out_name);
                    }
                }
                // Preserve hidden pre-join sort ordinal across `| table` so downstream `| head`
                // still respects pre-join `| sort`; outer projection strips `__nano_*` columns.
                if st.has_col("__nano_left_ord")
                    && !next_cols.iter().any(|c| c == "__nano_left_ord")
                {
                    proj.push(quote_ident("__nano_left_ord"));
                    next_cols.push("__nano_left_ord".to_string());
                    next_types.insert("__nano_left_ord".to_string(), SqlValType::Int);
                }
                st.cur_cols = next_cols;
                st.cur_types = next_types;
                st.array_leaf_cols = next_array_leaves;
                st.epoch_ms_cols = next_epoch;
                format!("SELECT {} FROM {prev_rel}", proj.join(", "))
            }
            Command::Fields { fields, keep } => {
                let resolved: Vec<String> = fields.iter().map(|f| st.resolve_col(f)).collect();
                let (mut next_cols, mut proj): (Vec<String>, Vec<String>) = if *keep {
                    let mut used_out_lower: HashSet<String> =
                        HashSet::with_capacity(resolved.len());
                    let mut exact_seen: HashSet<String> = HashSet::with_capacity(resolved.len());
                    let mut cols_acc = Vec::with_capacity(resolved.len());
                    let mut proj_acc = Vec::with_capacity(resolved.len());
                    for src in resolved {
                        let out_c = if used_out_lower.insert(src.to_ascii_lowercase()) {
                            src.clone()
                        } else {
                            let mut suffix = 2usize;
                            let cand = loop {
                                let c = format!("{src}_{suffix}");
                                if used_out_lower.insert(c.to_ascii_lowercase()) {
                                    break c;
                                }
                                suffix += 1;
                            };
                            if !exact_seen.contains(&src) {
                                let logical_lbl = st.logical_name(&src).to_string();
                                st.logical_to_duckdb
                                    .insert(logical_lbl.clone(), cand.clone());
                                st.duckdb_to_logical.insert(cand.clone(), logical_lbl);
                            }
                            cand
                        };
                        exact_seen.insert(src.clone());
                        let expr = if st.should_coalesce_action_with_activity_name(&src) {
                            format!("{} AS {}", st.col_ref_sql(&src), quote_ident(&out_c))
                        } else if st.has_col(&src) {
                            if out_c == src {
                                quote_ident(&src)
                            } else {
                                format!("{} AS {}", quote_ident(&src), quote_ident(&out_c))
                            }
                        } else {
                            format!("'' AS {}", quote_ident(&out_c))
                        };
                        cols_acc.push(out_c);
                        proj_acc.push(expr);
                    }
                    (cols_acc, proj_acc)
                } else {
                    let drop_set: BTreeSet<&str> = resolved.iter().map(String::as_str).collect();
                    let cols_acc: Vec<String> = st
                        .cur_cols
                        .iter()
                        .filter(|c| !drop_set.contains(c.as_str()))
                        .cloned()
                        .collect();
                    let proj_acc: Vec<String> = cols_acc
                        .iter()
                        .map(|c| {
                            if st.should_coalesce_action_with_activity_name(c) {
                                format!("{} AS {}", st.col_ref_sql(c), quote_ident(c))
                            } else if st.has_col(c) {
                                quote_ident(c)
                            } else {
                                format!("'' AS {}", quote_ident(c))
                            }
                        })
                        .collect();
                    (cols_acc, proj_acc)
                };
                if st.has_col("__nano_left_ord")
                    && !next_cols.iter().any(|c| c == "__nano_left_ord")
                {
                    next_cols.push("__nano_left_ord".to_string());
                    proj.push(quote_ident("__nano_left_ord"));
                }
                st.cur_cols = next_cols;
                format!("SELECT {} FROM {prev_rel}", proj.join(", "))
            }
            Command::Bin {
                span: BinSpan::Time(dur),
                field,
                alias,
                ..
            } => {
                let span_ms = (dur.as_millis() as i64).max(1_000);
                let src = field
                    .as_deref()
                    .map(|f| st.resolve_col(f))
                    .unwrap_or_else(|| "event_time_ms".to_string());
                let logical_out = alias.clone().unwrap_or_else(|| "time_bucket".to_string());
                let expr = format!(
                    "(CAST(FLOOR(CAST({} AS DOUBLE) / {span_ms}.0) AS BIGINT) * {span_ms})",
                    st.col_as_opt_double_sql(&src)
                );
                let out_col = resolve_or_alloc_cur_target_col(st, &logical_out);
                let mut proj: Vec<(String, String)> = st
                    .cur_cols
                    .iter()
                    .map(|c| (c.clone(), quote_ident(c)))
                    .collect();
                let item = format!("{expr} AS {}", quote_ident(&out_col));
                if let Some(slot) = proj.iter_mut().find(|(n, _)| n == &out_col) {
                    slot.1 = item;
                } else {
                    proj.push((out_col.clone(), item));
                    st.cur_cols.push(out_col.clone());
                }
                st.cur_types.insert(out_col.clone(), SqlValType::Int);
                st.epoch_ms_cols.remove(&out_col);
                st.derived_fields.insert(out_col);
                let cols_sql: Vec<String> = proj.into_iter().map(|(_, s)| s).collect();
                format!("SELECT {} FROM {prev_rel}", cols_sql.join(", "))
            }
            other => {
                return Err(format!("Command `{other:?}` not supported in DuckDB pushdown"));
            }
        };

        ctes.push(format!("{cte_q} AS ({body})"));
        prev_rel = cte_q;
        idx += 1;
    }

    Ok(StageLoopOut {
        prev_rel,
        is_aggregated,
        has_prior_order,
        page_offset_applied,
    })
}

/// Maximum distinct/ordered elements retained per group by `values()` / `list()` in DuckDB
/// pushdown (aligned 1:1 with Gear-1 `GEAR1_VALUES_LIST_MAX_ITEMS` and Gear-2 `gear2_duckdb.rs`).
const DUCKDB_VALUES_MAX_ITEMS: usize = 100;

#[inline]
fn is_wide_pushdown_values_col(col: &str) -> bool {
    let trimmed = col.trim_start_matches('_');
    matches!(
        trimmed,
        "raw"
            | "raw_data"
            | "message"
            | "unmapped_tail"
            | "unmapped_json"
            | "evidences"
            | "cmd_line"
            | "url_string"
            | "user_agent"
            | "file.path"
    ) || trimmed.ends_with(".cmd_line")
        || trimmed.ends_with(".url_string")
        || trimmed.ends_with(".user_agent")
        || trimmed.ends_with(".file.path")
}

/// Returns `true` when `expr` references any high-cardinality wide text column (e.g. `raw_data`,
/// `message`, `*.cmd_line`, `*.url_string`, `*.user_agent`, `*.file.path`) so 1-stage fallback
/// `values(eval(...))` uses bounded `min(DISTINCT v, 100)` rather than unbounded `list(DISTINCT)`.
fn eval_expr_references_wide_col(st: &SqlCompileState, expr: &EvalExpression) -> bool {
    match expr {
        EvalExpression::Field(f) => is_wide_pushdown_values_col(&st.resolve_col(f)),
        EvalExpression::Literal(_) => false,
        EvalExpression::BinaryOp { left, right, .. } => {
            eval_expr_references_wide_col(st, left) || eval_expr_references_wide_col(st, right)
        }
        EvalExpression::FunctionCall { args, .. } => args
            .iter()
            .any(|a| eval_expr_references_wide_col(st, a)),
    }
}

/// Choose an internal column/CTE alias prefix guaranteed not to collide (case-insensitively,
/// matching DuckDB's identifier binder) with any name in `used_names`.
fn choose_internal_prefix<'a>(used_names: impl IntoIterator<Item = &'a str>) -> String {
    let lower_used: Vec<String> = used_names
        .into_iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let mut pfx = "__nano_s2_".to_string();
    while lower_used.iter().any(|u| u.starts_with(&pfx)) {
        pfx.push('_');
    }
    pfx
}

fn pushdown_agg_is_2stage_eligible(st: &SqlCompileState, agg: &Aggregation) -> bool {
    match agg.func {
        CoreAggFunc::Count
        | CoreAggFunc::Sum
        | CoreAggFunc::Avg
        | CoreAggFunc::Min
        | CoreAggFunc::Max
        | CoreAggFunc::Range
        | CoreAggFunc::Dc
        | CoreAggFunc::EstDc
        | CoreAggFunc::Values => true,
        CoreAggFunc::Earliest | CoreAggFunc::Latest => agg_yields_event_time_ms(st, agg),
        _ => false,
    }
}

struct ResolvedPushdownAggInputs {
    filter_bool_sql: Option<String>,
    count_star: bool,
    raw_val_sql: String,
    non_empty_str_sql: String,
    num_opt_sql: String,
    val_ty: SqlValType,
}

fn resolve_pushdown_agg_inputs(
    st: &SqlCompileState,
    agg: &Aggregation,
) -> Result<ResolvedPushdownAggInputs, String> {
    // Conditional agg without explicit field (`count(eval(status="err"))`, `sum(eval(if(...)))`).
    // Carbon-13 P0-2: ONLY `count(eval(pred))` treats `agg.condition` as a boolean row filter;
    // numeric/value aggregations like `sum(eval(if(ok, bytes, 0)))`, `avg(eval(...))`,
    // `min/max/median/stdev(eval(...))` evaluate `agg.condition` as the aggregated value expression.
    let (filter_bool_sql, cond_as_value_expr): (Option<String>, Option<&EvalExpression>) =
        if agg.condition.is_some() && agg.field.is_none() && agg.field_expr.is_none() {
            if matches!(agg.func, CoreAggFunc::Count) {
                let cond = agg.condition.as_ref().unwrap();
                let bsql = eval_expr_as_bool_sql(st, cond)?;
                return Ok(ResolvedPushdownAggInputs {
                    filter_bool_sql: Some(bsql),
                    count_star: true,
                    raw_val_sql: "*".to_string(),
                    non_empty_str_sql: "'*'".to_string(),
                    num_opt_sql: "1.0".to_string(),
                    val_ty: SqlValType::Int,
                });
            }
            (None, agg.condition.as_ref())
        } else {
            let fb = match &agg.condition {
                Some(cond) => Some(eval_expr_as_bool_sql(st, cond)?),
                None => None,
            };
            (fb, None)
        };

    let count_star = matches!(agg.func, CoreAggFunc::Count)
        && (agg.field.is_none() || agg.field.as_deref() == Some("*"))
        && agg.field_expr.is_none();

    let (raw_val_sql, non_empty_str_sql, num_opt_sql, val_ty) = if let Some(fexpr) =
        agg.field_expr.as_ref().or(cond_as_value_expr)
    {
        let (esql, ety) = eval_expr_to_duckdb_sql(st, fexpr)?;
        let non_empty = format!("NULLIF(CAST(({esql}) AS VARCHAR), '')");
        let num_opt = eval_expr_as_opt_double_sql(st, fexpr)?;
        (esql, non_empty, num_opt, ety)
    } else if let Some(ref field) = agg.field {
        if field == "*" {
            (
                "*".to_string(),
                "'*'".to_string(),
                "1.0".to_string(),
                SqlValType::Str,
            )
        } else {
            let col = st.resolve_col(field);
            let raw = st.col_non_empty_sql(&col);
            let non_empty_s = format!("NULLIF({}, '')", st.col_as_varchar_sql(&col));
            let num_opt = st.col_as_opt_double_sql(&col);
            (raw, non_empty_s, num_opt, st.col_type(&col))
        }
    } else {
        (
            "*".to_string(),
            "NULL".to_string(),
            "CAST(NULL AS DOUBLE)".to_string(),
            SqlValType::Str,
        )
    };

    Ok(ResolvedPushdownAggInputs {
        filter_bool_sql,
        count_star,
        raw_val_sql,
        non_empty_str_sql,
        num_opt_sql,
        val_ty,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum PushdownDistinctTarget {
    Dc(String),
    Val(String),
}

impl PushdownDistinctTarget {
    fn col_alias(&self, pfx: &str, idx: usize) -> String {
        match self {
            Self::Dc(_) => format!("{pfx}dc_{idx}"),
            Self::Val(_) => format!("{pfx}val_{idx}"),
        }
    }

    fn expr_sql(&self) -> &str {
        match self {
            Self::Dc(e) | Self::Val(e) => e.as_str(),
        }
    }
}

/// Compile a spillable 2-stage `GROUP BY` / per-branch `UNION ALL` + `ROW_NUMBER() <= 100`
/// query for `stats` / `chart` / `timechart` / `eventstats` when every aggregation is 2-stage
/// decomposable and at least one `dc()` or `values()` is present.
///
/// - `Dc` targets are placed before `Val` targets so whenever any `dc()` exists Branch 0 is a
///   `Dc` branch (never entering `PhysicalWindow`) and every `values()` branch (`j >= 1`) runs
///   `CASE WHEN ROW_NUMBER() <= 100 ...` + `WHERE val IS NOT NULL` strictly over its own rows
///   (keeping spillable `PhysicalWindow` and avoiding `TopNWindowElimination` -> `arg_min_nulls_last`).
/// - Multi-target queries share a narrow local `WITH "{pfx}prep" AS MATERIALIZED (...)` which
///   DuckDB executes via `PipelineBroadcastExchange` (`STREAMING_FANOUT`, `scans = 1`, zero
///   raw-row buffering) while formally forbidding `CTEInlining` from duplicating
///   `ocsf_stream_arrow` even under outer `LIMIT`.
/// - Unconditional `dc(g)` / `values(g)` on a `by` column `g` take a single-stage non-empty
///   shortcut without any distinct hash table.
///
/// Returns `Ok(Some((sql, agg_out_types)))` when the rewrite applied, or `Ok(None)` when
/// the caller should emit its standard 1-stage `SELECT ... GROUP BY ...`.
fn try_compile_spillable_pushdown_group_sql(
    st: &SqlCompileState,
    prev_rel: &str,
    group_specs: &[(String, String)], // (output_col_name, prep_expr_sql)
    disambig: &[Aggregation],
    order_by: &[String],
) -> Result<Option<(String, Vec<SqlValType>)>, String> {
    let has_dc_or_values = disambig
        .iter()
        .any(|a| matches!(a.func, CoreAggFunc::Dc | CoreAggFunc::Values));
    if !has_dc_or_values || !disambig.iter().all(|a| pushdown_agg_is_2stage_eligible(st, a)) {
        return Ok(None);
    }

    let mut unique_by_idents: Vec<String> = Vec::with_capacity(group_specs.len());
    let mut unique_by_group_exprs: Vec<String> = Vec::with_capacity(group_specs.len());
    let mut unique_group_specs: Vec<(&str, &str)> = Vec::with_capacity(group_specs.len());
    let mut seen_by: HashSet<&str> = HashSet::with_capacity(group_specs.len());
    for (name, prep_expr) in group_specs {
        let q = quote_ident(name);
        if seen_by.insert(name.as_str()) {
            unique_by_idents.push(q);
            unique_by_group_exprs.push(prep_expr.clone());
            unique_group_specs.push((name.as_str(), prep_expr.as_str()));
        }
    }

    let mut resolved_inputs: Vec<ResolvedPushdownAggInputs> = Vec::with_capacity(disambig.len());
    for agg in disambig {
        resolved_inputs.push(resolve_pushdown_agg_inputs(st, agg)?);
    }

    // Check if an agg is an unconditional field-only `dc(g)` / `values(g)` on a `by` column `g`.
    let by_shortcut_col = |agg: &Aggregation| -> Option<String> {
        if agg.field_expr.is_some() || agg.condition.is_some() {
            return None;
        }
        let f = agg.field.as_deref()?;
        if f == "*" {
            return None;
        }
        let resolved = st.resolve_col(f);
        if seen_by.contains(resolved.as_str()) {
            Some(resolved)
        } else {
            None
        }
    };

    // Collect deduplicated non-`by` distinct/values targets, placing `Dc` targets BEFORE `Val`
    // targets so Branch 0 avoids `PhysicalWindow` whenever any `dc()` exists.
    let mut dc_targets: Vec<PushdownDistinctTarget> = Vec::new();
    let mut val_targets: Vec<PushdownDistinctTarget> = Vec::new();
    let mut seen_targets: HashSet<PushdownDistinctTarget> = HashSet::new();
    let mut agg_target: Vec<Option<PushdownDistinctTarget>> = vec![None; disambig.len()];

    for (i, (agg, inp)) in disambig.iter().zip(resolved_inputs.iter()).enumerate() {
        let target_opt = match agg.func {
            CoreAggFunc::Dc | CoreAggFunc::EstDc if by_shortcut_col(agg).is_none() => {
                let expr = match &inp.filter_bool_sql {
                    Some(cond) => {
                        format!("CASE WHEN {cond} THEN {} ELSE NULL END", inp.non_empty_str_sql)
                    }
                    None => inp.non_empty_str_sql.clone(),
                };
                Some(PushdownDistinctTarget::Dc(expr))
            }
            CoreAggFunc::Values if by_shortcut_col(agg).is_none() => {
                let bounded = format!(
                    "NULLIF(nano_trunc_utf8(CAST(({}) AS VARCHAR)), '')",
                    inp.non_empty_str_sql
                );
                let expr = match &inp.filter_bool_sql {
                    Some(cond) => format!("CASE WHEN {cond} THEN {bounded} ELSE NULL END"),
                    None => bounded,
                };
                Some(PushdownDistinctTarget::Val(expr))
            }
            _ => None,
        };
        if let Some(t) = target_opt {
            if seen_targets.insert(t.clone()) {
                match &t {
                    PushdownDistinctTarget::Dc(_) => dc_targets.push(t.clone()),
                    PushdownDistinctTarget::Val(_) => val_targets.push(t.clone()),
                }
            }
            agg_target[i] = Some(t);
        }
    }

    let mut targets: Vec<PushdownDistinctTarget> =
        Vec::with_capacity(dc_targets.len() + val_targets.len());
    targets.extend(dc_targets);
    targets.extend(val_targets);
    let target_index: HashMap<PushdownDistinctTarget, usize> = targets
        .iter()
        .enumerate()
        .map(|(idx, t)| (t.clone(), idx))
        .collect();
    let agg_target_idx: Vec<Option<usize>> = agg_target
        .into_iter()
        .map(|opt| opt.and_then(|t| target_index.get(&t).copied()))
        .collect();

    // Case 0: All `dc(g)` / `values(g)` targets are unconditional `by` columns:
    // single-stage `GROUP BY` with zero distinct hash table!
    if targets.is_empty() {
        let mut proj: Vec<String> = Vec::with_capacity(unique_group_specs.len() + disambig.len());
        let mut out_types: Vec<SqlValType> = Vec::with_capacity(disambig.len());
        for &(name, prep_expr) in &unique_group_specs {
            let q = quote_ident(name);
            if prep_expr == q {
                proj.push(q);
            } else {
                proj.push(format!("{prep_expr} AS {q}"));
            }
        }
        let by_expr_for = |col: &str| -> String {
            unique_group_specs
                .iter()
                .find(|(n, _)| *n == col)
                .map(|(_, e)| (*e).to_string())
                .unwrap_or_else(|| quote_ident(col))
        };
        for agg in disambig {
            let alias_q = quote_ident(&agg.output_alias());
            match agg.func {
                CoreAggFunc::Dc | CoreAggFunc::EstDc => {
                    let col = by_shortcut_col(agg).expect("Case 0 dc must be by-col");
                    let be = by_expr_for(&col);
                    let ne = format!("NULLIF(CAST(({be}) AS VARCHAR), '')");
                    proj.push(format!(
                        "CAST(CASE WHEN MAX({ne}) IS NOT NULL THEN 1 ELSE 0 END AS BIGINT) AS {alias_q}"
                    ));
                    out_types.push(SqlValType::Int);
                }
                CoreAggFunc::Values => {
                    let col = by_shortcut_col(agg).expect("Case 0 values must be by-col");
                    let be = by_expr_for(&col);
                    let v = format!("NULLIF(nano_trunc_utf8(CAST(({be}) AS VARCHAR)), '')");
                    proj.push(format!(
                        "CASE WHEN MAX({v}) IS NOT NULL THEN CAST([MAX({v})] AS VARCHAR[]) ELSE CAST([] AS VARCHAR[]) END AS {alias_q}"
                    ));
                    out_types.push(SqlValType::List);
                }
                _ => {
                    let (agg_sql, out_ty) = compile_agg_sql_with_opts(st, agg, true, None)?;
                    proj.push(format!("{agg_sql} AS {alias_q}"));
                    out_types.push(out_ty);
                }
            }
        }
        let base_sql = format!(
            "SELECT {} FROM {prev_rel} GROUP BY {}",
            proj.join(", "),
            unique_by_group_exprs.join(", "),
        );
        let sql = if order_by.is_empty() {
            base_sql
        } else {
            format!(
                "SELECT * FROM ({base_sql}) AS \"_dc_out\" ORDER BY {}",
                order_by.join(", ")
            )
        };
        return Ok(Some((sql, out_types)));
    }

    // Derive a collision-free internal prefix against ALL input columns, `by` keys, and agg aliases.
    let agg_aliases_owned: Vec<String> = disambig.iter().map(|a| a.output_alias()).collect();
    let pfx = choose_internal_prefix(
        st.cur_cols
            .iter()
            .map(String::as_str)
            .chain(group_specs.iter().map(|(n, _)| n.as_str()))
            .chain(agg_aliases_owned.iter().map(String::as_str)),
    );

    let mut prep_cols: Vec<String> = Vec::new();
    for &(name, prep_expr) in &unique_group_specs {
        let q = quote_ident(name);
        if prep_expr == q {
            prep_cols.push(q);
        } else {
            prep_cols.push(format!("{prep_expr} AS {q}"));
        }
    }
    let target_col_qs: Vec<String> = targets
        .iter()
        .enumerate()
        .map(|(j, t)| {
            let t_q = quote_ident(&t.col_alias(&pfx, j));
            prep_cols.push(format!("{} AS {t_q}", t.expr_sql()));
            t_q
        })
        .collect();

    let multi_target = targets.len() >= 2;
    let b_q = quote_ident(&format!("{pfx}b"));
    let gate_b0 = |col_q: &str| -> String {
        if multi_target {
            format!("CASE WHEN {b_q} = 0 THEN {col_q} END")
        } else {
            col_q.to_string()
        }
    };

    let mut b0_agg_exprs: Vec<(String, String)> = Vec::new(); // (agg_sql, alias_q)
    let mut outer_proj = unique_by_idents.clone();
    let mut out_types: Vec<SqlValType> = Vec::with_capacity(disambig.len());

    for (i, (agg, inp)) in disambig.iter().zip(resolved_inputs.iter()).enumerate() {
        let alias_q = quote_ident(&agg_aliases_owned[i]);
        let tmp_q = quote_ident(&format!("{pfx}agg_{i}"));
        let needs_cond_col = !matches!(
            agg.func,
            CoreAggFunc::Dc | CoreAggFunc::EstDc | CoreAggFunc::Values
        );
        let cond_col_q = if needs_cond_col {
            if let Some(ref cond) = inp.filter_bool_sql {
                let cq = quote_ident(&format!("{pfx}cond_{i}"));
                prep_cols.push(format!("COALESCE(({cond}), FALSE) AS {cq}"));
                Some(cq)
            } else {
                None
            }
        } else {
            None
        };
        let fclause = match &cond_col_q {
            Some(cq) => format!(" FILTER (WHERE {cq})"),
            None => String::new(),
        };

        match agg.func {
            CoreAggFunc::Count => {
                if inp.count_star {
                    b0_agg_exprs.push((format!("COUNT(*){fclause}"), tmp_q.clone()));
                } else {
                    let in_q = quote_ident(&format!("{pfx}in_{i}"));
                    prep_cols.push(format!("{} AS {in_q}", inp.non_empty_str_sql));
                    b0_agg_exprs.push((format!("COUNT({in_q}){fclause}"), tmp_q.clone()));
                }
                outer_proj.push(format!(
                    "COALESCE(CAST(SUM({}) AS BIGINT), 0) AS {alias_q}",
                    gate_b0(&tmp_q)
                ));
                out_types.push(SqlValType::Int);
            }
            CoreAggFunc::Sum => {
                let in_q = quote_ident(&format!("{pfx}in_{i}"));
                prep_cols.push(format!("{} AS {in_q}", inp.num_opt_sql));
                b0_agg_exprs.push((format!("SUM({in_q}){fclause}"), tmp_q.clone()));
                outer_proj.push(format!(
                    "COALESCE(CAST(SUM({}) AS DOUBLE), 0.0) AS {alias_q}",
                    gate_b0(&tmp_q)
                ));
                out_types.push(SqlValType::Float);
            }
            CoreAggFunc::Avg => {
                let in_q = quote_ident(&format!("{pfx}in_{i}"));
                let tmp_s = quote_ident(&format!("{pfx}agg_{i}_s"));
                let tmp_c = quote_ident(&format!("{pfx}agg_{i}_c"));
                prep_cols.push(format!("{} AS {in_q}", inp.num_opt_sql));
                b0_agg_exprs.push((format!("SUM({in_q}){fclause}"), tmp_s.clone()));
                b0_agg_exprs.push((format!("COUNT({in_q}){fclause}"), tmp_c.clone()));
                outer_proj.push(format!(
                    "CAST(SUM({}) / NULLIF(SUM({}), 0) AS DOUBLE) AS {alias_q}",
                    gate_b0(&tmp_s),
                    gate_b0(&tmp_c),
                ));
                out_types.push(SqlValType::Float);
            }
            CoreAggFunc::Min | CoreAggFunc::Earliest if agg_yields_event_time_ms(st, agg) => {
                let col = agg_event_time_col(st, agg).unwrap_or_else(|| "event_time_ms".to_string());
                let in_q = quote_ident(&format!("{pfx}in_{i}"));
                prep_cols.push(format!("CAST({} AS BIGINT) AS {in_q}", quote_ident(&col)));
                b0_agg_exprs.push((format!("MIN({in_q}){fclause}"), tmp_q.clone()));
                outer_proj.push(format!(
                    "CAST(MIN({}) AS BIGINT) AS {alias_q}",
                    gate_b0(&tmp_q)
                ));
                out_types.push(SqlValType::Int);
            }
            CoreAggFunc::Max | CoreAggFunc::Latest if agg_yields_event_time_ms(st, agg) => {
                let col = agg_event_time_col(st, agg).unwrap_or_else(|| "event_time_ms".to_string());
                let in_q = quote_ident(&format!("{pfx}in_{i}"));
                prep_cols.push(format!("CAST({} AS BIGINT) AS {in_q}", quote_ident(&col)));
                b0_agg_exprs.push((format!("MAX({in_q}){fclause}"), tmp_q.clone()));
                outer_proj.push(format!(
                    "CAST(MAX({}) AS BIGINT) AS {alias_q}",
                    gate_b0(&tmp_q)
                ));
                out_types.push(SqlValType::Int);
            }
            CoreAggFunc::Min => {
                let in_q = quote_ident(&format!("{pfx}in_{i}"));
                prep_cols.push(format!("{} AS {in_q}", inp.raw_val_sql));
                b0_agg_exprs.push((format!("MIN({in_q}){fclause}"), tmp_q.clone()));
                outer_proj.push(format!("MIN({}) AS {alias_q}", gate_b0(&tmp_q)));
                out_types.push(inp.val_ty);
            }
            CoreAggFunc::Max => {
                let in_q = quote_ident(&format!("{pfx}in_{i}"));
                prep_cols.push(format!("{} AS {in_q}", inp.raw_val_sql));
                b0_agg_exprs.push((format!("MAX({in_q}){fclause}"), tmp_q.clone()));
                outer_proj.push(format!("MAX({}) AS {alias_q}", gate_b0(&tmp_q)));
                out_types.push(inp.val_ty);
            }
            CoreAggFunc::Range => {
                let in_q = quote_ident(&format!("{pfx}in_{i}"));
                let tmp_hi = quote_ident(&format!("{pfx}agg_{i}_hi"));
                let tmp_lo = quote_ident(&format!("{pfx}agg_{i}_lo"));
                prep_cols.push(format!("{} AS {in_q}", inp.num_opt_sql));
                b0_agg_exprs.push((format!("MAX({in_q}){fclause}"), tmp_hi.clone()));
                b0_agg_exprs.push((format!("MIN({in_q}){fclause}"), tmp_lo.clone()));
                outer_proj.push(format!(
                    "CAST((MAX({}) - MIN({})) AS DOUBLE) AS {alias_q}",
                    gate_b0(&tmp_hi),
                    gate_b0(&tmp_lo),
                ));
                out_types.push(SqlValType::Float);
            }
            CoreAggFunc::Dc | CoreAggFunc::EstDc => {
                if let Some(j) = agg_target_idx[i] {
                    let dc_q = &target_col_qs[j];
                    if multi_target {
                        outer_proj.push(format!(
                            "CAST(COUNT(CASE WHEN {b_q} = {j} THEN {dc_q} END) AS BIGINT) AS {alias_q}"
                        ));
                    } else {
                        outer_proj.push(format!("CAST(COUNT({dc_q}) AS BIGINT) AS {alias_q}"));
                    }
                } else {
                    let col = by_shortcut_col(agg).expect("non-target dc must be by-col");
                    let ne = format!("NULLIF(CAST({} AS VARCHAR), '')", quote_ident(&col));
                    outer_proj.push(format!(
                        "CAST(CASE WHEN MAX({}) IS NOT NULL THEN 1 ELSE 0 END AS BIGINT) AS {alias_q}",
                        gate_b0(&ne)
                    ));
                }
                out_types.push(SqlValType::Int);
            }
            CoreAggFunc::Values => {
                if let Some(j) = agg_target_idx[i] {
                    let val_q = &target_col_qs[j];
                    let raw_list = if multi_target {
                        format!(
                            "COALESCE(list({val_q} ORDER BY {val_q}) FILTER (WHERE {b_q} = {j} AND {val_q} IS NOT NULL), CAST([] AS VARCHAR[]))"
                        )
                    } else {
                        format!(
                            "COALESCE(list({val_q} ORDER BY {val_q}) FILTER (WHERE {val_q} IS NOT NULL), CAST([] AS VARCHAR[]))"
                        )
                    };
                    let capped = duckdb_cap_list_cell_sql(&raw_list);
                    outer_proj.push(format!("{capped} AS {alias_q}"));
                } else {
                    let col = by_shortcut_col(agg).expect("non-target values must be by-col");
                    let v = format!(
                        "NULLIF(nano_trunc_utf8(CAST({} AS VARCHAR)), '')",
                        quote_ident(&col)
                    );
                    let gated = gate_b0(&v);
                    outer_proj.push(format!(
                        "CASE WHEN MAX({gated}) IS NOT NULL THEN CAST([MAX({gated})] AS VARCHAR[]) ELSE CAST([] AS VARCHAR[]) END AS {alias_q}"
                    ));
                }
                out_types.push(SqlValType::List);
            }
            _ => unreachable!("non-2stage agg filtered out above"),
        }
    }

    let part_clause = if unique_by_idents.is_empty() {
        String::new()
    } else {
        format!("PARTITION BY {} ", unique_by_idents.join(", "))
    };
    let group_clause = if unique_by_idents.is_empty() {
        String::new()
    } else {
        format!(" GROUP BY {}", unique_by_idents.join(", "))
    };

    let build_branch0 = |src_rel: &str, emit_branch_tag: bool| -> String {
        let t0_q = &target_col_qs[0];
        let mut inner_proj = unique_by_idents.clone();
        inner_proj.push(t0_q.clone());
        let mut inner_group = unique_by_idents.clone();
        inner_group.push(t0_q.clone());
        for (agg_sql, agg_q) in &b0_agg_exprs {
            inner_proj.push(format!("{agg_sql} AS {agg_q}"));
        }
        let b0_core = format!(
            "SELECT {} FROM {src_rel} GROUP BY {}",
            inner_proj.join(", "),
            inner_group.join(", "),
        );

        let b0_final_proj = |t0_expr: String| -> Vec<String> {
            let mut p = unique_by_idents.clone();
            if emit_branch_tag {
                p.push(format!("0 AS {b_q}"));
            }
            p.push(format!("{t0_expr} AS {t0_q}"));
            if emit_branch_tag {
                for (j, t_q) in target_col_qs.iter().enumerate().skip(1) {
                    if matches!(targets[j], PushdownDistinctTarget::Val(_)) {
                        p.push(format!("CAST(NULL AS VARCHAR) AS {t_q}"));
                    } else {
                        p.push(format!("NULL AS {t_q}"));
                    }
                }
            }
            for (_, agg_q) in &b0_agg_exprs {
                p.push(agg_q.clone());
            }
            p
        };

        if matches!(targets[0], PushdownDistinctTarget::Val(_)) {
            let rn_q = quote_ident(&format!("{pfx}rn"));
            let proj = b0_final_proj(format!(
                "CASE WHEN {t0_q} IS NOT NULL AND {rn_q} <= {DUCKDB_VALUES_MAX_ITEMS} THEN {t0_q} ELSE CAST(NULL AS VARCHAR) END"
            ));
            format!(
                "SELECT {} FROM (SELECT *, CASE WHEN {t0_q} IS NOT NULL THEN ROW_NUMBER() OVER ({part_clause}ORDER BY {t0_q} ASC NULLS LAST) ELSE NULL END AS {rn_q} FROM ({b0_core}) AS \"_dc_b0\") AS \"_dc_b0_rn\"",
                proj.join(", "),
            )
        } else if emit_branch_tag {
            let proj = b0_final_proj(t0_q.clone());
            format!(
                "SELECT {} FROM ({b0_core}) AS \"_dc_b0\"",
                proj.join(", "),
            )
        } else {
            b0_core
        }
    };

    let base_sql = if !multi_target {
        let prep_rel = format!(
            "(SELECT {} FROM {prev_rel}) AS \"_dc_prep\"",
            prep_cols.join(", ")
        );
        let stage1_body = build_branch0(&prep_rel, false);
        format!(
            "SELECT {} FROM ({stage1_body}) AS \"_dc_stage1\"{group_clause}",
            outer_proj.join(", "),
        )
    } else {
        let prep_cte_q = quote_ident(&format!("{pfx}prep"));
        let mut branches: Vec<String> = Vec::with_capacity(targets.len());
        branches.push(build_branch0(&prep_cte_q, true));

        for (j, t) in targets.iter().enumerate().skip(1) {
            let tj_q = &target_col_qs[j];
            let mut sel = unique_by_idents.clone();
            sel.push(format!("{j} AS {b_q}"));
            for (k, tk_q) in target_col_qs.iter().enumerate() {
                if k == j {
                    sel.push(tk_q.clone());
                } else if matches!(targets[k], PushdownDistinctTarget::Val(_)) {
                    sel.push(format!("CAST(NULL AS VARCHAR) AS {tk_q}"));
                } else {
                    sel.push(format!("NULL AS {tk_q}"));
                }
            }
            for (_, agg_q) in &b0_agg_exprs {
                sel.push(format!("NULL AS {agg_q}"));
            }

            let mut gb = unique_by_idents.clone();
            gb.push(tj_q.clone());
            match t {
                PushdownDistinctTarget::Dc(_) => {
                    branches.push(format!(
                        "SELECT {} FROM {prep_cte_q} WHERE {tj_q} IS NOT NULL GROUP BY {}",
                        sel.join(", "),
                        gb.join(", "),
                    ));
                }
                PushdownDistinctTarget::Val(_) => {
                    // Keep the rank truncation inside `CASE WHEN ROW_NUMBER() <= MAX THEN val ELSE
                    // NULL END` followed by `WHERE val IS NOT NULL` (rather than `QUALIFY
                    // ROW_NUMBER() <= MAX`) so DuckDB's `TopNWindowElimination` optimizer does NOT
                    // rewrite our spillable `PhysicalWindow` back into `arg_min_nulls_last(...,
                    // 100)` (`MinMaxNState`, ~2.5 KiB/group non-spillable heap allocation that
                    // OOMs past ~100k groups!).
                    let mut inner_sel = unique_by_idents.clone();
                    inner_sel.push(tj_q.clone());
                    let mut rn_proj = unique_by_idents.clone();
                    rn_proj.push(format!(
                        "CASE WHEN ROW_NUMBER() OVER ({part_clause}ORDER BY {tj_q} ASC NULLS LAST) <= {DUCKDB_VALUES_MAX_ITEMS} THEN {tj_q} ELSE CAST(NULL AS VARCHAR) END AS {tj_q}"
                    ));
                    branches.push(format!(
                        "SELECT {} FROM (SELECT {} FROM (SELECT {} FROM {prep_cte_q} WHERE {tj_q} IS NOT NULL GROUP BY {}) AS \"_dc_b{j}_g\") AS \"_dc_b{j}\" WHERE {tj_q} IS NOT NULL",
                        sel.join(", "),
                        rn_proj.join(", "),
                        inner_sel.join(", "),
                        gb.join(", "),
                    ));
                }
            }
        }

        format!(
            "SELECT {} FROM (WITH {prep_cte_q} AS MATERIALIZED (SELECT {} FROM {prev_rel}) {}) AS \"_dc_stage1\"{group_clause}",
            outer_proj.join(", "),
            prep_cols.join(", "),
            branches.join(" UNION ALL "),
        )
    };

    let sql = if order_by.is_empty() {
        base_sql
    } else {
        format!(
            "SELECT * FROM ({base_sql}) AS \"_dc_out\" ORDER BY {}",
            order_by.join(", "),
        )
    };
    Ok(Some((sql, out_types)))
}

fn register_stats_agg_metadata(
    st: &mut SqlCompileState,
    agg: &Aggregation,
    out_ty: SqlValType,
    next_cols: &mut Vec<String>,
    next_types: &mut HashMap<String, SqlValType>,
    next_epoch: &mut HashSet<String>,
    record_call_aliases: bool,
) {
    let alias = agg.output_alias();
    if agg_yields_event_time_ms(st, agg) {
        next_epoch.insert(alias.clone());
    }
    next_cols.push(alias.clone());
    next_types.insert(alias.clone(), out_ty);
    st.derived_fields.insert(alias.clone());
    if record_call_aliases {
        if let Some(ref rf) = agg.field {
            st.agg_alias_by_call
                .insert(format!("{}({})", agg.func.as_str(), rf), alias.clone());
            st.agg_alias_by_call
                .entry(format!("{}_{}", agg.func.as_str(), rf.replace('.', "_")))
                .or_insert_with(|| alias.clone());
            let mapped = st.resolve_col(rf);
            st.agg_alias_by_call
                .insert(format!("{}({})", agg.func.as_str(), mapped), alias.clone());
            st.agg_alias_by_call
                .entry(format!("{}_{}", agg.func.as_str(), mapped.replace('.', "_")))
                .or_insert(alias);
        }
    }
}

fn alloc_duckdb_out_alias(logical: &str, used_lower: &mut HashSet<String>) -> String {
    if used_lower.insert(logical.to_ascii_lowercase()) {
        return logical.to_string();
    }
    let mut suffix = 2usize;
    loop {
        let cand = format!("{logical}_{suffix}");
        if used_lower.insert(cand.to_ascii_lowercase()) {
            return cand;
        }
        suffix += 1;
    }
}

fn resolve_or_alloc_cur_target_col(st: &mut SqlCompileState, logical_target: &str) -> String {
    if let Some(mapped) = st.logical_to_duckdb.get(logical_target) {
        if st.cur_cols.iter().any(|c| c == mapped) {
            return mapped.clone();
        }
    }
    if st.cur_cols.iter().any(|c| c == logical_target) {
        return logical_target.to_string();
    }
    if st
        .cur_cols
        .iter()
        .any(|c| c.eq_ignore_ascii_case(logical_target))
    {
        let mut used_lower: HashSet<String> = st
            .cur_cols
            .iter()
            .map(|c| c.to_ascii_lowercase())
            .collect();
        let disambig = alloc_duckdb_out_alias(logical_target, &mut used_lower);
        st.logical_to_duckdb
            .insert(logical_target.to_string(), disambig.clone());
        st.duckdb_to_logical
            .insert(disambig.clone(), logical_target.to_string());
        disambig
    } else {
        logical_target.to_string()
    }
}

fn compile_stats_cte(
    st: &mut SqlCompileState,
    prev_rel: &str,
    aggregations: &[Aggregation],
    group_by: Option<&[String]>,
) -> Result<String, String> {
    let resolved_gb: Vec<String> = group_by
        .into_iter()
        .flatten()
        .map(|g| st.resolve_col(g))
        .collect();
    let mut disambig = aggregations.to_vec();
    Aggregation::disambiguate_default_aliases_against(&mut disambig, &resolved_gb);

    let mut group_specs: Vec<(String, String)> = Vec::new();
    let mut seen_gb: HashSet<String> = HashSet::new();
    let mut used_out_lower: HashSet<String> = HashSet::new();
    let mut next_l2d: HashMap<String, String> = HashMap::new();
    let mut next_d2l: HashMap<String, String> = HashMap::new();
    let mut proj = Vec::new();
    let mut group_exprs = Vec::new();
    let mut order_by = Vec::new();
    let mut next_cols = Vec::new();
    let mut next_types = HashMap::new();
    let mut next_epoch = HashSet::new();

    if let Some(gb) = group_by {
        for g in gb {
            let resolved = st.resolve_col(g);
            if !seen_gb.insert(resolved.clone()) {
                continue;
            }
            let logical_lbl = st.logical_name(&resolved).to_string();
            let out_name = alloc_duckdb_out_alias(&resolved, &mut used_out_lower);
            if out_name != logical_lbl {
                next_l2d.insert(logical_lbl.clone(), out_name.clone());
                next_d2l.insert(out_name.clone(), logical_lbl);
            }
            let q = quote_ident(&out_name);
            if st.should_coalesce_action_with_activity_name(&resolved) {
                let expr = st.col_ref_sql(&resolved);
                proj.push(format!("{expr} AS {q}"));
                group_exprs.push(expr.clone());
                order_by.push(format!("{q} ASC NULLS LAST"));
                group_specs.push((out_name.clone(), expr));
            } else if st.has_col(&resolved) {
                let src_q = quote_ident(&resolved);
                if out_name == resolved {
                    proj.push(src_q.clone());
                } else {
                    proj.push(format!("{src_q} AS {q}"));
                }
                group_exprs.push(src_q.clone());
                order_by.push(format!("{q} ASC NULLS LAST"));
                group_specs.push((out_name.clone(), src_q));
            } else {
                proj.push(format!("'' AS {q}"));
                group_exprs.push(q.clone());
                order_by.push(format!("{q} ASC NULLS LAST"));
                group_specs.push((out_name.clone(), "''".to_string()));
            }
            if st.epoch_ms_cols.contains(&resolved) && st.has_col(&resolved) {
                next_epoch.insert(out_name.clone());
            }
            next_cols.push(out_name.clone());
            next_types.insert(out_name.clone(), st.col_type(&resolved));
            st.derived_fields.insert(out_name);
        }
    }

    // Disambiguate aggregation output aliases case-insensitively against BOTH group-by keys
    // and earlier aggregation aliases (e.g. `| stats count as AUID by auid`) while preserving
    // logical restoration via `next_d2l`!
    for agg in &mut disambig {
        let logical_alias = agg.output_alias();
        let duck_alias = alloc_duckdb_out_alias(&logical_alias, &mut used_out_lower);
        if duck_alias != logical_alias {
            agg.alias = Some(duck_alias.clone());
            next_l2d.insert(logical_alias.clone(), duck_alias.clone());
            next_d2l.insert(duck_alias, logical_alias);
        }
    }

    let spillable_opt = try_compile_spillable_pushdown_group_sql(
        st,
        prev_rel,
        &group_specs,
        &disambig,
        &order_by,
    )?;

    let grouped = !group_exprs.is_empty();
    let sql = if let Some((spill_sql, out_types)) = spillable_opt {
        for (agg, out_ty) in disambig.iter().zip(out_types.into_iter()) {
            register_stats_agg_metadata(
                st,
                agg,
                out_ty,
                &mut next_cols,
                &mut next_types,
                &mut next_epoch,
                true,
            );
        }
        spill_sql
    } else {
        // R2-10: Preserve exact upstream incoming order (ascending, descending from
        // `| sort -event_time_ms`, equal timestamps, and NULLs!) when any agg uses `list()`
        // by attaching a streaming monotonic ordinal `ROW_NUMBER() OVER ()` to `prev_rel`.
        let has_list = disambig.iter().any(|a| matches!(a.func, CoreAggFunc::List));
        let (effective_rel, list_ord_col_q): (String, Option<String>) = if has_list {
            let agg_aliases: Vec<String> = disambig.iter().map(|a| a.output_alias()).collect();
            let pfx = choose_internal_prefix(
                st.cur_cols
                    .iter()
                    .map(String::as_str)
                    .chain(group_specs.iter().map(|(n, _)| n.as_str()))
                    .chain(agg_aliases.iter().map(String::as_str)),
            );
            let ord_q = quote_ident(&format!("{pfx}list_ord"));
            (
                format!(
                    "(SELECT *, ROW_NUMBER() OVER () AS {ord_q} FROM {prev_rel}) AS \"_list_ord_src\""
                ),
                Some(ord_q),
            )
        } else {
            (prev_rel.to_string(), None)
        };
        for agg in &disambig {
            let alias = agg.output_alias();
            let (agg_sql, out_ty) =
                compile_agg_sql_with_opts(st, agg, grouped, list_ord_col_q.as_deref())?;
            proj.push(format!("{agg_sql} AS {}", quote_ident(&alias)));
            register_stats_agg_metadata(
                st,
                agg,
                out_ty,
                &mut next_cols,
                &mut next_types,
                &mut next_epoch,
                true,
            );
        }
        if group_exprs.is_empty() {
            format!("SELECT {} FROM {effective_rel}", proj.join(", "))
        } else {
            // Wave 6B: groups in key order (ascending), as every other engine.
            format!(
                "SELECT {} FROM {effective_rel} GROUP BY {} ORDER BY {}",
                proj.join(", "),
                group_exprs.join(", "),
                order_by.join(", ")
            )
        }
    };

    st.cur_cols = next_cols;
    st.cur_types = next_types;
    st.epoch_ms_cols = next_epoch;
    st.logical_to_duckdb = next_l2d;
    st.duckdb_to_logical = next_d2l;

    Ok(sql)
}

fn compile_timechart_cte(
    st: &mut SqlCompileState,
    prev_rel: &str,
    span_ms: i64,
    aggregations: &[Aggregation],
    split_by: &[String],
) -> Result<String, String> {
    let mut disambig = aggregations.to_vec();
    Aggregation::disambiguate_default_aliases(&mut disambig);

    let ts_col = st.resolve_col("event_time_ms");
    let bucket_expr = format!(
        "(CAST(FLOOR(CAST({} AS DOUBLE) / {span_ms}.0) AS BIGINT) * {span_ms})",
        quote_ident(&ts_col)
    );
    let mut group_specs = vec![("_time_bucket_ms".to_string(), bucket_expr.clone())];
    let mut seen_gb: HashSet<String> = HashSet::from(["_time_bucket_ms".to_string()]);
    let mut used_out_lower: HashSet<String> = HashSet::from(["_time_bucket_ms".to_string()]);
    let mut next_l2d: HashMap<String, String> = HashMap::new();
    let mut next_d2l: HashMap<String, String> = HashMap::new();
    let mut proj = vec![format!("{bucket_expr} AS \"_time_bucket_ms\"")];
    let mut group_by = vec![bucket_expr];
    let mut order_by = vec!["\"_time_bucket_ms\" ASC".to_string()];
    let mut next_cols = vec!["_time_bucket_ms".to_string()];
    let mut next_types = HashMap::new();
    next_types.insert("_time_bucket_ms".to_string(), SqlValType::Int);
    st.derived_fields.insert("_time_bucket_ms".to_string());
    st.time_bucket_aliases.insert("_time_bucket_ms".to_string());
    st.time_bucket_aliases.insert("time_bucket".to_string());
    st.time_bucket_aliases.insert("_time".to_string());
    st.time_bucket_aliases.insert("timestamp".to_string());

    for g in split_by {
        let resolved = st.resolve_col(g);
        if !seen_gb.insert(resolved.clone()) {
            continue;
        }
        let logical_lbl = st.logical_name(&resolved).to_string();
        let out_name = alloc_duckdb_out_alias(&resolved, &mut used_out_lower);
        if out_name != logical_lbl {
            next_l2d.insert(logical_lbl.clone(), out_name.clone());
            next_d2l.insert(out_name.clone(), logical_lbl);
        }
        let q = quote_ident(&out_name);
        if st.should_coalesce_action_with_activity_name(&resolved) {
            let expr = st.col_ref_sql(&resolved);
            proj.push(format!("{expr} AS {q}"));
            group_by.push(expr.clone());
            order_by.push(format!("{q} ASC NULLS LAST"));
            group_specs.push((out_name.clone(), expr));
        } else if st.has_col(&resolved) {
            let src_q = quote_ident(&resolved);
            if out_name == resolved {
                proj.push(src_q.clone());
            } else {
                proj.push(format!("{src_q} AS {q}"));
            }
            group_by.push(src_q.clone());
            order_by.push(format!("{q} ASC NULLS LAST"));
            group_specs.push((out_name.clone(), src_q));
        } else {
            proj.push(format!("'' AS {q}"));
            group_by.push("''".to_string());
            group_specs.push((out_name.clone(), "''".to_string()));
        }
        next_cols.push(out_name.clone());
        next_types.insert(out_name.clone(), st.col_type(&resolved));
        st.derived_fields.insert(out_name);
    }

    for agg in &mut disambig {
        let logical_alias = agg.output_alias();
        let duck_alias = alloc_duckdb_out_alias(&logical_alias, &mut used_out_lower);
        if duck_alias != logical_alias {
            agg.alias = Some(duck_alias.clone());
            next_l2d.insert(logical_alias.clone(), duck_alias.clone());
            next_d2l.insert(duck_alias, logical_alias);
        }
    }

    let spillable_opt = try_compile_spillable_pushdown_group_sql(
        st,
        prev_rel,
        &group_specs,
        &disambig,
        &order_by,
    )?;

    let mut next_epoch = HashSet::new();
    let sql = if let Some((spill_sql, out_types)) = spillable_opt {
        for (agg, out_ty) in disambig.iter().zip(out_types.into_iter()) {
            register_stats_agg_metadata(
                st,
                agg,
                out_ty,
                &mut next_cols,
                &mut next_types,
                &mut next_epoch,
                false,
            );
        }
        spill_sql
    } else {
        let has_list = disambig.iter().any(|a| matches!(a.func, CoreAggFunc::List));
        let (effective_rel, list_ord_col_q): (String, Option<String>) = if has_list {
            let agg_aliases: Vec<String> = disambig.iter().map(|a| a.output_alias()).collect();
            let pfx = choose_internal_prefix(
                st.cur_cols
                    .iter()
                    .map(String::as_str)
                    .chain(group_specs.iter().map(|(n, _)| n.as_str()))
                    .chain(agg_aliases.iter().map(String::as_str)),
            );
            let ord_q = quote_ident(&format!("{pfx}list_ord"));
            (
                format!(
                    "(SELECT *, ROW_NUMBER() OVER () AS {ord_q} FROM {prev_rel}) AS \"_list_ord_src\""
                ),
                Some(ord_q),
            )
        } else {
            (prev_rel.to_string(), None)
        };
        for agg in &disambig {
            let alias = agg.output_alias();
            let (agg_sql, out_ty) =
                compile_agg_sql_with_opts(st, agg, true, list_ord_col_q.as_deref())?;
            proj.push(format!("{agg_sql} AS {}", quote_ident(&alias)));
            register_stats_agg_metadata(
                st,
                agg,
                out_ty,
                &mut next_cols,
                &mut next_types,
                &mut next_epoch,
                false,
            );
        }
        format!(
            "SELECT * FROM (SELECT {} FROM {effective_rel} GROUP BY {}) AS \"_tc_out\" ORDER BY {}",
            proj.join(", "),
            group_by.join(", "),
            order_by.join(", ")
        )
    };
    st.epoch_ms_cols = next_epoch;

    st.cur_cols = next_cols;
    st.cur_types = next_types;
    st.logical_to_duckdb = next_l2d;
    st.duckdb_to_logical = next_d2l;

    Ok(sql)
}

/// Returns `true` when EVERY aggregation in a `Command::EventStats` stage can execute
/// as a single-pass DuckDB SQL window function (`<agg> OVER (PARTITION BY ...)`) without
/// materializing `"_stream_src"` or emitting a companion `GROUP BY + LEFT JOIN` CTE.
///
/// Eligible functions: `Count`, `Sum`, `Avg`, `Min`, `Max`, `Stdev`, `Var` with NO
/// `condition` (`FILTER (WHERE ...)`). Distinct/order/list/quantile/conditional aggregates
/// (`Dc`, `EstDc`, `Values`, `List`, `Median`, `Perc*`, `Earliest`, `Latest`, `Mode`,
/// `First`, `Last`, `Range`, or `condition.is_some()`) keep the companion `GROUP BY + LEFT JOIN`.
pub(crate) fn eventstats_is_windowable(aggregations: &[Aggregation]) -> bool {
    aggregations.iter().all(|agg| {
        agg.condition.is_none()
            && matches!(
                agg.func,
                CoreAggFunc::Count
                    | CoreAggFunc::Sum
                    | CoreAggFunc::Avg
                    | CoreAggFunc::Min
                    | CoreAggFunc::Max
                    | CoreAggFunc::Stdev
                    | CoreAggFunc::Var
            )
    })
}

fn compile_window_agg_sql(
    st: &SqlCompileState,
    agg: &Aggregation,
    over_clause: &str,
) -> Result<(String, SqlValType), String> {
    let (raw_val_sql, non_empty_str_sql, num_opt_sql, val_ty) =
        if let Some(ref fexpr) = agg.field_expr {
            let (esql, ety) = eval_expr_to_duckdb_sql(st, fexpr)?;
            let non_empty = format!("NULLIF(CAST(({esql}) AS VARCHAR), '')");
            let num_opt = eval_expr_as_opt_double_sql(st, fexpr)?;
            (esql, non_empty, num_opt, ety)
        } else if let Some(ref field) = agg.field {
            if field == "*" {
                (
                    "*".to_string(),
                    "'*'".to_string(),
                    "1.0".to_string(),
                    SqlValType::Str,
                )
            } else {
                let col = st.resolve_col(field);
                let raw = st.col_non_empty_sql(&col);
                let non_empty_s = format!("NULLIF({}, '')", st.col_as_varchar_sql(&col));
                let num_opt = st.col_as_opt_double_sql(&col);
                (raw, non_empty_s, num_opt, st.col_type(&col))
            }
        } else {
            (
                "*".to_string(),
                "NULL".to_string(),
                "CAST(NULL AS DOUBLE)".to_string(),
                SqlValType::Str,
            )
        };

    Ok(match agg.func {
        CoreAggFunc::Count => {
            if (agg.field.is_none() || agg.field.as_deref() == Some("*"))
                && agg.field_expr.is_none()
            {
                (
                    format!("CAST(COUNT(*){over_clause} AS BIGINT)"),
                    SqlValType::Int,
                )
            } else {
                (
                    format!("CAST(COUNT({non_empty_str_sql}){over_clause} AS BIGINT)"),
                    SqlValType::Int,
                )
            }
        }
        CoreAggFunc::Sum => (
            format!("COALESCE(CAST(SUM({num_opt_sql}){over_clause} AS DOUBLE), 0.0)"),
            SqlValType::Float,
        ),
        CoreAggFunc::Avg => (
            format!("CAST(AVG({num_opt_sql}){over_clause} AS DOUBLE)"),
            SqlValType::Float,
        ),
        CoreAggFunc::Min => (format!("MIN({raw_val_sql}){over_clause}"), val_ty),
        CoreAggFunc::Max => (format!("MAX({raw_val_sql}){over_clause}"), val_ty),
        CoreAggFunc::Stdev => (
            format!("CAST(stddev_pop({num_opt_sql}){over_clause} AS DOUBLE)"),
            SqlValType::Float,
        ),
        CoreAggFunc::Var => (
            format!("CAST(var_pop({num_opt_sql}){over_clause} AS DOUBLE)"),
            SqlValType::Float,
        ),
        other => {
            return Err(format!(
                "Aggregation `{other:?}` is not windowable in single-pass eventstats"
            ));
        }
    })
}

fn compile_eventstats_cte(
    st: &mut SqlCompileState,
    prev_rel: &str,
    cte_name: &str,
    aggregations: &[Aggregation],
    group_by: Option<&[String]>,
    extra_ctes: &mut Vec<String>,
) -> Result<String, String> {
    if aggregations.is_empty() {
        return Ok(format!("SELECT * FROM {prev_rel}"));
    }
    let mut disambig = aggregations.to_vec();
    Aggregation::disambiguate_default_aliases(&mut disambig);

    let resolved_gb: Vec<String> = group_by
        .into_iter()
        .flatten()
        .map(|g| st.resolve_col(g))
        .collect();

    // Fast single-pass windowed SQL path (NAN-6090): eliminates `"_stream_src" AS MATERIALIZED`
    // and the companion `GROUP BY + LEFT JOIN` when all aggregations are windowable!
    if eventstats_is_windowable(&disambig) {
        let partition_exprs: Vec<String> = resolved_gb
            .iter()
            .filter(|g| st.has_col(g) || st.should_coalesce_action_with_activity_name(g))
            .map(|g| st.col_ref_sql(g))
            .collect();
        let over_clause = if partition_exprs.is_empty() {
            " OVER ()".to_string()
        } else {
            format!(" OVER (PARTITION BY {})", partition_exprs.join(", "))
        };
        // Pre-compile window expressions BEFORE updating output alias mappings so input column
        // references in later aggs still resolve against `prev_rel`!
        let mut compiled_wins = Vec::with_capacity(disambig.len());
        for agg in &disambig {
            let (win_sql, out_ty) = compile_window_agg_sql(st, agg, &over_clause)?;
            compiled_wins.push((
                agg.output_alias(),
                win_sql,
                out_ty,
                agg_yields_event_time_ms(st, agg),
            ));
        }
        let mut proj: Vec<(String, String)> = st
            .cur_cols
            .iter()
            .map(|c| (c.clone(), quote_ident(c)))
            .collect();
        for (logical_alias, win_sql, out_ty, yields_epoch_ms) in compiled_wins {
            let target_col = resolve_or_alloc_cur_target_col(st, &logical_alias);
            let item = format!("{win_sql} AS {}", quote_ident(&target_col));
            if let Some(slot) = proj.iter_mut().find(|(n, _)| n == &target_col) {
                slot.1 = item;
            } else {
                proj.push((target_col.clone(), item));
                st.cur_cols.push(target_col.clone());
            }
            st.cur_types.insert(target_col.clone(), out_ty);
            if yields_epoch_ms {
                st.epoch_ms_cols.insert(target_col.clone());
            } else {
                st.epoch_ms_cols.remove(&target_col);
            }
            st.derived_fields.insert(target_col);
        }
        let cols_sql: Vec<String> = proj.into_iter().map(|(_, s)| s).collect();
        return Ok(format!("SELECT {} FROM {prev_rel}", cols_sql.join(", ")));
    }

    // Companion CTE + LEFT JOIN (or CROSS JOIN when ungrouped) fallback for non-windowable
    // aggregates (`dc`, `median`, `perc99`, `values`, `list`, `earliest`, `latest`, `mode`,
    // and conditional `count(eval(...))`)!
    // Deduplicate `resolved_gb` and omit missing columns (matching `eventstats_is_windowable`),
    // and isolate companion-CTE aggregate outputs under a collision-free `{ev_pfx}evagg_{ai}`
    // alias so `eventstats dc(dst_ip) as src_ip by src_ip` stays 2-stage spillable and never
    // collides with `by` keys or existing columns (P1 #4).
    let agg_cte_name = format!("{cte_name}_evagg");
    let agg_cte_q = quote_ident(&agg_cte_name);

    let mut existing_gb: Vec<String> = Vec::new();
    let mut seen_gb: HashSet<String> = HashSet::new();
    for g in &resolved_gb {
        if (st.has_col(g) || st.should_coalesce_action_with_activity_name(g))
            && seen_gb.insert(g.clone())
        {
            existing_gb.push(g.clone());
        }
    }

    let mut group_specs: Vec<(String, String)> = Vec::with_capacity(existing_gb.len());
    let mut agg_proj = Vec::with_capacity(existing_gb.len() + disambig.len());
    let mut gb_idents = Vec::with_capacity(existing_gb.len());
    for g in &existing_gb {
        let q = quote_ident(g);
        if st.should_coalesce_action_with_activity_name(g) {
            let expr = st.col_ref_sql(g);
            agg_proj.push(format!("{expr} AS {q}"));
            gb_idents.push(expr.clone());
            group_specs.push((g.clone(), expr));
        } else {
            agg_proj.push(q.clone());
            gb_idents.push(q.clone());
            group_specs.push((g.clone(), q));
        }
    }

    let target_aliases: Vec<String> = disambig.iter().map(|a| a.output_alias()).collect();
    let ev_pfx = choose_internal_prefix(
        st.cur_cols
            .iter()
            .map(String::as_str)
            .chain(existing_gb.iter().map(String::as_str))
            .chain(target_aliases.iter().map(String::as_str)),
    );
    let ev_disambig: Vec<Aggregation> = disambig
        .iter()
        .enumerate()
        .map(|(ai, a)| {
            let mut cloned = a.clone();
            cloned.alias = Some(format!("{ev_pfx}evagg_{ai}"));
            cloned
        })
        .collect();

    let mut join_select: Vec<String> = st
        .cur_cols
        .iter()
        .map(|c| format!("l.{}", quote_ident(c)))
        .collect();
    let grouped = !gb_idents.is_empty();
    let spillable_opt =
        try_compile_spillable_pushdown_group_sql(st, prev_rel, &group_specs, &ev_disambig, &[])?;

    let (agg_body, out_types): (String, Vec<SqlValType>) =
        if let Some((spill_sql, out_types)) = spillable_opt {
            (spill_sql, out_types)
        } else {
            let has_list = ev_disambig.iter().any(|a| matches!(a.func, CoreAggFunc::List));
            let (effective_rel, list_ord_col_q): (String, Option<String>) = if has_list {
                let ord_q = quote_ident(&format!("{ev_pfx}list_ord"));
                (
                    format!(
                        "(SELECT *, ROW_NUMBER() OVER () AS {ord_q} FROM {prev_rel}) AS \"_list_ord_src\""
                    ),
                    Some(ord_q),
                )
            } else {
                (prev_rel.to_string(), None)
            };
            let mut out_types = Vec::with_capacity(ev_disambig.len());
            for agg in &ev_disambig {
                let internal_alias = agg.output_alias();
                let (agg_sql, out_ty) =
                    compile_agg_sql_with_opts(st, agg, grouped, list_ord_col_q.as_deref())?;
                agg_proj.push(format!("{agg_sql} AS {}", quote_ident(&internal_alias)));
                out_types.push(out_ty);
            }
            let body = if gb_idents.is_empty() {
                format!("SELECT {} FROM {effective_rel}", agg_proj.join(", "))
            } else {
                format!(
                    "SELECT {} FROM {effective_rel} GROUP BY {}",
                    agg_proj.join(", "),
                    gb_idents.join(", ")
                )
            };
            (body, out_types)
        };

    let yields_epoch_flags: Vec<bool> = disambig
        .iter()
        .map(|a| agg_yields_event_time_ms(st, a))
        .collect();
    for ((ai, target_alias), out_ty) in target_aliases.iter().enumerate().zip(out_types.into_iter())
    {
        let internal_q = quote_ident(&format!("{ev_pfx}evagg_{ai}"));
        let target_col = resolve_or_alloc_cur_target_col(st, target_alias);
        let out_expr = format!("r.{internal_q} AS {}", quote_ident(&target_col));
        if let Some(pos) = st.cur_cols.iter().position(|c| c == &target_col) {
            join_select[pos] = out_expr;
        } else {
            join_select.push(out_expr);
            st.cur_cols.push(target_col.clone());
        }
        st.cur_types.insert(target_col.clone(), out_ty);
        if yields_epoch_flags[ai] {
            st.epoch_ms_cols.insert(target_col.clone());
        } else {
            st.epoch_ms_cols.remove(&target_col);
        }
        st.derived_fields.insert(target_col);
    }
    extra_ctes.push(format!("{agg_cte_q} AS ({agg_body})"));

    if existing_gb.is_empty() {
        Ok(format!(
            "SELECT {} FROM {prev_rel} AS l CROSS JOIN {agg_cte_q} AS r",
            join_select.join(", ")
        ))
    } else {
        let on_clause: Vec<String> = existing_gb
            .iter()
            .map(|g| {
                let q = quote_ident(g);
                let l_expr = st.col_ref_sql_qualified(g, Some("l"));
                format!("{l_expr} IS NOT DISTINCT FROM r.{q}")
            })
            .collect();
        Ok(format!(
            "SELECT {} FROM {prev_rel} AS l LEFT JOIN {agg_cte_q} AS r ON {}",
            join_select.join(", "),
            on_clause.join(" AND ")
        ))
    }
}

#[allow(clippy::too_many_arguments)]
fn compile_top_rare_cte(
    st: &mut SqlCompileState,
    prev_rel: &str,
    field: &str,
    limit: usize,
    by_fields: &[String],
    show_percent: bool,
    is_rare: bool,
    inject_bounds: bool,
) -> String {
    let mut raw_fields = Vec::with_capacity(1 + by_fields.len());
    raw_fields.push(st.resolve_col(field));
    for bf in by_fields {
        let r = st.resolve_col(bf);
        if !raw_fields.iter().any(|seen| seen == &r) {
            raw_fields.push(r);
        }
    }
    let mut used_out_lower: HashSet<String> = HashSet::with_capacity(raw_fields.len() + 2);
    let mut next_l2d: HashMap<String, String> = HashMap::new();
    let mut next_d2l: HashMap<String, String> = HashMap::new();
    let mut out_fields: Vec<String> = Vec::with_capacity(raw_fields.len());
    let mut inner_proj: Vec<String> = Vec::with_capacity(raw_fields.len());
    let mut inner_gb: Vec<String> = Vec::with_capacity(raw_fields.len());
    let mut next_types = HashMap::new();

    for f in &raw_fields {
        let logical_lbl = st.logical_name(f).to_string();
        let out_name = alloc_duckdb_out_alias(f, &mut used_out_lower);
        if out_name != logical_lbl {
            next_l2d.insert(logical_lbl.clone(), out_name.clone());
            next_d2l.insert(out_name.clone(), logical_lbl);
        }
        let out_q = quote_ident(&out_name);
        if st.should_coalesce_action_with_activity_name(f) || !st.has_col(f) {
            inner_proj.push(format!("{} AS {out_q}", st.col_ref_sql(f)));
        } else if out_name == *f {
            inner_proj.push(out_q);
        } else {
            inner_proj.push(format!("{} AS {out_q}", quote_ident(f)));
        }
        inner_gb.push(st.col_ref_sql(f));
        next_types.insert(out_name.clone(), st.col_type(f));
        st.derived_fields.insert(out_name.clone());
        out_fields.push(out_name);
    }

    let count_out = alloc_duckdb_out_alias("count", &mut used_out_lower);
    if count_out != "count" {
        next_l2d.insert("count".to_string(), count_out.clone());
        next_d2l.insert(count_out.clone(), "count".to_string());
    }
    let count_q = quote_ident(&count_out);
    let f_idents: Vec<String> = out_fields.iter().map(|f| quote_ident(f)).collect();
    let f_list = f_idents.join(", ");
    let dir = if is_rare { "ASC" } else { "DESC" };
    let mut order_by = vec![format!("{count_q} {dir}")];
    for fi in &f_idents {
        order_by.push(format!("{fi} ASC NULLS LAST"));
    }
    let mut next_cols = out_fields;
    next_cols.push(count_out.clone());
    next_types.insert(count_out.clone(), SqlValType::Int);
    st.derived_fields.insert(count_out);

    let mut inner_agg_exprs = vec!["CAST(COUNT(*) AS BIGINT) AS \"__tr_cnt\"".to_string()];
    let mut outer_parts = vec![f_list, format!("\"__tr_cnt\" AS {count_q}")];
    if show_percent {
        let pct_out = alloc_duckdb_out_alias("percent", &mut used_out_lower);
        if pct_out != "percent" {
            next_l2d.insert("percent".to_string(), pct_out.clone());
            next_d2l.insert(pct_out.clone(), "percent".to_string());
        }
        let pct_q = quote_ident(&pct_out);
        next_cols.push(pct_out.clone());
        next_types.insert(pct_out.clone(), SqlValType::Float);
        st.derived_fields.insert(pct_out);
        outer_parts.push(format!(
            "(CAST(\"__tr_cnt\" AS DOUBLE) * 100.0 / NULLIF(CAST(SUM(\"__tr_cnt\") OVER () AS DOUBLE), 0.0)) AS {pct_q}"
        ));
    }
    if inject_bounds
        && st.has_col("event_time_ms")
        && !used_out_lower.contains(&super::detections::INTERNAL_MAX_TS_COL.to_ascii_lowercase())
    {
        let max_ts_col = super::detections::INTERNAL_MAX_TS_COL;
        used_out_lower.insert(max_ts_col.to_ascii_lowercase());
        inner_agg_exprs.push("CAST(MAX(\"event_time_ms\") AS BIGINT) AS \"__tr_max_ts\"".to_string());
        outer_parts.push(format!("\"__tr_max_ts\" AS {}", quote_ident(max_ts_col)));
        next_cols.push(max_ts_col.to_string());
        next_types.insert(max_ts_col.to_string(), SqlValType::Int);
        st.derived_fields.insert(max_ts_col.to_string());
    }
    let outer_proj = outer_parts.join(", ");
    st.cur_cols = next_cols;
    st.cur_types = next_types;
    st.logical_to_duckdb = next_l2d;
    st.duckdb_to_logical = next_d2l;

    format!(
        "SELECT {outer_proj} FROM \
         (SELECT {}, {} FROM {prev_rel} GROUP BY {}) AS \"_tr_agg\" \
         ORDER BY {} LIMIT {limit}",
        inner_proj.join(", "),
        inner_agg_exprs.join(", "),
        inner_gb.join(", "),
        order_by.join(", ")
    )
}

/// DuckDB SQL rendering an epoch-ms BIGINT expression as the RFC3339 millisecond string
/// `format_epoch_ms_rfc3339` produces (`2023-11-14T23:14:21.000Z`). NULL stays NULL.
pub(super) fn epoch_ms_rfc3339_sql(expr: &str) -> String {
    format!("strftime(epoch_ms(CAST({expr} AS BIGINT)), '%Y-%m-%dT%H:%M:%S.%gZ')")
}

/// The epoch-ms column a time-valued `earliest` / `latest` / `min` / `max` reads, or `None`
/// when the aggregation is not over the event time.
fn agg_event_time_col(st: &SqlCompileState, agg: &Aggregation) -> Option<String> {
    if agg.field_expr.is_some() {
        return None;
    }
    // Value-form `func(eval(...))` aggregates evaluate an expression, not the event time.
    if agg.condition.is_some() && agg.field.is_none() {
        return None;
    }
    let is_time_name =
        |f: &str| matches!(f.trim(), "timestamp" | "_time" | "time" | "event_time_ms");
    match agg.func {
        CoreAggFunc::Earliest | CoreAggFunc::Latest => match agg.field.as_deref() {
            None => Some("event_time_ms".to_string()),
            Some(f) if is_time_name(f) => Some("event_time_ms".to_string()),
            _ => None,
        },
        CoreAggFunc::Min | CoreAggFunc::Max => {
            let f = agg.field.as_deref()?;
            let col = st.resolve_col(f);
            if col == "_time_bucket_ms" && st.has_col(&col) {
                return Some(col);
            }
            if st.epoch_ms_cols.contains(&col) && st.has_col(&col) {
                return Some(col);
            }
            if (col == "event_time_ms" || is_time_name(f)) && st.has_col("event_time_ms") {
                return Some("event_time_ms".to_string());
            }
            None
        }
        _ => None,
    }
}

fn agg_yields_event_time_ms(st: &SqlCompileState, agg: &Aggregation) -> bool {
    agg_event_time_col(st, agg).is_some()
}

fn compile_agg_sql_with_opts(
    st: &SqlCompileState,
    agg: &Aggregation,
    grouped: bool,
    list_ord_col: Option<&str>,
) -> Result<(String, SqlValType), String> {
    let inp = resolve_pushdown_agg_inputs(st, agg)?;
    let filter_clause = match &inp.filter_bool_sql {
        Some(bsql) => format!(" FILTER (WHERE {bsql})"),
        None => String::new(),
    };
    let raw_val_sql = inp.raw_val_sql;
    let non_empty_str_sql = inp.non_empty_str_sql;
    let num_opt_sql = inp.num_opt_sql;
    let val_ty = inp.val_ty;

    Ok(match agg.func {
        CoreAggFunc::Count => {
            if inp.count_star {
                (
                    format!("CAST(COUNT(*){filter_clause} AS BIGINT)"),
                    SqlValType::Int,
                )
            } else {
                (
                    format!("CAST(COUNT({non_empty_str_sql}){filter_clause} AS BIGINT)"),
                    SqlValType::Int,
                )
            }
        }
        CoreAggFunc::Dc | CoreAggFunc::EstDc => (
            format!("CAST(COUNT(DISTINCT {non_empty_str_sql}){filter_clause} AS BIGINT)"),
            SqlValType::Int,
        ),
        CoreAggFunc::Sum => (
            format!("COALESCE(CAST(SUM({num_opt_sql}){filter_clause} AS DOUBLE), 0.0)"),
            SqlValType::Float,
        ),
        CoreAggFunc::Avg => (
            format!("CAST(AVG({num_opt_sql}){filter_clause} AS DOUBLE)"),
            SqlValType::Float,
        ),
        CoreAggFunc::Min | CoreAggFunc::Max if agg_yields_event_time_ms(st, agg) => {
            let col = agg_event_time_col(st, agg).unwrap_or_else(|| "event_time_ms".to_string());
            let f = if matches!(agg.func, CoreAggFunc::Min) { "MIN" } else { "MAX" };
            (
                format!("CAST({f}({}){filter_clause} AS BIGINT)", quote_ident(&col)),
                SqlValType::Int,
            )
        }
        CoreAggFunc::Min => (
            format!("MIN({raw_val_sql}){filter_clause}"),
            val_ty,
        ),
        CoreAggFunc::Max => (
            format!("MAX({raw_val_sql}){filter_clause}"),
            val_ty,
        ),
        CoreAggFunc::Values => {
            let bounded_v = format!(
                "NULLIF(nano_trunc_utf8(CAST(({non_empty_str_sql}) AS VARCHAR)), '')"
            );
            let list_filter = match &inp.filter_bool_sql {
                Some(inner) => format!(" FILTER (WHERE ({inner}) AND ({bounded_v} IS NOT NULL))"),
                None => format!(" FILTER (WHERE {bounded_v} IS NOT NULL)"),
            };
            let is_wide = agg
                .field
                .as_deref()
                .is_some_and(|f| is_wide_pushdown_values_col(&st.resolve_col(f)))
                || agg
                    .field_expr
                    .as_ref()
                    .is_some_and(|e| eval_expr_references_wide_col(st, e))
                || (agg.field.is_none()
                    && agg.field_expr.is_none()
                    && agg
                        .condition
                        .as_ref()
                        .is_some_and(|e| eval_expr_references_wide_col(st, e)));
            let raw_list = if grouped && !is_wide {
                format!(
                    "COALESCE(list_slice(list(DISTINCT {bounded_v} ORDER BY {bounded_v}){list_filter}, 1, {DUCKDB_VALUES_MAX_ITEMS}), CAST([] AS VARCHAR[]))"
                )
            } else {
                format!(
                    "COALESCE(min(DISTINCT {bounded_v}, {DUCKDB_VALUES_MAX_ITEMS}){list_filter}, CAST([] AS VARCHAR[]))"
                )
            };
            (duckdb_cap_list_cell_sql(&raw_list), SqlValType::List)
        }
        CoreAggFunc::List => {
            // P1-19 + R2-10: NEVER build an unbounded `list(v)` across a 4M-row group before
            // slicing, and NEVER sort by `event_time_ms` (which reverses `| sort -event_time_ms`)!
            // `arg_min(v, list_ord_col, 100)` maintains a bounded O(100) streaming heap per group,
            // preserves duplicate values, keeps 100% exact incoming order (ascending, descending,
            // tied timestamps, and NULLs) via `ROW_NUMBER() OVER ()`, and caps cell bytes via
            // `duckdb_cap_list_cell_sql`.
            let bounded_v = format!(
                "NULLIF(nano_trunc_utf8(CAST(({non_empty_str_sql}) AS VARCHAR)), '')"
            );
            let list_filter = match &inp.filter_bool_sql {
                Some(inner) => format!(" FILTER (WHERE ({inner}) AND ({bounded_v} IS NOT NULL))"),
                None => format!(" FILTER (WHERE {bounded_v} IS NOT NULL)"),
            };
            let ord = list_ord_col.unwrap_or("0");
            let raw_list = format!(
                "COALESCE(arg_min({bounded_v}, {ord}, {DUCKDB_VALUES_MAX_ITEMS}){list_filter}, CAST([] AS VARCHAR[]))"
            );
            (duckdb_cap_list_cell_sql(&raw_list), SqlValType::List)
        }
        CoreAggFunc::Median => (
            format!("CAST(quantile_cont({num_opt_sql}, 0.5){filter_clause} AS DOUBLE)"),
            SqlValType::Float,
        ),
        CoreAggFunc::Perc95 => (
            format!("CAST(quantile_cont({num_opt_sql}, 0.95){filter_clause} AS DOUBLE)"),
            SqlValType::Float,
        ),
        CoreAggFunc::Percentile(p) | CoreAggFunc::HistogramQuantile(p) => {
            let frac = ((p as f64).clamp(0.0, 100.0)) / 100.0;
            (
                format!("CAST(quantile_cont({num_opt_sql}, {frac:?}){filter_clause} AS DOUBLE)"),
                SqlValType::Float,
            )
        }
        CoreAggFunc::Stdev => (
            format!("CAST(stddev_pop({num_opt_sql}){filter_clause} AS DOUBLE)"),
            SqlValType::Float,
        ),
        CoreAggFunc::Var => (
            format!("CAST(var_pop({num_opt_sql}){filter_clause} AS DOUBLE)"),
            SqlValType::Float,
        ),
        CoreAggFunc::Range => (
            format!(
                "CAST((MAX({num_opt_sql}){filter_clause} - MIN({num_opt_sql}){filter_clause}) AS DOUBLE)"
            ),
            SqlValType::Float,
        ),
        CoreAggFunc::Mode => (
            format!("mode({non_empty_str_sql}){filter_clause}"),
            SqlValType::Str,
        ),
        CoreAggFunc::First => (
            format!("first({raw_val_sql}){filter_clause}"),
            val_ty,
        ),
        CoreAggFunc::Last => (
            format!("last({raw_val_sql}){filter_clause}"),
            val_ty,
        ),
        CoreAggFunc::Earliest => {
            if agg.field.is_none()
                || agg
                    .field
                    .as_deref()
                    .is_some_and(|f| matches!(f, "timestamp" | "_time" | "time" | "event_time_ms"))
            {
                (
                    format!("MIN(\"event_time_ms\"){filter_clause}"),
                    SqlValType::Int,
                )
            } else {
                (
                    format!(
                        "arg_min({raw_val_sql}, \"event_time_ms\"){filter_clause}"
                    ),
                    val_ty,
                )
            }
        }
        CoreAggFunc::Latest => {
            if agg.field.is_none()
                || agg
                    .field
                    .as_deref()
                    .is_some_and(|f| matches!(f, "timestamp" | "_time" | "time" | "event_time_ms"))
            {
                (
                    format!("MAX(\"event_time_ms\"){filter_clause}"),
                    SqlValType::Int,
                )
            } else {
                (
                    format!(
                        "arg_max({raw_val_sql}, \"event_time_ms\"){filter_clause}"
                    ),
                    val_ty,
                )
            }
        }
        other => {
            return Err(format!(
                "Aggregation `{}()` not supported in DuckDB pushdown",
                other.as_str()
            ));
        }
    })
}

// ============================================================================
// SearchExpr & EvalExpression -> DuckDB SQL
// ============================================================================

fn concept_to_duckdb_sql(
    st: &SqlCompileState,
    concept: nanosiem_core::schema::ocsf_predicates::Concept,
) -> Option<String> {
    use nanosiem_core::schema::ocsf_predicates::Concept;
    let unset_disp = format!(
        "({} OR {})",
        compile_col_cmp_sql(
            st,
            "disposition_id",
            Comparator::Eq,
            &CoreValue::String("0".to_string()),
        ),
        compile_col_cmp_sql(
            st,
            "disposition_id",
            Comparator::Eq,
            &CoreValue::String(String::new()),
        ),
    );
    let unset_act_id = format!(
        "({} OR {})",
        compile_col_cmp_sql(
            st,
            "action_id",
            Comparator::Eq,
            &CoreValue::String("0".to_string()),
        ),
        compile_col_cmp_sql(
            st,
            "action_id",
            Comparator::Eq,
            &CoreValue::String(String::new()),
        ),
    );
    match concept {
        Concept::Blocked => {
            let disp_vals: Vec<String> = ["2", "3", "4", "6", "25", "26"]
                .into_iter()
                .map(str::to_string)
                .collect();
            let disp_in = compile_col_in_list_sql(st, "disposition_id", &disp_vals);
            let act_eq = compile_col_cmp_sql(
                st,
                "action_id",
                Comparator::Eq,
                &CoreValue::String("2".to_string()),
            );
            let label_vals: Vec<String> = [
                "deny",
                "denied",
                "block",
                "blocked",
                "drop",
                "dropped",
                "reject",
                "rejected",
                "prevented",
            ]
            .into_iter()
            .map(str::to_string)
            .collect();
            let act_text = compile_col_in_list_sql(st, "action", &label_vals);
            let act_name = compile_col_in_list_sql(st, "activity_name", &label_vals);
            Some(format!(
                "({disp_in} OR ({unset_disp} AND {act_eq}) OR ({unset_disp} AND {unset_act_id} AND ({act_text} OR {act_name})))"
            ))
        }
        Concept::Allowed => {
            let disp_vals: Vec<String> = ["1", "8"].into_iter().map(str::to_string).collect();
            let disp_in = compile_col_in_list_sql(st, "disposition_id", &disp_vals);
            let act_eq = compile_col_cmp_sql(
                st,
                "action_id",
                Comparator::Eq,
                &CoreValue::String("1".to_string()),
            );
            let label_vals: Vec<String> = [
                "allow",
                "allowed",
                "permit",
                "permitted",
                "accept",
                "accepted",
            ]
            .into_iter()
            .map(str::to_string)
            .collect();
            let act_text = compile_col_in_list_sql(st, "action", &label_vals);
            let act_name = compile_col_in_list_sql(st, "activity_name", &label_vals);
            Some(format!(
                "({disp_in} OR ({unset_disp} AND {act_eq}) OR ({unset_disp} AND {unset_act_id} AND ({act_text} OR {act_name})))"
            ))
        }
        _ => None,
    }
}

#[allow(dead_code)]
pub(super) fn search_expr_to_duckdb_sql(
    st: &SqlCompileState,
    expr: &SearchExpr,
) -> Result<String, String> {
    search_expr_to_duckdb_sql_with_in_subsearch(st, expr, &mut |_, _, _, _, _| {
        Err("Unresolved IN subsearch cannot run in DuckDB pushdown".to_string())
    })
}

pub(super) fn search_expr_to_duckdb_sql_with_in_subsearch<F>(
    st: &SqlCompileState,
    expr: &SearchExpr,
    on_in_subsearch: &mut F,
) -> Result<String, String>
where
    F: FnMut(
        &SqlCompileState,
        &str,
        &Query,
        bool,
        Option<Dataset>,
    ) -> Result<String, String>,
{
    match expr {
        SearchExpr::Keyword(kw) => {
            let t = kw.trim().trim_matches('*');
            if t.is_empty() {
                Ok("TRUE".to_string())
            } else if t.contains(['*', '?']) {
                let pat_lit = sql_string_lit(&keyword_glob_regex_pattern(t));
                if st.has_col("_all_text_leaves") {
                    Ok(format!(
                        "COALESCE(list_bool_or(list_transform(CAST(from_json(\"_all_text_leaves\", '[\"VARCHAR\"]') AS VARCHAR[]), lambda s: nano_regex(s, {pat_lit}, true))), FALSE)"
                    ))
                } else {
                    let checks: Vec<String> = st
                        .cur_types
                        .keys()
                        .filter(|c| !c.starts_with("__nano_"))
                        .map(|c| {
                            format!(
                                "nano_regex(COALESCE(CAST({} AS VARCHAR), ''), {pat_lit}, true)",
                                quote_ident(c)
                            )
                        })
                        .collect();
                    if checks.is_empty() {
                        Ok("FALSE".to_string())
                    } else {
                        Ok(format!("({})", checks.join(" OR ")))
                    }
                }
            } else if st.has_col("_all_text_leaves") {
                let lit = sql_string_lit(t);
                let text_hit = format!(
                    "COALESCE(list_bool_or(list_transform(CAST(from_json(\"_all_text_leaves\", '[\"VARCHAR\"]') AS VARCHAR[]), lambda s: contains(lower(s), lower({lit})))), FALSE)"
                );
                if uuid::Uuid::parse_str(t).is_ok() && st.has_col("_id") {
                    Ok(format!(
                        "(lower(COALESCE(CAST(\"_id\" AS VARCHAR), '')) = lower({lit}) OR {text_hit})"
                    ))
                } else {
                    Ok(text_hit)
                }
            } else {
                // Carbon-13 P0-5: NEVER fail open to `TRUE` when `_all_text_leaves` has been
                // projected away (e.g. after `| stats ... | where ...` or `| table ... | search`).
                let lit = sql_string_lit(t);
                let checks: Vec<String> = st
                    .cur_types
                    .keys()
                    .filter(|c| !c.starts_with("__nano_"))
                    .map(|c| {
                        format!(
                            "contains(lower(COALESCE(CAST({} AS VARCHAR), '')), lower({lit}))",
                            quote_ident(c)
                        )
                    })
                    .collect();
                if checks.is_empty() {
                    Ok("FALSE".to_string())
                } else {
                    Ok(format!("({})", checks.join(" OR ")))
                }
            }
        }
        SearchExpr::FieldFilter { field, op, value } => {
            if !st.derived_fields.contains(field.trim()) {
                if let CoreValue::String(s) = value {
                    if let Some(concept) =
                        nanosiem_core::schema::ocsf_predicates::npl_value_concept(field.trim(), s)
                    {
                        if let Some(sql) = concept_to_duckdb_sql(st, concept) {
                            match op {
                                Comparator::Eq => return Ok(sql),
                                Comparator::Ne => return Ok(format!("(NOT {sql})")),
                                _ => {}
                            }
                        }
                    }
                }
            }
            let candidates = st.resolve_filter_candidates(field);
            let is_neg = matches!(
                op,
                Comparator::Ne
                    | Comparator::NotRegex
                    | Comparator::NotLike
                    | Comparator::NotContains
                    | Comparator::NotStartsWith
                    | Comparator::NotEndsWith
            );
            let mut parts = Vec::with_capacity(candidates.len());
            for col in &candidates {
                parts.push(compile_col_cmp_sql(st, col, *op, value));
            }
            if parts.len() == 1 {
                Ok(parts.pop().unwrap())
            } else if is_neg {
                Ok(format!("({})", parts.join(" AND ")))
            } else {
                Ok(format!("({})", parts.join(" OR ")))
            }
        }
        SearchExpr::InList {
            field,
            values,
            negated,
        } => {
            if values.is_empty() {
                return Ok(if *negated { "TRUE" } else { "FALSE" }.to_string());
            }
            if !st.derived_fields.contains(field.trim()) {
                let mut concepts: Vec<nanosiem_core::schema::ocsf_predicates::Concept> = Vec::new();
                let mut rest: Vec<CoreValue> = Vec::new();
                for val in values {
                    if let CoreValue::String(s) = val {
                        if let Some(concept) =
                            nanosiem_core::schema::ocsf_predicates::npl_value_concept(
                                field.trim(),
                                s,
                            )
                        {
                            if !concepts.contains(&concept) {
                                concepts.push(concept);
                            }
                            continue;
                        }
                    }
                    rest.push(val.clone());
                }
                if !concepts.is_empty() {
                    let mut branches: Vec<String> = concepts
                        .into_iter()
                        .filter_map(|c| concept_to_duckdb_sql(st, c))
                        .collect();
                    if !rest.is_empty() {
                        branches.push(search_expr_to_duckdb_sql_with_in_subsearch(
                            st,
                            &SearchExpr::InList {
                                field: field.clone(),
                                values: rest,
                                negated: false,
                            },
                            on_in_subsearch,
                        )?);
                    }
                    let combined = format!("({})", branches.join(" OR "));
                    return Ok(if *negated {
                        format!("(NOT {combined})")
                    } else {
                        combined
                    });
                }
            }
            let candidates = st.resolve_filter_candidates(field);
            let raw_vals: Vec<String> = values.iter().map(core_value_to_str).collect();
            let mut branches: Vec<String> = Vec::new();
            for c in &candidates {
                let ip_col = is_ip_field(c);
                let mut cidrs = Vec::new();
                for rv in &raw_vals {
                    if ip_col {
                        if let Some(cidr) = parse_ip_cidr(rv) {
                            cidrs.push(cidr);
                        }
                    }
                }
                if !raw_vals.is_empty() {
                    branches.push(compile_col_in_list_sql(st, c, &raw_vals));
                }
                if !cidrs.is_empty() {
                    let lhs_v = st.col_as_varchar_sql(c);
                    for cidr in cidrs {
                        branches.push(duckdb_ip_cidr_sql(&lhs_v, cidr));
                    }
                }
            }
            let pos = if branches.is_empty() {
                "FALSE".to_string()
            } else {
                format!("({})", branches.join(" OR "))
            };
            Ok(if *negated { format!("(NOT {pos})") } else { pos })
        }
        SearchExpr::FunctionFilter {
            function,
            op,
            value,
        } => {
            let (lhs_sql, lhs_ty) = eval_expr_to_duckdb_sql(st, function)?;
            Ok(compile_expr_cmp_value_sql(&lhs_sql, lhs_ty, *op, value))
        }
        SearchExpr::FieldFunctionFilter {
            field,
            op,
            function,
        } => {
            let bin_op = match op {
                Comparator::Eq => Some(BinaryOperator::Eq),
                Comparator::Ne => Some(BinaryOperator::Ne),
                Comparator::Lt => Some(BinaryOperator::Lt),
                Comparator::Lte => Some(BinaryOperator::Lte),
                Comparator::Gt => Some(BinaryOperator::Gt),
                Comparator::Gte => Some(BinaryOperator::Gte),
                _ => None,
            };
            if let Some(bin_op) = bin_op {
                let expr = EvalExpression::BinaryOp {
                    left: Box::new(EvalExpression::Field(field.clone())),
                    op: bin_op,
                    right: Box::new(function.clone()),
                };
                let (sql, _) = eval_expr_to_duckdb_sql(st, &expr)?;
                return Ok(sql);
            }
            let col = st.resolve_col(field);
            let lhs_ty = st.col_type(&col);
            let lhs_sql = st.col_ref_sql(&col);
            let (rhs_sql, rhs_ty) = eval_expr_to_duckdb_sql(st, function)?;
            Ok(compile_two_exprs_cmp_sql(&lhs_sql, lhs_ty, *op, &rhs_sql, rhs_ty))
        }
        SearchExpr::BooleanFunction(expr) | SearchExpr::EvalPredicate(expr) => {
            eval_expr_as_bool_sql(st, expr)
        }
        SearchExpr::LiteralComparison { left, op, right } => {
            let ls = sql_string_lit(left);
            Ok(compile_expr_cmp_value_sql(&ls, SqlValType::Str, *op, right))
        }
        SearchExpr::And(l, r) => {
            let ls = search_expr_to_duckdb_sql_with_in_subsearch(st, l, on_in_subsearch)?;
            let rs = search_expr_to_duckdb_sql_with_in_subsearch(st, r, on_in_subsearch)?;
            Ok(format!("({ls} AND {rs})"))
        }
        SearchExpr::Or(l, r) => {
            let ls = search_expr_to_duckdb_sql_with_in_subsearch(st, l, on_in_subsearch)?;
            let rs = search_expr_to_duckdb_sql_with_in_subsearch(st, r, on_in_subsearch)?;
            Ok(format!("({ls} OR {rs})"))
        }
        SearchExpr::Not(inner) => Ok(format!(
            "(NOT ({}))",
            search_expr_to_duckdb_sql_with_in_subsearch(st, inner, on_in_subsearch)?
        )),
        SearchExpr::Group(inner) => {
            search_expr_to_duckdb_sql_with_in_subsearch(st, inner, on_in_subsearch)
        }
        SearchExpr::IocMatch { values, .. } => {
            if values.is_empty() {
                return Err("IOC match without literal values requires post-pipeline".to_string());
            }
            let raw_vals: Vec<String> = values.iter().map(core_value_to_str).collect();
            let cols = [
                "src_endpoint.ip",
                "dst_endpoint.ip",
                "query.hostname",
                "http_request.url.hostname",
                "http_request.url.url_string",
                "file.hashes.value",
                "process.file.hashes.value",
            ];
            let branches: Vec<String> = cols
                .iter()
                .filter(|c| st.has_col(c))
                .map(|c| compile_col_in_list_sql(st, c, &raw_vals))
                .collect();
            if branches.is_empty() {
                Ok("FALSE".to_string())
            } else {
                Ok(format!("({})", branches.join(" OR ")))
            }
        }
        SearchExpr::InSubsearch {
            field,
            subsearch,
            negated,
            subsearch_dataset,
        } => on_in_subsearch(st, field, subsearch, *negated, *subsearch_dataset),
    }
}

fn is_epoch_ms_col(col: &str) -> bool {
    matches!(
        col,
        "event_time_ms"
            | "_event_time_ms"
            | "ingest_time_ms"
            | "_ingest_time_ms"
            | "timestamp"
            | "_time"
            | "time"
    )
}

fn parse_iso8601_epoch_ms(s: &str) -> Option<i64> {
    let t = s.trim();
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(t) {
        return Some(dt.timestamp_millis());
    }
    if let Ok(ndt) = chrono::NaiveDateTime::parse_from_str(t, "%Y-%m-%d %H:%M:%S%.f") {
        return Some(ndt.and_utc().timestamp_millis());
    }
    if let Ok(ndt) = chrono::NaiveDateTime::parse_from_str(t, "%Y-%m-%dT%H:%M:%S%.f") {
        return Some(ndt.and_utc().timestamp_millis());
    }
    None
}

/// R3-a4-11: `IN (...)` uses the shared `=` rule (`duckdb_text_in_list_sql`), so `x IN (7, 8)`
/// matches `"007"` and `7.0` as in every other engine (it was a text-only `lower(x) IN`).
fn compile_col_in_list_sql(st: &SqlCompileState, col: &str, values: &[String]) -> String {
    let normalized_owned: Option<Vec<String>> =
        if is_epoch_ms_col(col) && st.col_type(col) == SqlValType::Int {
            Some(
                values
                    .iter()
                    .map(|v| {
                        parse_iso8601_epoch_ms(v)
                            .map(|ms| ms.to_string())
                            .unwrap_or_else(|| v.clone())
                    })
                    .collect(),
            )
        } else {
            None
        };
    let eff_values: &[String] = normalized_owned.as_deref().unwrap_or(values);
    let lhs_v = format!("COALESCE({}, '')", st.col_as_varchar_sql(col));
    let mut base = if st.array_leaf_cols.contains(col) && st.has_col(col) {
        let elem_pred = duckdb_text_in_list_sql("COALESCE(elem, '')", eff_values);
        let scalar_pred = duckdb_text_in_list_sql(&lhs_v, eff_values);
        format!(
            "(CASE \
               WHEN starts_with({lhs_v}, '[') AND suffix({lhs_v}, ']') AND TRY(json_type({lhs_v})) = 'ARRAY' \
               THEN (COALESCE(list_bool_or(list_transform(COALESCE(TRY(CAST(from_json({lhs_v}, '[\"VARCHAR\"]') AS VARCHAR[])), CAST([] AS VARCHAR[])), lambda elem: ({elem_pred}))), FALSE) OR ({scalar_pred})) \
               ELSE ({scalar_pred}) \
             END)"
        )
    } else {
        duckdb_text_in_list_sql(&lhs_v, eff_values)
    };
    let host_prefixes: Vec<String> = eff_values
        .iter()
        .filter(|v| super::adapter::short_hostname_equality_expands(col, v))
        .map(|v| {
            format!(
                "starts_with(lower({lhs_v}), lower({}))",
                sql_string_lit(&format!("{v}."))
            )
        })
        .collect();
    if !host_prefixes.is_empty() {
        base = format!("({base} OR {})", host_prefixes.join(" OR "));
    }
    base
}

fn compile_col_cmp_sql(
    st: &SqlCompileState,
    col: &str,
    op: Comparator,
    value: &CoreValue,
) -> String {
    let lhs_sql = st.col_ref_sql(col);
    let lhs_ty = st.col_type(col);
    let ip_col = is_ip_field(col);
    // Empirical RC-5b: when comparing an epoch-ms integer column (`event_time_ms`/`timestamp`)
    // against an ISO-8601 string literal, parse the literal to epoch ms for exact `HUGEINT` cmp.
    let epoch_val_owned: Option<CoreValue> = if is_epoch_ms_col(col) && lhs_ty == SqlValType::Int {
        if let CoreValue::String(s) = value {
            parse_iso8601_epoch_ms(s).map(|ms| CoreValue::String(ms.to_string()))
        } else {
            None
        }
    } else {
        None
    };
    let eff_value = epoch_val_owned.as_ref().unwrap_or(value);
    if st.array_leaf_cols.contains(col) && st.has_col(col) {
        let (pos_op, negated) = match op {
            Comparator::Ne => (Comparator::Eq, true),
            Comparator::NotRegex => (Comparator::Regex, true),
            Comparator::NotLike => (Comparator::Like, true),
            Comparator::NotContains => (Comparator::Contains, true),
            Comparator::NotStartsWith => (Comparator::StartsWith, true),
            Comparator::NotEndsWith => (Comparator::EndsWith, true),
            other => (other, false),
        };
        let lhs_v = st.col_as_varchar_sql(col);
        let elem_pred =
            compile_expr_cmp_value_sql_opt_ip("elem", SqlValType::Str, pos_op, eff_value, ip_col);
        let scalar_pred =
            compile_expr_cmp_value_sql_opt_ip(&lhs_sql, lhs_ty, pos_op, eff_value, ip_col);
        let pos_sql = format!(
            "(CASE \
               WHEN starts_with({lhs_v}, '[') AND suffix({lhs_v}, ']') AND TRY(json_type({lhs_v})) = 'ARRAY' \
               THEN (COALESCE(list_bool_or(list_transform(COALESCE(TRY(CAST(from_json({lhs_v}, '[\"VARCHAR\"]') AS VARCHAR[])), CAST([] AS VARCHAR[])), lambda elem: ({elem_pred}))), FALSE) OR ({scalar_pred})) \
               ELSE ({scalar_pred}) \
             END)"
        );
        return if negated {
            format!("(NOT {pos_sql})")
        } else {
            pos_sql
        };
    }
    if matches!(op, Comparator::Eq | Comparator::Ne) {
        if let CoreValue::String(s) = eff_value {
            if super::adapter::short_hostname_equality_expands(col, s) {
                let exact = compile_expr_cmp_value_sql_opt_ip(
                    &lhs_sql,
                    lhs_ty,
                    Comparator::Eq,
                    eff_value,
                    ip_col,
                );
                let lhs_v = st.col_as_varchar_sql(col);
                let fqdn = format!(
                    "starts_with(lower({lhs_v}), lower({}))",
                    sql_string_lit(&format!("{s}."))
                );
                let pos = format!("({exact} OR {fqdn})");
                return if op == Comparator::Ne {
                    format!("(NOT {pos})")
                } else {
                    pos
                };
            }
        }
    }
    compile_expr_cmp_value_sql_opt_ip(&lhs_sql, lhs_ty, op, eff_value, ip_col)
}

fn compile_expr_cmp_value_sql(
    lhs_sql: &str,
    lhs_ty: SqlValType,
    op: Comparator,
    value: &CoreValue,
) -> String {
    compile_expr_cmp_value_sql_opt_ip(lhs_sql, lhs_ty, op, value, false)
}

fn compile_expr_cmp_value_sql_opt_ip(
    lhs_sql: &str,
    lhs_ty: SqlValType,
    op: Comparator,
    value: &CoreValue,
    is_ip_col: bool,
) -> String {
    let lhs_str = if lhs_ty == SqlValType::Str {
        format!("COALESCE({lhs_sql}, '')")
    } else {
        format!("COALESCE(CAST(({lhs_sql}) AS VARCHAR), '')")
    };
    let raw = core_value_to_str(value);

    // Wildcard `*` existence & glob matching on `=` / `!=`.
    if let CoreValue::String(s) = value {
        if s == "*" {
            return match op {
                Comparator::Eq => format!("(({lhs_str}) <> '')"),
                Comparator::Ne => format!("(({lhs_str}) = '')"),
                _ => "TRUE".to_string(),
            };
        }
        if matches!(op, Comparator::Eq | Comparator::Ne) && (s.contains('*') || s.contains('?')) {
            // Same lowering as npl.rs and the native adapter: `*x*` is a case-insensitive
            // substring test (it crosses newlines), anything else an anchored regex.
            let inner = s.strip_prefix('*').and_then(|r| r.strip_suffix('*'));
            let m = match inner {
                Some(inner) if !inner.is_empty() && !inner.contains(['*', '?']) => {
                    duckdb_text_compare_sql(&lhs_str, &CmpOp::ContainsIgnoreCase, inner)
                }
                _ => duckdb_text_compare_sql(&lhs_str, &CmpOp::RegexIgnoreCase, &glob_to_regex(s)),
            };
            return if op == Comparator::Ne {
                format!("(NOT {m})")
            } else {
                m
            };
        }
    }

    // R3-a4-11: this used to be a fourth comparison implementation (DOUBLE numbers, DuckDB
    // `lower`, RE2 with dot-all). Text left sides now use the shared Gear-2 rules
    // (`duckdb_text_compare_sql`); typed numeric columns keep a native compare, exact for
    // integers.
    let typed_numeric = |sym: &str| -> Option<String> {
        if !matches!(lhs_ty, SqlValType::Int | SqlValType::Float) {
            return None;
        }
        match parse_numeric_lit(&raw)? {
            NumericLit::Int(ri) if lhs_ty == SqlValType::Int => Some(format!(
                "COALESCE((CAST(({lhs_sql}) AS HUGEINT) {sym} CAST({ri} AS HUGEINT)), FALSE)"
            )),
            NumericLit::Int(ri) => {
                Some(format!("COALESCE((CAST(({lhs_sql}) AS DOUBLE) {sym} {:?}), FALSE)", ri as f64))
            }
            NumericLit::Float(rf) => {
                Some(format!("COALESCE((CAST(({lhs_sql}) AS DOUBLE) {sym} {rf:?}), FALSE)"))
            }
        }
    };

    match op {
        Comparator::Eq => {
            if is_ip_col {
                if let Some(cidr) = parse_ip_cidr(&raw) {
                    return format!(
                        "({} OR {})",
                        duckdb_ip_cidr_sql(&lhs_str, cidr),
                        duckdb_text_compare_sql(&lhs_str, &CmpOp::Eq, &raw)
                    );
                }
            }
            match value {
                CoreValue::Regex(pat) => compile_regex_match_sql(&lhs_str, pat),
                CoreValue::Bool(b) if lhs_ty == SqlValType::Bool => {
                    let lit = if *b { "TRUE" } else { "FALSE" };
                    format!("COALESCE((({lhs_sql}) = {lit}), FALSE)")
                }
                _ => typed_numeric("=")
                    .unwrap_or_else(|| duckdb_text_compare_sql(&lhs_str, &CmpOp::Eq, &raw)),
            }
        }
        Comparator::Ne => {
            let pos = compile_expr_cmp_value_sql_opt_ip(lhs_sql, lhs_ty, Comparator::Eq, value, is_ip_col);
            format!("(NOT {pos})")
        }
        Comparator::Gt | Comparator::Gte | Comparator::Lt | Comparator::Lte => {
            let (sym, cmp) = match op {
                Comparator::Gt => (">", CmpOp::Gt),
                Comparator::Gte => (">=", CmpOp::Gte),
                Comparator::Lt => ("<", CmpOp::Lt),
                Comparator::Lte => ("<=", CmpOp::Lte),
                _ => unreachable!(),
            };
            typed_numeric(sym).unwrap_or_else(|| duckdb_text_compare_sql(&lhs_str, &cmp, &raw))
        }
        Comparator::Regex => compile_regex_match_sql(&lhs_str, &raw),
        Comparator::NotRegex => format!("(NOT {})", compile_regex_match_sql(&lhs_str, &raw)),
        Comparator::Contains => duckdb_text_compare_sql(&lhs_str, &CmpOp::ContainsIgnoreCase, &raw),
        Comparator::NotContains => format!(
            "(NOT {})",
            duckdb_text_compare_sql(&lhs_str, &CmpOp::ContainsIgnoreCase, &raw)
        ),
        Comparator::StartsWith => duckdb_text_compare_sql(
            &lhs_str,
            &CmpOp::RegexIgnoreCase,
            &format!("^{}", escape_regex_literal_text(&raw)),
        ),
        Comparator::NotStartsWith => format!(
            "(NOT {})",
            duckdb_text_compare_sql(&lhs_str, &CmpOp::RegexIgnoreCase, &format!("^{}", escape_regex_literal_text(&raw)))
        ),
        Comparator::EndsWith => duckdb_text_compare_sql(
            &lhs_str,
            &CmpOp::RegexIgnoreCase,
            &format!("{}$", escape_regex_literal_text(&raw)),
        ),
        Comparator::NotEndsWith => format!(
            "(NOT {})",
            duckdb_text_compare_sql(&lhs_str, &CmpOp::RegexIgnoreCase, &format!("{}$", escape_regex_literal_text(&raw)))
        ),
        Comparator::Like => format!(
            "(({lhs_str}) ILIKE {} ESCAPE '\\')",
            sql_string_lit(&escape_duckdb_like_pattern(&raw))
        ),
        Comparator::NotLike => format!(
            "(NOT (({lhs_str}) ILIKE {} ESCAPE '\\'))",
            sql_string_lit(&escape_duckdb_like_pattern(&raw))
        ),
    }
}

fn compile_two_exprs_cmp_sql(
    lhs_sql: &str,
    lhs_ty: SqlValType,
    op: Comparator,
    rhs_sql: &str,
    rhs_ty: SqlValType,
) -> String {
    let lhs_str = format!("COALESCE(CAST(({lhs_sql}) AS VARCHAR), '')");
    let rhs_str = format!("COALESCE(CAST(({rhs_sql}) AS VARCHAR), '')");
    match op {
        Comparator::Eq | Comparator::Ne => {
            let eq = if lhs_ty == SqlValType::Int && rhs_ty == SqlValType::Int {
                format!(
                    "COALESCE((CAST(({lhs_sql}) AS HUGEINT) = CAST(({rhs_sql}) AS HUGEINT)), FALSE)"
                )
            } else if lhs_ty == SqlValType::Int && rhs_ty == SqlValType::Str {
                format!(
                    "(CASE WHEN ({lhs_sql}) IS NULL THEN FALSE \
                      WHEN regexp_full_match(trim({rhs_str}), '[+-]?[0-9]+') AND TRY_CAST(trim({rhs_str}) AS HUGEINT) IS NOT NULL \
                        THEN CAST(({lhs_sql}) AS HUGEINT) = TRY_CAST(trim({rhs_str}) AS HUGEINT) \
                      ELSE COALESCE((CAST(({lhs_sql}) AS DOUBLE) = TRY_CAST(({rhs_sql}) AS DOUBLE)), FALSE) END)"
                )
            } else if lhs_ty == SqlValType::Str && rhs_ty == SqlValType::Int {
                format!(
                    "(CASE WHEN ({rhs_sql}) IS NULL THEN FALSE \
                      WHEN regexp_full_match(trim({lhs_str}), '[+-]?[0-9]+') AND TRY_CAST(trim({lhs_str}) AS HUGEINT) IS NOT NULL \
                        THEN TRY_CAST(trim({lhs_str}) AS HUGEINT) = CAST(({rhs_sql}) AS HUGEINT) \
                      ELSE COALESCE((TRY_CAST(({lhs_sql}) AS DOUBLE) = CAST(({rhs_sql}) AS DOUBLE)), FALSE) END)"
                )
            } else if matches!(lhs_ty, SqlValType::Int | SqlValType::Float)
                || matches!(rhs_ty, SqlValType::Int | SqlValType::Float)
            {
                format!(
                    "COALESCE((TRY_CAST(({lhs_sql}) AS DOUBLE) = TRY_CAST(({rhs_sql}) AS DOUBLE)), FALSE)"
                )
            } else if lhs_ty == SqlValType::Bool && rhs_ty == SqlValType::Bool {
                format!("COALESCE((({lhs_sql}) = ({rhs_sql})), FALSE)")
            } else {
                format!("(lower({lhs_str}) = lower({rhs_str}))")
            };
            if op == Comparator::Ne {
                format!("(NOT {eq})")
            } else {
                eq
            }
        }
        Comparator::Gt | Comparator::Gte | Comparator::Lt | Comparator::Lte => {
            let sym = match op {
                Comparator::Gt => ">",
                Comparator::Gte => ">=",
                Comparator::Lt => "<",
                Comparator::Lte => "<=",
                _ => unreachable!(),
            };
            if lhs_ty == SqlValType::Int && rhs_ty == SqlValType::Int {
                format!(
                    "COALESCE((CAST(({lhs_sql}) AS HUGEINT) {sym} CAST(({rhs_sql}) AS HUGEINT)), FALSE)"
                )
            } else if lhs_ty == SqlValType::Int && rhs_ty == SqlValType::Str {
                format!(
                    "(CASE WHEN ({lhs_sql}) IS NULL THEN FALSE \
                      WHEN regexp_full_match(trim({rhs_str}), '[+-]?[0-9]+') AND TRY_CAST(trim({rhs_str}) AS HUGEINT) IS NOT NULL \
                        THEN CAST(({lhs_sql}) AS HUGEINT) {sym} TRY_CAST(trim({rhs_str}) AS HUGEINT) \
                      ELSE COALESCE((CAST(({lhs_sql}) AS DOUBLE) {sym} TRY_CAST(({rhs_sql}) AS DOUBLE)), FALSE) END)"
                )
            } else if lhs_ty == SqlValType::Str && rhs_ty == SqlValType::Int {
                format!(
                    "(CASE WHEN ({rhs_sql}) IS NULL THEN FALSE \
                      WHEN regexp_full_match(trim({lhs_str}), '[+-]?[0-9]+') AND TRY_CAST(trim({lhs_str}) AS HUGEINT) IS NOT NULL \
                        THEN TRY_CAST(trim({lhs_str}) AS HUGEINT) {sym} CAST(({rhs_sql}) AS HUGEINT) \
                      ELSE COALESCE((TRY_CAST(({lhs_sql}) AS DOUBLE) {sym} CAST(({rhs_sql}) AS DOUBLE)), FALSE) END)"
                )
            } else if matches!(lhs_ty, SqlValType::Int | SqlValType::Float)
                && matches!(rhs_ty, SqlValType::Int | SqlValType::Float)
            {
                format!(
                    "COALESCE((TRY_CAST(({lhs_sql}) AS DOUBLE) {sym} TRY_CAST(({rhs_sql}) AS DOUBLE)), FALSE)"
                )
            } else {
                // R3-a4-11: the Gear-1 eval rule (exact integers; missing never orders).
                duckdb_text_order_two_sql(&lhs_str, &rhs_str, sym)
            }
        }
        Comparator::Contains => format!("contains(lower({lhs_str}), lower({rhs_str}))"),
        Comparator::NotContains => format!("(NOT contains(lower({lhs_str}), lower({rhs_str})))"),
        Comparator::Like => format!("nano_like(({lhs_str}), ({rhs_str}))"),
        Comparator::NotLike => format!("(NOT nano_like(({lhs_str}), ({rhs_str})))"),
        Comparator::Regex => format!("nano_regex(({lhs_str}), ({rhs_str}), true)"),
        Comparator::NotRegex => format!("(NOT nano_regex(({lhs_str}), ({rhs_str}), true))"),
        Comparator::StartsWith => format!("starts_with(lower({lhs_str}), lower({rhs_str}))"),
        Comparator::NotStartsWith => {
            format!("(NOT starts_with(lower({lhs_str}), lower({rhs_str})))")
        }
        Comparator::EndsWith => format!("suffix(lower({lhs_str}), lower({rhs_str}))"),
        Comparator::NotEndsWith => format!("(NOT suffix(lower({lhs_str}), lower({rhs_str})))"),
    }
}

/// Escape text for a literal match inside a Rust regex (same set as `regex::escape`).
fn escape_regex_literal_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 4);
    for c in text.chars() {
        if matches!(
            c,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$' | '#' | '&' | '-' | '~'
        ) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn compile_regex_match_sql(lhs_str: &str, pat: &str) -> String {
    // R3-a4-11: the Gear-1 regex engine and rule (case-insensitive unless the pattern opts out
    // with `(?-i)`; `.` does not match a newline unless `(?s)`), not RE2 with dot-all.
    duckdb_text_compare_sql(lhs_str, &CmpOp::RegexIgnoreCase, pat)
}

fn eval_expr_as_varchar_sql(st: &SqlCompileState, expr: &EvalExpression) -> Result<String, String> {
    let (sql, ty) = eval_expr_to_duckdb_sql(st, expr)?;
    if ty == SqlValType::Str {
        Ok(format!("COALESCE(({sql}), '')"))
    } else {
        Ok(format!("COALESCE(CAST(({sql}) AS VARCHAR), '')"))
    }
}

fn is_npl_timestamp_alias(field: &str) -> bool {
    let f = field.trim();
    f.eq_ignore_ascii_case("timestamp")
        || f.eq_ignore_ascii_case("_time")
        || f.eq_ignore_ascii_case("time")
}

/// Returns `Some(resolved_col)` when `expr` is a direct nPL datetime alias (`timestamp`, `_time`,
/// or `time`) resolving to an un-derived integer epoch-millisecond column (`event_time_ms`,
/// `_event_time_ms`, `timestamp`, `_time`, `time`, or `_time_bucket_ms` via a time-bucket alias).
///
/// Mirrors `post_processing/eval.rs` (NAN-3329) and ClickHouse SQL gen: `timestamp` / `_time` /
/// `time` evaluate in **epoch seconds** (`CAST(col AS DOUBLE) / 1000.0`) in numeric arithmetic
/// and comparisons, matching `now()` and `strptime()` without double-dividing derived `Float`
/// fields or altering `stats` min/max/earliest/latest RFC3339 formatting. Explicit `*_ms` storage
/// columns (`event_time_ms`, `ingest_time_ms`) keep millisecond units in `ingest_time_ms -
/// event_time_ms` arithmetic unless paired with an epoch-seconds operand.
fn epoch_ms_timestamp_alias_col(st: &SqlCompileState, expr: &EvalExpression) -> Option<String> {
    let EvalExpression::Field(f) = expr else {
        return None;
    };
    if !is_npl_timestamp_alias(f) {
        return None;
    }
    let col = st.resolve_col(f);
    if !st.has_col(&col) || st.col_type(&col) != SqlValType::Int {
        return None;
    }
    if is_epoch_ms_col(&col) && !st.derived_fields.contains(&col) {
        return Some(col);
    }
    if col == "_time_bucket_ms" && st.time_bucket_aliases.contains(f.trim()) {
        return Some(col);
    }
    None
}

/// Returns `Some(resolved_col)` when `expr` references an integer epoch-ms column that keeps
/// millisecond units by default (`st.epoch_ms_cols` aggregate/alias columns like `earliest(_time)
/// as f`, or explicit `*_ms` storage columns like `event_time_ms` / `ingest_time_ms`), and
/// converts to epoch seconds only when paired against an epoch-seconds operand (`now()`,
/// `strptime()`, or a `timestamp`/`_time`/`time` alias).
fn contextual_epoch_ms_field_col(st: &SqlCompileState, expr: &EvalExpression) -> Option<String> {
    let EvalExpression::Field(f) = expr else {
        return None;
    };
    let col = st.resolve_col(f);
    if !st.has_col(&col) || st.col_type(&col) != SqlValType::Int {
        return None;
    }
    if st.epoch_ms_cols.contains(&col)
        || (is_epoch_ms_col(&col) && !st.derived_fields.contains(&col))
    {
        Some(col)
    } else {
        None
    }
}

/// Returns `true` when `expr` contains an epoch-seconds timestamp subexpression (`now()`,
/// `strptime()`, or a normalized `timestamp`/`_time`/`time` alias), bounded by `MAX_EVAL_SQL_DEPTH`.
fn expr_uses_epoch_seconds_at_depth(
    st: &SqlCompileState,
    expr: &EvalExpression,
    depth: usize,
) -> bool {
    if depth >= MAX_EVAL_SQL_DEPTH {
        return false;
    }
    match expr {
        EvalExpression::Field(_) => epoch_ms_timestamp_alias_col(st, expr).is_some(),
        EvalExpression::Literal(_) => false,
        EvalExpression::FunctionCall { name, args } => {
            matches!(name.to_ascii_lowercase().as_str(), "now" | "strptime")
                || args
                    .iter()
                    .any(|a| expr_uses_epoch_seconds_at_depth(st, a, depth + 1))
        }
        EvalExpression::BinaryOp { left, right, .. } => {
            expr_uses_epoch_seconds_at_depth(st, left, depth + 1)
                || expr_uses_epoch_seconds_at_depth(st, right, depth + 1)
        }
    }
}

fn expr_uses_epoch_seconds(st: &SqlCompileState, expr: &EvalExpression) -> bool {
    expr_uses_epoch_seconds_at_depth(st, expr, 0)
}

fn epoch_ms_col_to_seconds_sql(st: &SqlCompileState, col: &str) -> String {
    format!("(CAST({} AS DOUBLE) / 1000.0)", st.col_ref_sql(col))
}

fn eval_binary_double_operand_sql(
    st: &SqlCompileState,
    expr: &EvalExpression,
    other: &EvalExpression,
) -> Result<String, String> {
    if let Some(col) = epoch_ms_timestamp_alias_col(st, expr) {
        return Ok(format!(
            "COALESCE({}, 0.0)",
            epoch_ms_col_to_seconds_sql(st, &col)
        ));
    }
    if expr_uses_epoch_seconds(st, other) {
        if let Some(col) = contextual_epoch_ms_field_col(st, expr) {
            return Ok(format!(
                "COALESCE({}, 0.0)",
                epoch_ms_col_to_seconds_sql(st, &col)
            ));
        }
    }
    eval_expr_as_double_sql(st, expr)
}

fn eval_binary_cmp_operand_sql(
    st: &SqlCompileState,
    expr: &EvalExpression,
    other: &EvalExpression,
) -> Result<(String, SqlValType), String> {
    if let Some(col) = epoch_ms_timestamp_alias_col(st, expr) {
        return Ok((epoch_ms_col_to_seconds_sql(st, &col), SqlValType::Float));
    }
    if expr_uses_epoch_seconds(st, other) {
        if let Some(col) = contextual_epoch_ms_field_col(st, expr) {
            return Ok((epoch_ms_col_to_seconds_sql(st, &col), SqlValType::Float));
        }
    }
    eval_expr_to_duckdb_sql(st, expr)
}

fn eval_expr_as_double_sql(st: &SqlCompileState, expr: &EvalExpression) -> Result<String, String> {
    if let Some(col) = epoch_ms_timestamp_alias_col(st, expr) {
        return Ok(format!(
            "COALESCE({}, 0.0)",
            epoch_ms_col_to_seconds_sql(st, &col)
        ));
    }
    let (sql, ty) = eval_expr_to_duckdb_sql(st, expr)?;
    Ok(match ty {
        SqlValType::Bool => format!("(CASE WHEN ({sql}) IS NULL THEN 0.0 WHEN ({sql}) THEN 1.0 ELSE 0.0 END)"),
        SqlValType::Int | SqlValType::Float => format!("COALESCE(CAST(({sql}) AS DOUBLE), 0.0)"),
        _ => format!("COALESCE(TRY_CAST(({sql}) AS DOUBLE), 0.0)"),
    })
}

fn eval_expr_as_opt_double_sql(
    st: &SqlCompileState,
    expr: &EvalExpression,
) -> Result<String, String> {
    if let Some(col) = epoch_ms_timestamp_alias_col(st, expr) {
        return Ok(epoch_ms_col_to_seconds_sql(st, &col));
    }
    let (sql, ty) = eval_expr_to_duckdb_sql(st, expr)?;
    Ok(match ty {
        SqlValType::Bool => format!("(CASE WHEN ({sql}) IS NULL THEN NULL WHEN ({sql}) THEN 1.0 ELSE 0.0 END)"),
        SqlValType::Int | SqlValType::Float => format!("CAST(({sql}) AS DOUBLE)"),
        _ => format!("TRY_CAST(({sql}) AS DOUBLE)"),
    })
}

fn eval_expr_as_bool_sql(st: &SqlCompileState, expr: &EvalExpression) -> Result<String, String> {
    let (sql, ty) = eval_expr_to_duckdb_sql(st, expr)?;
    Ok(match ty {
        SqlValType::Bool => format!("COALESCE(({sql}), FALSE)"),
        SqlValType::Int | SqlValType::Float => format!("COALESCE((({sql}) <> 0), FALSE)"),
        _ => format!(
            "(lower(trim(COALESCE(CAST(({sql}) AS VARCHAR), ''))) NOT IN ('', '0', 'false'))"
        ),
    })
}

pub(super) fn merge_types(tys: &[SqlValType]) -> SqlValType {
    if tys.iter().any(|&t| t == SqlValType::List) {
        SqlValType::List
    } else if tys.iter().any(|&t| t == SqlValType::Str) {
        SqlValType::Str
    } else if tys.iter().all(|&t| t == SqlValType::Bool) {
        SqlValType::Bool
    } else if tys.iter().any(|&t| t == SqlValType::Float) {
        SqlValType::Float
    } else if tys.iter().all(|&t| t == SqlValType::Int) {
        SqlValType::Int
    } else {
        SqlValType::Str
    }
}

pub(super) fn coerce_branch(sql: String, from: SqlValType, to: SqlValType) -> String {
    if from == to {
        sql
    } else if to == SqlValType::Str {
        format!("COALESCE(CAST(({sql}) AS VARCHAR), '')")
    } else if to == SqlValType::Float {
        match from {
            SqlValType::Bool => format!("(CASE WHEN ({sql}) THEN 1.0 ELSE 0.0 END)"),
            SqlValType::Int => format!("CAST(({sql}) AS DOUBLE)"),
            _ => format!("TRY_CAST(({sql}) AS DOUBLE)"),
        }
    } else {
        sql
    }
}

/// Maximum eval-expression nesting the DuckDB pushdown compiler will recurse through (f008).
pub(crate) const MAX_EVAL_SQL_DEPTH: usize = 128;

/// Byte budget for the DuckDB SQL compiled from ONE eval expression (f008). Several emitters
/// splice an argument's SQL more than once (`isnull(x)` → `(x) IS NULL OR CAST((x) ...)`), so
/// nesting them doubled the text per level (`O(2^depth)`). Every recursive step checks its
/// output against this budget, so a blow-up stops within a constant factor of the budget.
pub(crate) const MAX_EVAL_SQL_BYTES: usize = 256 * 1024;

thread_local! {
    /// Current recursion depth of [`eval_expr_to_duckdb_sql`] on this thread.
    static EVAL_SQL_DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// RAII depth counter for [`eval_expr_to_duckdb_sql`] (restored on every exit path, `?` included).
struct EvalSqlDepthGuard;

impl EvalSqlDepthGuard {
    fn enter() -> Result<Self, String> {
        EVAL_SQL_DEPTH.with(|d| {
            let cur = d.get();
            if cur >= MAX_EVAL_SQL_DEPTH {
                return Err(format!(
                    "eval expression is nested too deeply for DuckDB pushdown (max {MAX_EVAL_SQL_DEPTH} levels)"
                ));
            }
            d.set(cur + 1);
            Ok(EvalSqlDepthGuard)
        })
    }
}

impl Drop for EvalSqlDepthGuard {
    fn drop(&mut self) {
        EVAL_SQL_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
    }
}

/// Compile one eval expression to DuckDB SQL, bounded in depth and output size (f008).
pub(super) fn eval_expr_to_duckdb_sql(
    st: &SqlCompileState,
    expr: &EvalExpression,
) -> Result<(String, SqlValType), String> {
    let _depth = EvalSqlDepthGuard::enter()?;
    let (sql, ty) = eval_expr_to_duckdb_sql_unbounded(st, expr)?;
    if sql.len() > MAX_EVAL_SQL_BYTES {
        return Err(format!(
            "eval expression compiles to more than {MAX_EVAL_SQL_BYTES} bytes of DuckDB SQL; \
             simplify the nested functions or split them across eval stages"
        ));
    }
    Ok((sql, ty))
}

/// Coerce an expression into a DuckDB `VARCHAR[]` list for `mvindex`/`mvcount`/`mvjoin`/`mvfind`:
/// native DuckDB `List` expressions pass through directly, while JSON-array `VARCHAR` columns
/// (such as shredded `unmapped.*` primitive JSON arrays or multi-valued array leaves) decode
/// dynamically via `from_json(col, '["VARCHAR"]')` when `starts_with(col, '[') AND TRY(json_type(col)) = 'ARRAY'`.
fn mv_expr_as_varchar_list_sql(arr_sql: &str, ty: SqlValType) -> String {
    if ty == SqlValType::List {
        arr_sql.to_string()
    } else {
        let s = format!("COALESCE(CAST(({arr_sql}) AS VARCHAR), '')");
        format!(
            "(CASE \
               WHEN {s} = '' THEN CAST([] AS VARCHAR[]) \
               WHEN starts_with({s}, '[') AND TRY(json_type({s})) = 'ARRAY' \
                 THEN COALESCE(TRY(CAST(from_json({s}, '[\"VARCHAR\"]') AS VARCHAR[])), [{s}]) \
               ELSE [{s}] \
             END)"
        )
    }
}

fn eval_expr_to_duckdb_sql_unbounded(
    st: &SqlCompileState,
    expr: &EvalExpression,
) -> Result<(String, SqlValType), String> {
    match expr {
        EvalExpression::Field(f) => {
            let col = st.resolve_col(f);
            Ok((st.col_ref_sql(&col), st.col_type(&col)))
        }
        EvalExpression::Literal(v) => Ok(match v {
            CoreValue::String(s) => (sql_string_lit(s), SqlValType::Str),
            CoreValue::Number(n) => {
                if n.is_finite() {
                    (format!("{n:?}"), SqlValType::Float)
                } else {
                    ("NULL".to_string(), SqlValType::Float)
                }
            }
            CoreValue::Bool(b) => (
                if *b { "TRUE" } else { "FALSE" }.to_string(),
                SqlValType::Bool,
            ),
            CoreValue::Ip(ip) => (sql_string_lit(&ip.to_string()), SqlValType::Str),
            CoreValue::Regex(p) => (sql_string_lit(p), SqlValType::Str),
            CoreValue::Interval(d, _) => (format!("{:?}", d.as_secs_f64()), SqlValType::Float),
        }),
        EvalExpression::BinaryOp { left, op, right } => {
            compile_eval_binary_op_sql(st, left, op, right)
        }
        EvalExpression::FunctionCall { name, args } => {
            compile_eval_funccall_sql(st, name, args)
        }
    }
}

#[inline(never)]
fn compile_eval_binary_op_sql(
    st: &SqlCompileState,
    left: &EvalExpression,
    op: &BinaryOperator,
    right: &EvalExpression,
) -> Result<(String, SqlValType), String> {
    match op {
            BinaryOperator::Add => Ok((
                format!(
                    "({} + {})",
                    eval_binary_double_operand_sql(st, left, right)?,
                    eval_binary_double_operand_sql(st, right, left)?
                ),
                SqlValType::Float,
            )),
            BinaryOperator::Sub => Ok((
                format!(
                    "({} - {})",
                    eval_binary_double_operand_sql(st, left, right)?,
                    eval_binary_double_operand_sql(st, right, left)?
                ),
                SqlValType::Float,
            )),
            BinaryOperator::Mul => Ok((
                format!(
                    "({} * {})",
                    eval_binary_double_operand_sql(st, left, right)?,
                    eval_binary_double_operand_sql(st, right, left)?
                ),
                SqlValType::Float,
            )),
            BinaryOperator::Div => Ok((
                format!(
                    "COALESCE({} / NULLIF({}, 0.0), 0.0)",
                    eval_binary_double_operand_sql(st, left, right)?,
                    eval_binary_double_operand_sql(st, right, left)?
                ),
                SqlValType::Float,
            )),
            BinaryOperator::Mod => Ok((
                format!(
                    "COALESCE(fmod({}, NULLIF({}, 0.0)), 0.0)",
                    eval_binary_double_operand_sql(st, left, right)?,
                    eval_binary_double_operand_sql(st, right, left)?
                ),
                SqlValType::Float,
            )),
            BinaryOperator::Concat => Ok((
                format!(
                    "({} || {})",
                    eval_expr_as_varchar_sql(st, left)?,
                    eval_expr_as_varchar_sql(st, right)?
                ),
                SqlValType::Str,
            )),
            BinaryOperator::And => Ok((
                format!(
                    "({} AND {})",
                    eval_expr_as_bool_sql(st, left)?,
                    eval_expr_as_bool_sql(st, right)?
                ),
                SqlValType::Bool,
            )),
            BinaryOperator::Or => Ok((
                format!(
                    "({} OR {})",
                    eval_expr_as_bool_sql(st, left)?,
                    eval_expr_as_bool_sql(st, right)?
                ),
                SqlValType::Bool,
            )),
            BinaryOperator::Contains => {
                if let (EvalExpression::Field(f), EvalExpression::Literal(lit)) = (left, right) {
                    let col = st.resolve_col(f);
                    if st.array_leaf_cols.contains(&col) && st.has_col(&col) {
                        return Ok((
                            compile_col_cmp_sql(st, &col, Comparator::Contains, lit),
                            SqlValType::Bool,
                        ));
                    }
                }
                Ok((
                    format!(
                        "contains(lower({}), lower({}))",
                        eval_expr_as_varchar_sql(st, left)?,
                        eval_expr_as_varchar_sql(st, right)?
                    ),
                    SqlValType::Bool,
                ))
            }
            BinaryOperator::Like => {
                if let (EvalExpression::Field(f), EvalExpression::Literal(lit)) = (left, right) {
                    let col = st.resolve_col(f);
                    if st.array_leaf_cols.contains(&col) && st.has_col(&col) {
                        return Ok((
                            compile_col_cmp_sql(st, &col, Comparator::Like, lit),
                            SqlValType::Bool,
                        ));
                    }
                }
                let lhs_sql = eval_expr_as_varchar_sql(st, left)?;
                match right {
                    EvalExpression::Literal(CoreValue::String(s)) => {
                        let pat_sql = sql_string_lit(&escape_duckdb_like_pattern(s));
                        Ok((
                            format!("(({lhs_sql}) ILIKE ({pat_sql}) ESCAPE '\\')"),
                            SqlValType::Bool,
                        ))
                    }
                    other => {
                        let pat_sql = eval_expr_as_varchar_sql(st, other)?;
                        Ok((
                            format!("nano_like(({lhs_sql}), ({pat_sql}))"),
                            SqlValType::Bool,
                        ))
                    }
                }
            }
            BinaryOperator::Eq
            | BinaryOperator::Ne
            | BinaryOperator::Lt
            | BinaryOperator::Lte
            | BinaryOperator::Gt
            | BinaryOperator::Gte => {
                let cmp = match op {
                    BinaryOperator::Eq => Comparator::Eq,
                    BinaryOperator::Ne => Comparator::Ne,
                    BinaryOperator::Lt => Comparator::Lt,
                    BinaryOperator::Lte => Comparator::Lte,
                    BinaryOperator::Gt => Comparator::Gt,
                    BinaryOperator::Gte => Comparator::Gte,
                    _ => unreachable!(),
                };
                if let (EvalExpression::Field(f), EvalExpression::Literal(lit)) = (left, right) {
                    let col = st.resolve_col(f);
                    if (st.array_leaf_cols.contains(&col) && st.has_col(&col))
                        || (is_epoch_ms_col(&col)
                            && st.col_type(&col) == SqlValType::Int
                            && matches!(lit, CoreValue::String(s) if parse_iso8601_epoch_ms(s).is_some()))
                    {
                        return Ok((compile_col_cmp_sql(st, &col, cmp, lit), SqlValType::Bool));
                    }
                } else if let (EvalExpression::Literal(lit), EvalExpression::Field(f)) =
                    (left, right)
                {
                    let col = st.resolve_col(f);
                    if (st.array_leaf_cols.contains(&col) && st.has_col(&col))
                        || (is_epoch_ms_col(&col)
                            && st.col_type(&col) == SqlValType::Int
                            && matches!(lit, CoreValue::String(s) if parse_iso8601_epoch_ms(s).is_some()))
                    {
                        let flipped = match cmp {
                            Comparator::Lt => Comparator::Gt,
                            Comparator::Lte => Comparator::Gte,
                            Comparator::Gt => Comparator::Lt,
                            Comparator::Gte => Comparator::Lte,
                            other => other,
                        };
                        return Ok((compile_col_cmp_sql(st, &col, flipped, lit), SqlValType::Bool));
                    }
                }
                let (ls, lt) = eval_binary_cmp_operand_sql(st, left, right)?;
                let (rs, rt) = eval_binary_cmp_operand_sql(st, right, left)?;
                Ok((compile_two_exprs_cmp_sql(&ls, lt, cmp, &rs, rt), SqlValType::Bool))
            }
        }
}

#[inline(never)]
fn compile_eval_funccall_sql(
    st: &SqlCompileState,
    name: &str,
    args: &[EvalExpression],
) -> Result<(String, SqlValType), String> {
    let lname = name.to_ascii_lowercase();
    if let Some(res) = compile_eval_math_and_cast_funccall_sql(st, &lname, args)? {
        return Ok(res);
    }
    compile_eval_string_and_misc_funccall_sql(st, &lname, args)
}

#[inline(never)]
fn compile_eval_math_and_cast_funccall_sql(
    st: &SqlCompileState,
    lname: &str,
    args: &[EvalExpression],
) -> Result<Option<(String, SqlValType)>, String> {
    match lname {
        "min" | "least" => {
            if args.is_empty() {
                return Err("min() requires at least 1 argument".to_string());
            }
            let items: Result<Vec<String>, String> = args
                .iter()
                .map(|a| eval_expr_as_double_sql(st, a))
                .collect();
            Ok(Some((format!("least({})", items?.join(", ")), SqlValType::Float)))
        }
        "max" | "greatest" => {
            if args.is_empty() {
                return Err("max() requires at least 1 argument".to_string());
            }
            let items: Result<Vec<String>, String> = args
                .iter()
                .map(|a| eval_expr_as_double_sql(st, a))
                .collect();
            Ok(Some((format!("greatest({})", items?.join(", ")), SqlValType::Float)))
        }
        "round" => match args.len() {
            1 => Ok(Some((
                format!("round({})", eval_expr_as_double_sql(st, &args[0])?),
                SqlValType::Float,
            ))),
            2 => Ok(Some((
                format!(
                    "round({}, CAST({} AS INTEGER))",
                    eval_expr_as_double_sql(st, &args[0])?,
                    eval_expr_as_double_sql(st, &args[1])?
                ),
                SqlValType::Float,
            ))),
            _ => Err("round() requires 1 or 2 arguments".to_string()),
        },
        "abs" => {
            let a = args.first().ok_or("abs() requires 1 argument")?;
            Ok(Some((format!("abs({})", eval_expr_as_double_sql(st, a)?), SqlValType::Float)))
        }
        "floor" => {
            let a = args.first().ok_or("floor() requires 1 argument")?;
            Ok(Some((format!("floor({})", eval_expr_as_double_sql(st, a)?), SqlValType::Float)))
        }
        "ceil" | "ceiling" => {
            let a = args.first().ok_or("ceil() requires 1 argument")?;
            Ok(Some((format!("ceil({})", eval_expr_as_double_sql(st, a)?), SqlValType::Float)))
        }
        "sqrt" => {
            let a = args.first().ok_or("sqrt() requires 1 argument")?;
            let x = eval_expr_as_double_sql(st, a)?;
            Ok(Some((
                format!("(CASE WHEN ({x}) >= 0.0 THEN sqrt({x}) ELSE NULL END)"),
                SqlValType::Float,
            )))
        }
        "pow" | "power" => {
            if args.len() != 2 {
                return Err("pow() requires 2 arguments".to_string());
            }
            Ok(Some((
                format!(
                    "TRY(pow({}, {}))",
                    eval_expr_as_double_sql(st, &args[0])?,
                    eval_expr_as_double_sql(st, &args[1])?
                ),
                SqlValType::Float,
            )))
        }
        "log" | "ln" => {
            let a = args.first().ok_or("log() requires 1 argument")?;
            let x = eval_expr_as_double_sql(st, a)?;
            Ok(Some((
                format!("(CASE WHEN ({x}) > 0.0 THEN ln({x}) ELSE NULL END)"),
                SqlValType::Float,
            )))
        }
        "log10" => {
            let a = args.first().ok_or("log10() requires 1 argument")?;
            let x = eval_expr_as_double_sql(st, a)?;
            Ok(Some((
                format!("(CASE WHEN ({x}) > 0.0 THEN log10({x}) ELSE NULL END)"),
                SqlValType::Float,
            )))
        }
        "tostring" | "to_string" => {
            let a = args.first().ok_or("tostring() requires 1 argument")?;
            Ok(Some((eval_expr_as_varchar_sql(st, a)?, SqlValType::Str)))
        }
        "tonumber" | "to_number" | "tofloat" | "to_float" | "tofloatorzero"
        | "tofloat64orzero" | "to_float_or_zero" => {
            let a = args.first().ok_or("tonumber() requires 1 argument")?;
            let d = eval_expr_as_double_sql(st, a)?;
            Ok(Some((
                format!("(CASE WHEN isfinite({d}) THEN ({d}) ELSE 0.0 END)"),
                SqlValType::Float,
            )))
        }
        "tolong" | "toint" | "to_int" => {
            let a = args.first().ok_or("tolong() requires 1 argument")?;
            Ok(Some((
                format!(
                    "TRY_CAST(trunc(TRY_CAST(({}) AS DOUBLE)) AS BIGINT)",
                    eval_expr_as_varchar_sql(st, a)?
                ),
                SqlValType::Int,
            )))
        }
        "tointorzero" | "to_int_or_zero" | "toint64orzero" => {
            let a = args.first().ok_or("toIntOrZero() requires 1 argument")?;
            let (sql, ty) = eval_expr_to_duckdb_sql(st, a)?;
            let out = match ty {
                SqlValType::Bool => format!("(CASE WHEN ({sql}) THEN 1::BIGINT ELSE 0::BIGINT END)"),
                SqlValType::Int | SqlValType::Float => format!(
                    "COALESCE((CASE WHEN isfinite(CAST(({sql}) AS DOUBLE)) THEN TRY_CAST(trunc(CAST(({sql}) AS DOUBLE)) AS BIGINT) ELSE NULL END), 0::BIGINT)"
                ),
                _ => format!(
                    "COALESCE(TRY_CAST(trim(COALESCE(CAST(({sql}) AS VARCHAR), '')) AS BIGINT), 0::BIGINT)"
                ),
            };
            Ok(Some((out, SqlValType::Int)))
        }
        "toint32orzero" | "to_int32_or_zero" => {
            let a = args.first().ok_or("toInt32OrZero() requires 1 argument")?;
            let (sql, ty) = eval_expr_to_duckdb_sql(st, a)?;
            let out = match ty {
                SqlValType::Bool => format!("(CASE WHEN ({sql}) THEN 1::BIGINT ELSE 0::BIGINT END)"),
                SqlValType::Int | SqlValType::Float => format!(
                    "CAST(COALESCE((CASE WHEN isfinite(CAST(({sql}) AS DOUBLE)) THEN TRY_CAST(trunc(CAST(({sql}) AS DOUBLE)) AS INTEGER) ELSE NULL END), 0::INTEGER) AS BIGINT)"
                ),
                _ => format!(
                    "CAST(COALESCE(TRY_CAST(trim(COALESCE(CAST(({sql}) AS VARCHAR), '')) AS INTEGER), 0::INTEGER) AS BIGINT)"
                ),
            };
            Ok(Some((out, SqlValType::Int)))
        }
        "typeof" | "type" => {
            let a = args.first().ok_or("typeof() requires 1 argument")?;
            let (s, _) = eval_expr_to_duckdb_sql(st, a)?;
            Ok(Some((format!("typeof({s})"), SqlValType::Str)))
        }
        "true" => Ok(Some(("TRUE".to_string(), SqlValType::Bool))),
        "false" => Ok(Some(("FALSE".to_string(), SqlValType::Bool))),
        "null" => Ok(Some(("NULL".to_string(), SqlValType::Str))),
        _ => Ok(None),
    }
}

#[inline(never)]
fn compile_eval_string_and_misc_funccall_sql(
    st: &SqlCompileState,
    lname: &str,
    args: &[EvalExpression],
) -> Result<(String, SqlValType), String> {
    match lname {
                "lower" | "tolower" => {
                    let a = args.first().ok_or("lower() requires 1 argument")?;
                    Ok((format!("lower({})", eval_expr_as_varchar_sql(st, a)?), SqlValType::Str))
                }
                "upper" | "toupper" => {
                    let a = args.first().ok_or("upper() requires 1 argument")?;
                    Ok((format!("upper({})", eval_expr_as_varchar_sql(st, a)?), SqlValType::Str))
                }
                "len" | "length" => {
                    let a = args.first().ok_or("len() requires 1 argument")?;
                    Ok((
                        format!("CAST(length({}) AS BIGINT)", eval_expr_as_varchar_sql(st, a)?),
                        SqlValType::Int,
                    ))
                }
                "trim" => {
                    let a = args.first().ok_or("trim() requires 1 argument")?;
                    Ok((format!("trim({})", eval_expr_as_varchar_sql(st, a)?), SqlValType::Str))
                }
                "ltrim" => {
                    let a = args.first().ok_or("ltrim() requires 1 argument")?;
                    Ok((format!("ltrim({})", eval_expr_as_varchar_sql(st, a)?), SqlValType::Str))
                }
                "rtrim" => {
                    let a = args.first().ok_or("rtrim() requires 1 argument")?;
                    Ok((format!("rtrim({})", eval_expr_as_varchar_sql(st, a)?), SqlValType::Str))
                }
                "reverse" => {
                    let a = args.first().ok_or("reverse() requires 1 argument")?;
                    Ok((format!("reverse({})", eval_expr_as_varchar_sql(st, a)?), SqlValType::Str))
                }
                "concat" => {
                    if args.is_empty() {
                        Ok(("''".to_string(), SqlValType::Str))
                    } else {
                        let items: Result<Vec<String>, String> = args
                            .iter()
                            .map(|a| eval_expr_as_varchar_sql(st, a))
                            .collect();
                        Ok((format!("concat({})", items?.join(", ")), SqlValType::Str))
                    }
                }
                "contains" => {
                    if args.len() != 2 {
                        return Err("contains() requires 2 arguments".to_string());
                    }
                    let hay = eval_expr_as_varchar_sql(st, &args[0])?;
                    let needle = eval_expr_as_varchar_sql(st, &args[1])?;
                    Ok((format!("contains({hay}, {needle})"), SqlValType::Bool))
                }
                "icontains" => {
                    if args.len() != 2 {
                        return Err("icontains() requires 2 arguments".to_string());
                    }
                    let hay = eval_expr_as_varchar_sql(st, &args[0])?;
                    let needle = eval_expr_as_varchar_sql(st, &args[1])?;
                    Ok((format!("contains(lower({hay}), lower({needle}))"), SqlValType::Bool))
                }
                "startswith" | "starts_with" => {
                    if args.len() != 2 {
                        return Err("startswith() requires 2 arguments".to_string());
                    }
                    let hay = eval_expr_as_varchar_sql(st, &args[0])?;
                    let needle = eval_expr_as_varchar_sql(st, &args[1])?;
                    Ok((format!("starts_with({hay}, {needle})"), SqlValType::Bool))
                }
                "endswith" | "ends_with" => {
                    if args.len() != 2 {
                        return Err("endswith() requires 2 arguments".to_string());
                    }
                    let hay = eval_expr_as_varchar_sql(st, &args[0])?;
                    let needle = eval_expr_as_varchar_sql(st, &args[1])?;
                    Ok((format!("ends_with({hay}, {needle})"), SqlValType::Bool))
                }
                "substr" | "substring" => {
                    if args.len() < 2 || args.len() > 3 {
                        return Err("substr() requires 2 or 3 arguments".to_string());
                    }
                    let s = eval_expr_as_varchar_sql(st, &args[0])?;
                    let start_raw = format!(
                        "CAST(trunc({}) AS BIGINT)",
                        eval_expr_as_double_sql(st, &args[1])?
                    );
                    // Align 1-based indexing with `npl.rs` & `gear2_duckdb.rs`:
                    // `0 -> 1`, negative offsets count from right, `len` truncated & clamped `>= 0`.
                    let start = format!(
                        "(CASE WHEN ({start_raw}) >= 0 THEN GREATEST(({start_raw}), 1) ELSE ({start_raw}) END)"
                    );
                    if let Some(len_arg) = args.get(2) {
                        let len = format!(
                            "GREATEST(CAST(trunc({}) AS BIGINT), 0)",
                            eval_expr_as_double_sql(st, len_arg)?
                        );
                        Ok((format!("substring({s}, {start}, {len})"), SqlValType::Str))
                    } else {
                        Ok((format!("substring({s}, {start})"), SqlValType::Str))
                    }
                }
                "replace" => {
                    if args.len() != 3 {
                        return Err("replace() requires 3 arguments".to_string());
                    }
                    let s = eval_expr_as_varchar_sql(st, &args[0])?;
                    let from = eval_expr_as_varchar_sql(st, &args[1])?;
                    let to = eval_expr_as_varchar_sql(st, &args[2])?;
                    Ok((format!("replace({s}, {from}, {to})"), SqlValType::Str))
                }
                "split" => {
                    if args.len() != 2 {
                        return Err("split() requires 2 arguments".to_string());
                    }
                    let s = eval_expr_as_varchar_sql(st, &args[0])?;
                    let delim = eval_expr_as_varchar_sql(st, &args[1])?;
                    Ok((format!("string_split({s}, {delim})"), SqlValType::List))
                }
                "mvindex" => {
                    if args.len() < 2 {
                        return Err("mvindex() requires at least 2 arguments".to_string());
                    }
                    let (arr_sql, ty) = eval_expr_to_duckdb_sql(st, &args[0])?;
                    let list_sql = mv_expr_as_varchar_list_sql(&arr_sql, ty);
                    let idx_sql = format!("CAST({} AS BIGINT)", eval_expr_as_double_sql(st, &args[1])?);
                    // SPL mvindex is 0-based (negative counts from end); DuckDB list_extract is 1-based.
                    Ok((
                        format!(
                            "COALESCE(list_extract(({list_sql}), CASE WHEN ({idx_sql}) >= 0 THEN ({idx_sql}) + 1 ELSE len({list_sql}) + ({idx_sql}) + 1 END), '')"
                        ),
                        SqlValType::Str,
                    ))
                }
                "mvcount" => {
                    let a = args.first().ok_or("mvcount() requires 1 argument")?;
                    let (arr_sql, ty) = eval_expr_to_duckdb_sql(st, a)?;
                    let list_sql = mv_expr_as_varchar_list_sql(&arr_sql, ty);
                    Ok((format!("CAST(len({list_sql}) AS BIGINT)"), SqlValType::Int))
                }
                "mvjoin" => {
                    if args.len() != 2 {
                        return Err("mvjoin() requires 2 arguments".to_string());
                    }
                    let (arr_sql, ty) = eval_expr_to_duckdb_sql(st, &args[0])?;
                    let list_sql = mv_expr_as_varchar_list_sql(&arr_sql, ty);
                    let sep = eval_expr_as_varchar_sql(st, &args[1])?;
                    Ok((
                        format!("COALESCE(array_to_string(({list_sql}), {sep}), '')"),
                        SqlValType::Str,
                    ))
                }
                "mvfind" => {
                    if args.len() != 2 {
                        return Err("mvfind() requires 2 arguments".to_string());
                    }
                    let (arr_sql, ty) = eval_expr_to_duckdb_sql(st, &args[0])?;
                    let list_sql = mv_expr_as_varchar_list_sql(&arr_sql, ty);
                    let pat = eval_expr_as_varchar_sql(st, &args[1])?;
                    Ok((
                        format!(
                            "(CAST(list_position(list_transform(({list_sql}), lambda __mv_el: regexp_matches(COALESCE(CAST(__mv_el AS VARCHAR), ''), {pat})), TRUE) AS BIGINT) - 1)"
                        ),
                        SqlValType::Int,
                    ))
                }
                "coalesce" | "nvl" => {
                    if args.is_empty() {
                        return Err("coalesce() requires at least 1 argument".to_string());
                    }
                    let mut compiled = Vec::with_capacity(args.len());
                    let mut tys = Vec::with_capacity(args.len());
                    for a in args {
                        let (s, t) = eval_expr_to_duckdb_sql(st, a)?;
                        compiled.push((s, t));
                        tys.push(t);
                    }
                    let out_ty = merge_types(&tys);
                    if out_ty == SqlValType::Str {
                        let mut parts: Vec<String> = compiled
                            .into_iter()
                            .map(|(s, t)| format!("NULLIF({}, '')", coerce_branch(s, t, SqlValType::Str)))
                            .collect();
                        parts.push("''".to_string());
                        Ok((format!("COALESCE({})", parts.join(", ")), SqlValType::Str))
                    } else {
                        let parts: Vec<String> = compiled
                            .into_iter()
                            .map(|(s, t)| coerce_branch(s, t, out_ty))
                            .collect();
                        Ok((format!("COALESCE({})", parts.join(", ")), out_ty))
                    }
                }
                "nullif" => {
                    if args.len() != 2 {
                        return Err("nullif() requires 2 arguments".to_string());
                    }
                    let (a, ta) = eval_expr_to_duckdb_sql(st, &args[0])?;
                    let (b, tb) = eval_expr_to_duckdb_sql(st, &args[1])?;
                    if ta == SqlValType::Str && tb == SqlValType::Str {
                        Ok((
                            format!(
                                "(CASE WHEN lower(COALESCE(({a}), '')) = lower(COALESCE(({b}), '')) THEN NULL ELSE ({a}) END)"
                            ),
                            ta,
                        ))
                    } else {
                        Ok((format!("NULLIF(({a}), ({b}))"), ta))
                    }
                }
                "if" | "iif" => {
                    if args.len() != 3 {
                        return Err("if() requires 3 arguments".to_string());
                    }
                    let cond = eval_expr_as_bool_sql(st, &args[0])?;
                    let (t_sql, t_ty) = eval_expr_to_duckdb_sql(st, &args[1])?;
                    let (e_sql, e_ty) = eval_expr_to_duckdb_sql(st, &args[2])?;
                    let out_ty = merge_types(&[t_ty, e_ty]);
                    let ts = coerce_branch(t_sql, t_ty, out_ty);
                    let es = coerce_branch(e_sql, e_ty, out_ty);
                    Ok((format!("(CASE WHEN {cond} THEN {ts} ELSE {es} END)"), out_ty))
                }
                "case" => {
                    if args.len() < 2 {
                        return Err("case() requires at least 2 arguments".to_string());
                    }
                    let mut pairs = Vec::new();
                    let mut val_tys = Vec::new();
                    let mut i = 0;
                    while i + 1 < args.len() {
                        let cond = eval_expr_as_bool_sql(st, &args[i])?;
                        let (v_sql, v_ty) = eval_expr_to_duckdb_sql(st, &args[i + 1])?;
                        val_tys.push(v_ty);
                        pairs.push((cond, v_sql, v_ty));
                        i += 2;
                    }
                    let default_branch = if i < args.len() {
                        let (d_sql, d_ty) = eval_expr_to_duckdb_sql(st, &args[i])?;
                        val_tys.push(d_ty);
                        Some((d_sql, d_ty))
                    } else {
                        None
                    };
                    let out_ty = merge_types(&val_tys);
                    let mut sql = String::from("(CASE");
                    for (cond, v_sql, v_ty) in pairs {
                        let vs = coerce_branch(v_sql, v_ty, out_ty);
                        sql.push_str(&format!(" WHEN {cond} THEN {vs}"));
                    }
                    if let Some((d_sql, d_ty)) = default_branch {
                        sql.push_str(&format!(" ELSE {}", coerce_branch(d_sql, d_ty, out_ty)));
                    } else if out_ty == SqlValType::Str {
                        sql.push_str(" ELSE ''");
                    } else {
                        sql.push_str(" ELSE NULL");
                    }
                    sql.push_str(" END)");
                    Ok((sql, out_ty))
                }
                "isnull" | "is_null" => {
                    let a = args.first().ok_or("isnull() requires 1 argument")?;
                    let (s, _) = eval_expr_to_duckdb_sql(st, a)?;
                    Ok((
                        format!("(({s}) IS NULL OR CAST(({s}) AS VARCHAR) = '')"),
                        SqlValType::Bool,
                    ))
                }
                "isnotnull" | "is_not_null" | "exists" => {
                    let a = args.first().ok_or("isnotnull() requires 1 argument")?;
                    let (s, _) = eval_expr_to_duckdb_sql(st, a)?;
                    Ok((
                        format!("(({s}) IS NOT NULL AND CAST(({s}) AS VARCHAR) <> '')"),
                        SqlValType::Bool,
                    ))
                }
                "not" => {
                    let a = args.first().ok_or("not() requires 1 argument")?;
                    Ok((format!("(NOT ({}))", eval_expr_as_bool_sql(st, a)?), SqlValType::Bool))
                }
                "in" => {
                    if args.len() < 2 {
                        return Err("in() requires at least 2 arguments".to_string());
                    }
                    let needle = eval_expr_as_varchar_sql(st, &args[0])?;
                    let items: Result<Vec<String>, String> = args[1..]
                        .iter()
                        .map(|a| Ok(format!("lower({})", eval_expr_as_varchar_sql(st, a)?)))
                        .collect();
                    Ok((format!("(lower({needle}) IN ({}))", items?.join(", ")), SqlValType::Bool))
                }
                "sha256" => {
                    let a = args.first().ok_or("sha256() requires 1 argument")?;
                    Ok((format!("sha256({})", eval_expr_as_varchar_sql(st, a)?), SqlValType::Str))
                }
                "md5" => {
                    let a = args.first().ok_or("md5() requires 1 argument")?;
                    Ok((format!("md5({})", eval_expr_as_varchar_sql(st, a)?), SqlValType::Str))
                }
                "entropy" | "shannon_entropy" => {
                    let a = args.first().ok_or("entropy() requires 1 argument")?;
                    Ok((
                        duckdb_entropy_sql(&eval_expr_as_varchar_sql(st, a)?),
                        SqlValType::Float,
                    ))
                }
                "regexp_extract" => {
                    if args.len() < 2 || args.len() > 3 {
                        return Err("regexp_extract() requires 2 or 3 arguments".to_string());
                    }
                    let s = eval_expr_as_varchar_sql(st, &args[0])?;
                    let pat = eval_expr_as_varchar_sql(st, &args[1])?;
                    if let Some(grp) = args.get(2) {
                        let g = format!("CAST({} AS INTEGER)", eval_expr_as_double_sql(st, grp)?);
                        Ok((format!("regexp_extract({s}, {pat}, {g})"), SqlValType::Str))
                    } else {
                        Ok((format!("regexp_extract({s}, {pat})"), SqlValType::Str))
                    }
                }
                "match" | "regex_match" => {
                    if args.len() != 2 {
                        return Err("match() requires 2 arguments".to_string());
                    }
                    let s = eval_expr_as_varchar_sql(st, &args[0])?;
                    let pat = eval_expr_as_varchar_sql(st, &args[1])?;
                    Ok((format!("nano_regex({s}, {pat}, false)"), SqlValType::Bool))
                }
                "like" => {
                    if args.len() != 2 {
                        return Err("like() requires 2 arguments".to_string());
                    }
                    let s = eval_expr_as_varchar_sql(st, &args[0])?;
                    match &args[1] {
                        EvalExpression::Literal(CoreValue::String(raw)) => {
                            let pat = sql_string_lit(&escape_duckdb_like_pattern(raw));
                            Ok((format!("(({s}) ILIKE ({pat}) ESCAPE '\\')"), SqlValType::Bool))
                        }
                        other => {
                            let pat = eval_expr_as_varchar_sql(st, other)?;
                            Ok((format!("nano_like(({s}), ({pat}))"), SqlValType::Bool))
                        }
                    }
                }
                "is_private_ip" | "isprivateip" | "is_rfc1918" => {
                    let a = args.first().ok_or("is_rfc1918() requires 1 argument")?;
                    let ip = eval_expr_as_varchar_sql(st, a)?;
                    Ok((duckdb_is_rfc1918_sql(&ip), SqlValType::Bool))
                }
                "is_public_ip" | "ispublicip" => {
                    let a = args.first().ok_or("is_public_ip() requires 1 argument")?;
                    let ip = eval_expr_as_varchar_sql(st, a)?;
                    Ok((duckdb_is_public_ip_sql(&ip), SqlValType::Bool))
                }
                "is_loopback" => {
                    let a = args.first().ok_or("is_loopback() requires 1 argument")?;
                    let ip = eval_expr_as_varchar_sql(st, a)?;
                    Ok((
                        format!("regexp_matches(({ip}), '^(127\\.|::1$)')"),
                        SqlValType::Bool,
                    ))
                }
                "ip_version" => {
                    let a = args.first().ok_or("ip_version() requires 1 argument")?;
                    let ip = eval_expr_as_varchar_sql(st, a)?;
                    Ok((duckdb_ip_version_sql(&ip), SqlValType::Int))
                }
                "cidrmatch" | "cidr_match" => {
                    if args.len() < 2 {
                        return Err("cidrmatch() requires at least 2 arguments".to_string());
                    }
                    // Fast inline bitwise SQL when all CIDR arguments are valid string literals;
                    // falls back to the registered `nano_cidr_match` parity UDF when any CIDR
                    // argument is a dynamic row expression (P1-03, e.g.
                    // `cidr_match(src_endpoint.ip, unmapped.network)`).
                    let literal_fast: Option<(&EvalExpression, Vec<ParsedCidr>)> = if args.len() == 2 {
                        match (&args[0], &args[1]) {
                            (EvalExpression::Literal(v), ip_e)
                                if parse_ip_cidr(&core_value_to_str(v)).is_some() =>
                            {
                                Some((ip_e, vec![parse_ip_cidr(&core_value_to_str(v)).unwrap()]))
                            }
                            (ip_e, EvalExpression::Literal(v))
                                if parse_ip_cidr(&core_value_to_str(v)).is_some() =>
                            {
                                Some((ip_e, vec![parse_ip_cidr(&core_value_to_str(v)).unwrap()]))
                            }
                            _ => None,
                        }
                    } else {
                        let mut cs = Vec::with_capacity(args.len() - 1);
                        let mut all_lit = true;
                        for a in &args[1..] {
                            if let EvalExpression::Literal(v) = a {
                                if let Some(c) = parse_ip_cidr(&core_value_to_str(v)) {
                                    cs.push(c);
                                    continue;
                                }
                            }
                            all_lit = false;
                            break;
                        }
                        if all_lit {
                            Some((&args[0], cs))
                        } else {
                            None
                        }
                    };
                    if let Some((ip_expr, cidrs)) = literal_fast {
                        let ip_sql = eval_expr_as_varchar_sql(st, ip_expr)?;
                        let checks: Vec<String> = cidrs
                            .into_iter()
                            .map(|c| duckdb_ip_cidr_sql(&ip_sql, c))
                            .collect();
                        Ok((format!("({})", checks.join(" OR ")), SqlValType::Bool))
                    } else if args.len() == 2 {
                        let a0 = eval_expr_as_varchar_sql(st, &args[0])?;
                        let a1 = eval_expr_as_varchar_sql(st, &args[1])?;
                        Ok((format!("nano_cidr_match({a0}, {a1}, true)"), SqlValType::Bool))
                    } else {
                        let ip_sql = eval_expr_as_varchar_sql(st, &args[0])?;
                        let mut checks = Vec::with_capacity(args.len() - 1);
                        for a in &args[1..] {
                            if let EvalExpression::Literal(v) = a {
                                if let Some(c) = parse_ip_cidr(&core_value_to_str(v)) {
                                    checks.push(duckdb_ip_cidr_sql(&ip_sql, c));
                                    continue;
                                }
                            }
                            let c_sql = eval_expr_as_varchar_sql(st, a)?;
                            checks.push(format!("nano_cidr_match({ip_sql}, {c_sql}, false)"));
                        }
                        Ok((format!("({})", checks.join(" OR ")), SqlValType::Bool))
                    }
                }
                "extract_domain" | "extractdomain" => {
                    let a = args.first().ok_or("extract_domain() requires 1 argument")?;
                    let s = eval_expr_as_varchar_sql(st, a)?;
                    Ok((duckdb_extract_domain_sql(&s), SqlValType::Str))
                }
                "extract_tld" | "extracttld" => {
                    let a = args.first().ok_or("extract_tld() requires 1 argument")?;
                    let s = eval_expr_as_varchar_sql(st, a)?;
                    Ok((duckdb_extract_tld_sql(&s), SqlValType::Str))
                }
                "defang" => {
                    let a = args.first().ok_or("defang() requires 1 argument")?;
                    let s = eval_expr_as_varchar_sql(st, a)?;
                    Ok((
                        format!("replace(replace({s}, 'http', 'hxxp'), '.', '[.]')"),
                        SqlValType::Str,
                    ))
                }
                "refang" => {
                    let a = args.first().ok_or("refang() requires 1 argument")?;
                    let s = eval_expr_as_varchar_sql(st, a)?;
                    Ok((
                        format!("replace(replace(replace({s}, 'hxxp', 'http'), '[.]', '.'), '[://]', '://')"),
                        SqlValType::Str,
                    ))
                }
                "base64_encode" | "base64encode" => {
                    let a = args.first().ok_or("base64_encode() requires 1 argument")?;
                    let s = eval_expr_as_varchar_sql(st, a)?;
                    Ok((format!("base64(encode({s}))"), SqlValType::Str))
                }
                "base64_decode" | "base64decode" => {
                    let a = args.first().ok_or("base64_decode() requires 1 argument")?;
                    let s = eval_expr_as_varchar_sql(st, a)?;
                    Ok((
                        format!("COALESCE(TRY(decode(from_base64({s}))), '')"),
                        SqlValType::Str,
                    ))
                }
                "hex_decode" | "hexdecode" | "fromhex" => {
                    let a = args.first().ok_or("hex_decode() requires 1 argument")?;
                    let s = eval_expr_as_varchar_sql(st, a)?;
                    Ok((
                        format!(
                            "COALESCE(TRY(decode(from_hex(regexp_replace(trim({s}), '^0[xX]', '')))), '')"
                        ),
                        SqlValType::Str,
                    ))
                }
                "urlencode" | "url_encode" => {
                    let a = args.first().ok_or("urlencode() requires 1 argument")?;
                    let s = eval_expr_as_varchar_sql(st, a)?;
                    Ok((duckdb_urlencode_sql(&s), SqlValType::Str))
                }
                "urldecode" | "url_decode" => {
                    let a = args.first().ok_or("urldecode() requires 1 argument")?;
                    let s = eval_expr_as_varchar_sql(st, a)?;
                    Ok((duckdb_urldecode_sql(&s), SqlValType::Str))
                }
                "now" => Ok((format!("{:?}", (st.now_ms as f64) / 1000.0), SqlValType::Float)),
                "date_trunc" | "datetrunc" => {
                    if args.len() != 2 {
                        return Err("date_trunc() requires 2 arguments (unit, timestamp)".to_string());
                    }
                    let EvalExpression::Literal(CoreValue::String(raw_unit)) = &args[0] else {
                        return Err("date_trunc() unit must be a string literal".to_string());
                    };
                    let unit = match raw_unit.trim().to_ascii_lowercase().as_str() {
                        "second" => "second",
                        "minute" => "minute",
                        "hour" => "hour",
                        "day" => "day",
                        "week" => "week",
                        "month" => "month",
                        "quarter" => "quarter",
                        "year" => "year",
                        other => return Err(format!("date_trunc() unsupported unit `{other}`")),
                    };
                    let ts_v = eval_expr_as_varchar_sql(st, &args[1])?;
                    let ts_utc = duckdb_ts_utc_sql(&ts_v);
                    Ok((
                        format!("strftime(date_trunc('{unit}', {ts_utc}), '%Y-%m-%dT%H:%M:%SZ')"),
                        SqlValType::Str,
                    ))
                }
                "date_part" | "datepart" => {
                    if args.len() != 2 {
                        return Err("date_part() requires 2 arguments (part, timestamp)".to_string());
                    }
                    let EvalExpression::Literal(CoreValue::String(raw_part)) = &args[0] else {
                        return Err("date_part() part must be a string literal".to_string());
                    };
                    let part = match raw_part.trim().to_ascii_lowercase().as_str() {
                        "year" => "year",
                        "quarter" => "quarter",
                        "month" => "month",
                        "week" => "isoweek",
                        "day" => "day",
                        "hour" => "hour",
                        "minute" => "minute",
                        "second" => "second",
                        "dayofweek" | "dow" | "isodow" => "isodow",
                        "dayofyear" | "doy" => "doy",
                        "epoch" => "epoch",
                        other => return Err(format!("date_part() unsupported part `{other}`")),
                    };
                    let ts_v = eval_expr_as_varchar_sql(st, &args[1])?;
                    let ts_utc = duckdb_ts_utc_sql(&ts_v);
                    Ok((
                        format!("CAST(date_part('{part}', {ts_utc}) AS DOUBLE)"),
                        SqlValType::Float,
                    ))
                }
                "strftime" | "to_char" => {
                    if args.len() != 2 {
                        return Err("strftime() requires 2 arguments".to_string());
                    }
                    let ts_v = eval_expr_as_varchar_sql(st, &args[0])?;
                    let ts_utc = duckdb_ts_utc_sql(&ts_v);
                    let fmt = eval_expr_as_varchar_sql(st, &args[1])?;
                    Ok((format!("strftime({ts_utc}, {fmt})"), SqlValType::Str))
                }
                "strptime" => {
                    if args.len() != 2 {
                        return Err("strptime() requires 2 arguments".to_string());
                    }
                    let s = eval_expr_as_varchar_sql(st, &args[0])?;
                    let fmt = eval_expr_as_varchar_sql(st, &args[1])?;
                    Ok((format!("epoch(TRY(strptime({s}, {fmt})))"), SqlValType::Float))
                }
                other => Err(format!("Function `{other}()` not supported in DuckDB pushdown")),
            }
}

// ============================================================================
// Direct Arrow RecordBatch -> JSON Value Mapping (Zero BTreeMap Triple-Buffer!)
// ============================================================================

/// Directly convert Arrow `RecordBatch`es into UI-ready `Vec<serde_json::Value>` rows
/// without materializing an intermediate `Vec<BTreeMap<String, Value>>` copy.
pub fn arrow_batches_to_json_rows(
    batches: &[RecordBatch],
    max_rows: usize,
    is_raw_events: bool,
    is_timechart: bool,
) -> (Vec<String>, Vec<Value>) {
    arrow_batches_to_json_rows_with_array_leaves(
        batches,
        max_rows,
        is_raw_events,
        is_timechart,
        &HashSet::new(),
    )
}

pub(super) fn decode_array_leaf_json_value(val: Value, is_array_leaf: bool) -> Value {
    if is_array_leaf {
        if let Value::String(ref s) = val {
            if s.starts_with('[') && s.ends_with(']') {
                if let Ok(Value::Array(items)) = serde_json::from_str::<Value>(s) {
                    return Value::Array(items);
                }
            }
        }
    }
    val
}

fn flatten_tail_value(prefix: &str, val: Value, out: &mut Vec<(String, Value)>) {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let next_key = if prefix.is_empty() {
                    k
                } else {
                    format!("{prefix}.{k}")
                };
                flatten_tail_value(&next_key, v, out);
            }
        }
        other => {
            if !prefix.is_empty() {
                out.push((prefix.to_string(), other));
            }
        }
    }
}

/// Unpack `unmapped_tail` JSON keys (`__spilled_root__` overflow root columns and unshredded
/// `unmapped.*` fields) into a raw UI event row while respecting `dropped_orig_cols` and
/// `overlay_set` (NAN-6099).
pub(super) fn unpack_unmapped_tail_into_row(
    tail_str: &str,
    obj: &mut Map<String, Value>,
    dropped_orig_cols: Option<&HashSet<String>>,
    overlay_set: Option<&HashSet<&str>>,
) {
    let trimmed = tail_str.trim();
    if !trimmed.starts_with('{') {
        return;
    }
    let Ok(Value::Object(mut tmap)) = serde_json::from_str::<Value>(trimmed) else {
        return;
    };
    let is_blocked = |key: &str, is_unmapped_key: bool| -> bool {
        if is_internal_storage_column(key) {
            return true;
        }
        if overlay_set.is_some_and(|ov| ov.contains(key)) {
            return true;
        }
        if let Some(dropped) = dropped_orig_cols {
            if dropped.contains(key)
                || dropped.contains(UNMAPPED_TAIL_COLUMN)
                || (is_unmapped_key && dropped.contains("unmapped"))
            {
                return true;
            }
        }
        false
    };

    // 1. Unpack spilled `#513+` non-unmapped root fields (`__spilled_root__`).
    if let Some(Value::Object(spilled)) = tmap.remove(UNMAPPED_TAIL_SPILLED_ROOT_KEY) {
        let mut pairs = Vec::new();
        flatten_tail_value("", Value::Object(spilled), &mut pairs);
        for (k, v) in pairs {
            if !is_blocked(&k, false) && is_non_empty_json(&v) {
                obj.entry(k).or_insert(v);
            }
        }
    }

    // 2. Unpack remaining unshredded `unmapped.*` keys.
    for (k, v) in tmap {
        let base = if k.starts_with("unmapped.") {
            k
        } else {
            format!("unmapped.{k}")
        };
        let mut pairs = Vec::new();
        flatten_tail_value(&base, v, &mut pairs);
        for (dotted, val) in pairs {
            if !is_blocked(&dotted, true) && is_non_empty_json(&val) {
                obj.entry(dotted).or_insert(val);
            }
        }
    }
}

fn arrow_batches_to_json_rows_with_array_leaves(
    batches: &[RecordBatch],
    max_rows: usize,
    is_raw_events: bool,
    is_timechart: bool,
    array_leaf_cols: &HashSet<String>,
) -> (Vec<String>, Vec<Value>) {
    arrow_batches_to_json_rows_with_array_leaves_and_drops(
        batches,
        max_rows,
        is_raw_events,
        is_timechart,
        array_leaf_cols,
        &HashSet::new(),
    )
}

fn arrow_batches_to_json_rows_with_array_leaves_and_drops(
    batches: &[RecordBatch],
    max_rows: usize,
    is_raw_events: bool,
    is_timechart: bool,
    array_leaf_cols: &HashSet<String>,
    dropped_cols: &HashSet<String>,
) -> (Vec<String>, Vec<Value>) {
    arrow_batches_to_json_rows_with_array_leaves_drops_and_restore(
        batches,
        max_rows,
        is_raw_events,
        is_timechart,
        array_leaf_cols,
        dropped_cols,
        None,
    )
}

fn arrow_batches_to_json_rows_with_array_leaves_drops_and_restore(
    batches: &[RecordBatch],
    max_rows: usize,
    is_raw_events: bool,
    is_timechart: bool,
    array_leaf_cols: &HashSet<String>,
    dropped_cols: &HashSet<String>,
    duckdb_to_logical: Option<&HashMap<String, String>>,
) -> (Vec<String>, Vec<Value>) {
    let Some(first) = batches.first() else {
        return (Vec::new(), Vec::new());
    };
    let schema = first.schema();
    let raw_col_names: Vec<String> = schema.fields().iter().map(|f| f.name().clone()).collect();
    let col_names: Vec<String> = match duckdb_to_logical {
        Some(map) if !map.is_empty() => restore_duckdb_col_names(raw_col_names.clone(), map),
        _ => raw_col_names.clone(),
    };
    let present_non_internal: HashSet<&str> = col_names
        .iter()
        .map(String::as_str)
        .filter(|n| !is_internal_storage_column(n))
        .collect();
    let has_explicit_id = col_names.iter().any(|c| c == "id");
    let id_dropped = dropped_cols.contains("_id") || dropped_cols.contains("id");
    let total_rows: usize = batches.iter().map(|b| b.num_rows()).sum::<usize>().min(max_rows);
    let mut out = Vec::with_capacity(total_rows);

    for batch in batches {
        let n = batch.num_rows();
        let num_cols = batch.num_columns();
        for r in 0..n {
            if out.len() >= max_rows {
                return (result_column_names(col_names, is_raw_events), out);
            }
            if is_raw_events {
                let mut obj = Map::with_capacity(num_cols + 4);
                let mut raw_id: Option<String> = None;
                let mut meta_uid: Option<String> = None;
                let mut event_ms: Option<i64> = None;
                let mut source_type: Option<String> = None;
                let mut class_uid: Option<i64> = None;
                let mut unmapped_tail_raw: Option<String> = None;

                for c in 0..num_cols {
                    let name = &col_names[c];
                    let raw_name = &raw_col_names[c];
                    let val = decode_array_leaf_json_value(
                        arrow_cell_to_json(batch.column(c).as_ref(), r),
                        array_leaf_cols.contains(raw_name) || array_leaf_cols.contains(name),
                    );
                    if name == "_id" {
                        if let Value::String(ref s) = val {
                            if !s.is_empty() {
                                raw_id = Some(s.clone());
                            }
                        }
                        continue;
                    }
                    if name == "event_time_ms" {
                        event_ms = val_to_i64(&val);
                        continue;
                    }
                    if name == UNMAPPED_TAIL_COLUMN {
                        if let Value::String(s) = val {
                            if !s.is_empty() {
                                unmapped_tail_raw = Some(s);
                            }
                        }
                        continue;
                    }
                    if is_internal_storage_column(name) {
                        continue;
                    }
                    if name == "metadata.uid" {
                        if let Value::String(ref s) = val {
                            if !s.is_empty() {
                                meta_uid = Some(s.clone());
                            }
                        }
                    } else if name == "source_type" || name == "metadata.log_source" {
                        if source_type.is_none() {
                            if let Value::String(ref s) = val {
                                if !s.is_empty() {
                                    source_type = Some(s.clone());
                                }
                            }
                        }
                    } else if name == "class_uid" {
                        class_uid = val_to_i64(&val);
                    }
                    if is_non_empty_json(&val) {
                        if name.contains("[]") {
                            let norm = name.replace("[].", ".").replace("[]", "");
                            obj.entry(norm).or_insert(val);
                        } else {
                            obj.insert(name.clone(), val);
                        }
                    }
                }
                if let Some(ref tail_str) = unmapped_tail_raw {
                    unpack_unmapped_tail_into_row(
                        tail_str,
                        &mut obj,
                        Some(dropped_cols),
                        Some(&present_non_internal),
                    );
                }
                if let Some(id_val) =
                    raw_id.or_else(|| (!id_dropped).then_some(meta_uid).flatten())
                {
                    obj.insert("id".to_string(), Value::String(id_val));
                } else if !id_dropped {
                    obj.insert("id".to_string(), Value::String(String::new()));
                }
                obj.insert(
                    "timestamp".to_string(),
                    Value::String(format_epoch_ms_rfc3339(event_ms.unwrap_or(0))),
                );
                obj.insert(
                    "source_type".to_string(),
                    Value::String(source_type.unwrap_or_default()),
                );
                obj.insert(
                    "class_uid".to_string(),
                    Value::Number(class_uid.unwrap_or(0).into()),
                );
                out.push(Value::Object(obj));
            } else {
                let mut obj = Map::with_capacity(num_cols + 3);
                let mut bucket_ms: Option<i64> = None;
                for c in 0..num_cols {
                    let name = &col_names[c];
                    let raw_name = &raw_col_names[c];
                    if name.starts_with("__nano_pred_") {
                        continue;
                    }
                    let val = decode_array_leaf_json_value(
                        arrow_cell_to_json(batch.column(c).as_ref(), r),
                        array_leaf_cols.contains(raw_name) || array_leaf_cols.contains(name),
                    );
                    if name == "_time_bucket_ms" {
                        // Internal bucket key: surfaced as RFC3339 `time_bucket` / `_time` /
                        // `time` below, never as a raw epoch-ms result column (NAN-6140).
                        bucket_ms = val_to_i64(&val);
                        continue;
                    }
                    if !has_explicit_id && name == "_id" {
                        obj.insert("id".to_string(), val);
                        continue;
                    }
                    obj.insert(name.clone(), val);
                }
                if let Some(ms) = bucket_ms {
                    let iso = format_epoch_ms_rfc3339(ms);
                    obj.entry("time_bucket".to_string())
                        .or_insert_with(|| Value::String(iso.clone()));
                    obj.entry("_time".to_string())
                        .or_insert_with(|| Value::String(iso.clone()));
                    if is_timechart {
                        obj.entry("time".to_string())
                            .or_insert_with(|| Value::String(iso));
                    }
                }
                out.push(Value::Object(obj));
            }
        }
    }

    (result_column_names(col_names, is_raw_events), out)
}

/// Result column list for aggregated/tabular (non-raw) rows: the internal `_time_bucket_ms`
/// bucket key is replaced by the RFC3339 `_time` column the rows carry instead (NAN-6140),
/// and internal `_id` is surfaced as `id` when no explicit `id` column exists (NAN-6241).
pub(super) fn result_column_names(col_names: Vec<String>, is_raw_events: bool) -> Vec<String> {
    if is_raw_events {
        let mut out = Vec::with_capacity(col_names.len());
        for c in col_names {
            let mapped = if c.contains("[]") {
                c.replace("[].", ".").replace("[]", "")
            } else {
                c
            };
            if !out.contains(&mapped) {
                out.push(mapped);
            }
        }
        return out;
    }
    let has_time_bucket = col_names.iter().any(|c| c == "_time_bucket_ms");
    let has_underscore_id = col_names.iter().any(|c| c == "_id");
    if !has_time_bucket && !has_underscore_id {
        return col_names;
    }
    let has_time = col_names.iter().any(|c| c == "_time");
    let has_id = col_names.iter().any(|c| c == "id");
    let mut out = Vec::with_capacity(col_names.len());
    for c in col_names {
        if c == "_time_bucket_ms" {
            if !has_time {
                out.push("_time".to_string());
            }
        } else if c == "_id" && !has_id {
            out.push("id".to_string());
        } else {
            out.push(c);
        }
    }
    out
}

fn arrow_cell_to_json(arr: &dyn Array, row_idx: usize) -> Value {
    if arr.is_null(row_idx) {
        return Value::Null;
    }
    match arr.data_type() {
        DataType::Utf8 => arr
            .as_any()
            .downcast_ref::<StringArray>()
            .map(|a| Value::String(a.value(row_idx).to_string()))
            .unwrap_or(Value::Null),
        DataType::LargeUtf8 => arr
            .as_any()
            .downcast_ref::<LargeStringArray>()
            .map(|a| Value::String(a.value(row_idx).to_string()))
            .unwrap_or(Value::Null),
        DataType::Utf8View => arr
            .as_any()
            .downcast_ref::<StringViewArray>()
            .map(|a| Value::String(a.value(row_idx).to_string()))
            .unwrap_or(Value::Null),
        DataType::Int8 => arr
            .as_any()
            .downcast_ref::<Int8Array>()
            .map(|a| Value::from(a.value(row_idx)))
            .unwrap_or(Value::Null),
        DataType::Int16 => arr
            .as_any()
            .downcast_ref::<Int16Array>()
            .map(|a| Value::from(a.value(row_idx)))
            .unwrap_or(Value::Null),
        DataType::Int32 => arr
            .as_any()
            .downcast_ref::<Int32Array>()
            .map(|a| Value::from(a.value(row_idx)))
            .unwrap_or(Value::Null),
        DataType::Int64 => arr
            .as_any()
            .downcast_ref::<Int64Array>()
            .map(|a| Value::from(a.value(row_idx)))
            .unwrap_or(Value::Null),
        DataType::UInt8 => arr
            .as_any()
            .downcast_ref::<UInt8Array>()
            .map(|a| Value::from(a.value(row_idx)))
            .unwrap_or(Value::Null),
        DataType::UInt16 => arr
            .as_any()
            .downcast_ref::<UInt16Array>()
            .map(|a| Value::from(a.value(row_idx)))
            .unwrap_or(Value::Null),
        DataType::UInt32 => arr
            .as_any()
            .downcast_ref::<UInt32Array>()
            .map(|a| Value::from(a.value(row_idx)))
            .unwrap_or(Value::Null),
        DataType::UInt64 => arr
            .as_any()
            .downcast_ref::<UInt64Array>()
            .map(|a| Value::from(a.value(row_idx)))
            .unwrap_or(Value::Null),
        DataType::Float32 => arr
            .as_any()
            .downcast_ref::<Float32Array>()
            .and_then(|a| Number::from_f64(a.value(row_idx) as f64))
            .map(Value::Number)
            .unwrap_or(Value::Null),
        DataType::Float64 => arr
            .as_any()
            .downcast_ref::<Float64Array>()
            .and_then(|a| {
                let f = a.value(row_idx);
                if f.is_finite() {
                    if f.fract() == 0.0 && f >= i64::MIN as f64 && f <= i64::MAX as f64 {
                        Some(Value::from(f as i64))
                    } else {
                        Number::from_f64(f).map(Value::Number)
                    }
                } else {
                    None
                }
            })
            .unwrap_or(Value::Null),
        DataType::Decimal128(_, scale) => arr
            .as_any()
            .downcast_ref::<Decimal128Array>()
            .map(|a| {
                let raw = a.value(row_idx);
                if *scale == 0 {
                    if let Ok(i) = i64::try_from(raw) {
                        return Value::from(i);
                    }
                }
                let f = (raw as f64) / 10f64.powi(*scale as i32);
                Number::from_f64(f).map(Value::Number).unwrap_or(Value::Null)
            })
            .unwrap_or(Value::Null),
        DataType::Boolean => arr
            .as_any()
            .downcast_ref::<BooleanArray>()
            .map(|a| Value::Bool(a.value(row_idx)))
            .unwrap_or(Value::Null),
        DataType::List(_) => arr
            .as_any()
            .downcast_ref::<GenericListArray<i32>>()
            .map(|a| {
                let sub = a.value(row_idx);
                Value::Array((0..sub.len()).map(|i| arrow_cell_to_json(sub.as_ref(), i)).collect())
            })
            .unwrap_or(Value::Null),
        DataType::LargeList(_) => arr
            .as_any()
            .downcast_ref::<GenericListArray<i64>>()
            .map(|a| {
                let sub = a.value(row_idx);
                Value::Array((0..sub.len()).map(|i| arrow_cell_to_json(sub.as_ref(), i)).collect())
            })
            .unwrap_or(Value::Null),
        _ => Value::Null,
    }
}

// ============================================================================
// Small Pure Helpers
// ============================================================================

pub(super) fn quote_ident(name: &str) -> String {
    // Carbon-12 P1-9: strip embedded NUL bytes so DuckDB CString SQL preparation never fails.
    let clean = name.replace('\0', "");
    format!("\"{}\"", clean.replace('"', "\"\""))
}

pub(super) fn sql_string_lit(s: &str) -> String {
    // Carbon-12 P1-9: encode embedded NUL bytes using DuckDB `chr(0)` concatenation so CString
    // FFI never aborts on user-supplied NUL bytes inside nPL literals.
    if !s.contains('\0') {
        return format!("'{}'", s.replace('\'', "''"));
    }
    let parts: Vec<String> = s
        .split('\0')
        .map(|part| format!("'{}'", part.replace('\'', "''")))
        .collect();
    format!("concat({})", parts.join(", chr(0), "))
}

fn core_value_to_str(v: &CoreValue) -> String {
    match v {
        CoreValue::String(s) => s.clone(),
        CoreValue::Number(n) => {
            if let Some(exact) = super::adapter::exact_int_literal(*n) {
                exact
            } else if n.fract() == 0.0 && *n >= i64::MIN as f64 && *n <= i64::MAX as f64 {
                (*n as i64).to_string()
            } else {
                n.to_string()
            }
        }
        CoreValue::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        CoreValue::Ip(ip) => ip.to_string(),
        CoreValue::Regex(p) => p.clone(),
        CoreValue::Interval(d, _) => d.as_secs().to_string(),
    }
}

fn glob_to_regex(glob: &str) -> String {
    let mut re = String::with_capacity(glob.len() + 12);
    re.push_str("(?s)^");
    for ch in glob.chars() {
        match ch {
            '*' => re.push_str(".*"),
            '?' => re.push('.'),
            '.' | '+' | '(' | ')' | '[' | ']' | '{' | '}' | '^' | '$' | '|' | '\\' => {
                re.push('\\');
                re.push(ch);
            }
            c => re.push(c),
        }
    }
    re.push('$');
    re
}

fn resolve_span_ms(
    span: Duration,
    bins: Option<u32>,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
) -> i64 {
    if let (Some(bin_count), Some(s), Some(e)) = (bins, start_ms, end_ms) {
        if e > s && bin_count > 0 {
            let raw = (e - s) / (bin_count as i64);
            return raw.max(1_000);
        }
    }
    let ms = span.as_millis() as i64;
    if ms <= 0 {
        3_600_000
    } else {
        ms
    }
}

pub(super) fn is_non_empty_json(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
        Value::Bool(_) | Value::Number(_) => true,
    }
}

pub(super) fn val_to_i64(v: &Value) -> Option<i64> {
    v.as_i64()
        .or_else(|| v.as_u64().and_then(|u| i64::try_from(u).ok()))
        .or_else(|| v.as_f64().filter(|f| f.is_finite()).map(|f| f as i64))
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
}

pub(super) fn val_to_u64(v: &Value) -> Option<u64> {
    v.as_u64()
        .or_else(|| v.as_i64().and_then(|i| u64::try_from(i).ok()))
        .or_else(|| {
            v.as_f64()
                .filter(|f| f.is_finite() && *f >= 0.0)
                .map(|f| f as u64)
        })
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
}

fn val_to_f64(v: &Value) -> Option<f64> {
    v.as_f64()
        .filter(|f| f.is_finite())
        .or_else(|| v.as_i64().map(|i| i as f64))
        .or_else(|| v.as_u64().map(|u| u as f64))
        .or_else(|| {
            v.as_str()
                .and_then(|s| s.trim().parse::<f64>().ok())
                .filter(|f| f.is_finite())
        })
}

#[cfg(test)]
mod tests {
    #[test]
    fn r2_a5_pushdown_path_refuses_600_column_cross_tenant_select_all() {
        let now_ms = 1_770_000_000_000i64;
        // Records with 600 distinct vendor fields, as a cross-tenant union would produce.
        let recs: Vec<OcsfRecord> = (0..6u8)
            .map(|i| {
                let mut payload = serde_json::Map::new();
                payload.insert("class_uid".into(), json!(4001));
                for k in 0..100usize {
                    payload.insert(format!("f{}_{k}", i), json!(k));
                }
                make_record(
                    i + 1,
                    now_ms - 1_000 * (i as i64 + 1),
                    4001,
                    1,
                    "wide",
                    Value::Object(payload),
                )
            })
            .collect();
        let cfg = WriterConfig {
            segment_id: "seg_r2_a5_wide".to_string(),
            tenant_id: "default".to_string(),
            ..Default::default()
        };
        let (bytes, _) = SegmentWriter::write_to_vec(recs, cfg).unwrap();
        let reader =
            Arc::new(SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes))).unwrap());
        let run = |rbac: &RbacScope| {
            execute_duckdb_pushdown(
                &FilterExpr::True,
                &[],
                &[Arc::clone(&reader)],
                &[],
                None,
                None,
                rbac,
                &ScopeSet::unrestricted(),
                DuckDbConfig::default(),
                now_ms,
                None,
                None,
                Some(4001),
                true,
                false,
                100,
            )
        };
        let err = match run(&RbacScope::default()) {
            Err(e) => e,
            Ok(r) => panic!("cross-tenant 600-column select-all must be refused, got {} columns", r.columns.len()),
        };
        assert!(err.contains("cross-tenant") && err.contains("| table"), "{err}");
        let scoped = RbacScope {
            tenant_id: Some("default".to_string()),
            ..RbacScope::default()
        };
        let ok = run(&scoped).expect("tenant-scoped select-all is not limited");
        assert_eq!(ok.rows.len(), 6);
    }

    #[test]
    fn r2_a5_pushdown_refuses_wide_cross_tenant_select_all() {
        use nano_spool::query::gear2_duckdb::{
            check_cross_tenant_select_all_width as check, MAX_CROSS_TENANT_SELECT_ALL_COLS as MAX,
        };
        let err = check(true, true, MAX + 1).unwrap_err();
        assert!(err.contains("| table"), "{err}");
        assert!(check(true, true, MAX).is_ok(), "at the limit runs");
        assert!(check(true, false, MAX * 2).is_ok(), "tenant-scoped is not limited");
        assert!(check(false, true, MAX * 2).is_ok(), "narrowed output is not limited");
    }

    use super::*;
    use nano_spool::storage::{
        run_cold_tier_cycle_coordinated, write_segment_atomic_with_sidecar, ColdTierConfig,
        ColdTierOptions, ManifestCoordinator, ManifestSegmentEntry, MemoryByteReader,
        SegmentWriter, WriterConfig, TIER_L2,
    };
    use nano_spool::types::{CmpOp, OcsfRecord};
    use nanosiem_core::query::TableField;
    use serde_json::json;

    fn make_record(
        id_byte: u8,
        ts_ms: i64,
        class_uid: u32,
        source_type_id: u16,
        source_type: &str,
        payload: Value,
    ) -> OcsfRecord {
        let mut id = [0u8; 16];
        id[15] = id_byte;
        OcsfRecord {
            id,
            event_time_ms: ts_ms,
            ingest_time_ms: ts_ms + 5,
            class_uid,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id,
            source_type: source_type.to_string(),
            wire_bytes: payload.to_string().len(),
            payload,
            matched_rule_ids: Vec::new(),
        }
    }

    #[test]
    fn new_p1_7_array_leaf_file_hashes_value_hunt_returns_exact_matches() {
        let target_sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let other_sha256 = "0000000000000000000000000000000000000000000000000000000000000001";
        let now_ms = 1_770_000_000_000i64;

        let recs = vec![
            make_record(
                1,
                now_ms - 3_000,
                1001,
                1,
                "edr",
                json!({
                    "class_uid": 1001,
                    "device": { "hostname": "host-hit" },
                    "file": {
                        "name": "payload.exe",
                        "hashes": [
                            { "algorithm": "MD5", "value": "d41d8cd98f00b204e9800998ecf8427e" },
                            { "algorithm": "SHA-256", "value": target_sha256 }
                        ]
                    }
                }),
            ),
            make_record(
                2,
                now_ms - 2_000,
                1001,
                1,
                "edr",
                json!({
                    "class_uid": 1001,
                    "device": { "hostname": "host-miss" },
                    "file": {
                        "name": "benign.dll",
                        "hashes": [
                            { "algorithm": "MD5", "value": "11111111111111111111111111111111" },
                            { "algorithm": "SHA-256", "value": other_sha256 }
                        ]
                    }
                }),
            ),
        ];

        let cfg = WriterConfig {
            segment_id: "seg_array_leaf_test".to_string(),
            tenant_id: "default".to_string(),
            ..Default::default()
        };
        let (bytes, _) = SegmentWriter::write_to_vec(recs, cfg).unwrap();
        let reader = Arc::new(SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes))).unwrap());
        assert!(
            reader.footer().stripes[0].arrays.contains_key("file.hashes"),
            "file.hashes must be shredded into Dremel array_struct_stripes"
        );

        let rbac = RbacScope::default();
        let scope = ScopeSet::unrestricted();

        // 1. Scan-level predicate: `file.hashes.value = "<sha256>" | table device.hostname, file.hashes.value`
        let scan_filter = FilterExpr::Compare {
            field: "file.hashes.value".to_string(),
            op: CmpOp::Eq,
            value: target_sha256.to_string(),
        };
        let stages = vec![Command::Table {
            fields: vec![
                TableField {
                    name: "device.hostname".to_string(),
                    alias: None,
                },
                TableField {
                    name: "file.hashes.value".to_string(),
                    alias: None,
                },
            ],
        }];
        let res = execute_duckdb_pushdown(
            &scan_filter,
            &stages,
            &[Arc::clone(&reader)],
            &[],
            None,
            None,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            Some(1001),
            false,
            false,
            100,
        )
        .unwrap();
        assert_eq!(res.rows.len(), 1, "array-leaf scan predicate must match exact row");
        assert_eq!(res.rows[0]["device.hostname"], json!("host-hit"));

        // 2. Post-scan DuckDB `| where file.hashes.value = "<sha256>"` (tests multi-element JSON array SQL!).
        let where_stages = vec![
            Command::Where {
                condition: SearchExpr::FieldFilter {
                    field: "file.hashes.value".to_string(),
                    op: Comparator::Eq,
                    value: CoreValue::String(target_sha256.to_string()),
                },
            },
            Command::Table {
                fields: vec![
                    TableField {
                        name: "device.hostname".to_string(),
                        alias: None,
                    },
                    TableField {
                        name: "file.hashes.value".to_string(),
                        alias: None,
                    },
                ],
            },
        ];
        let where_res = execute_duckdb_pushdown(
            &FilterExpr::True,
            &where_stages,
            &[reader],
            &[],
            None,
            None,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            Some(1001),
            false,
            false,
            100,
        )
        .unwrap();
        assert_eq!(
            where_res.rows.len(),
            1,
            "DuckDB `| where file.hashes.value = <sha256>` must match multi-element array leaf"
        );
        assert_eq!(where_res.rows[0]["device.hostname"], json!("host-hit"));
        assert!(
            where_res.rows[0]["file.hashes.value"].is_array(),
            "multi-element array leaf should decode back to JSON array, got {:?}",
            where_res.rows[0]["file.hashes.value"]
        );
    }

    #[test]
    fn new_p1_7_cold_only_numeric_comparison_and_select_star_preserve_types_and_columns() {
        let now_ms = 1_770_000_000_000i64;
        let recs = vec![
            make_record(
                1,
                now_ms - 40_000,
                4001,
                1,
                "firewall",
                json!({
                    "class_uid": 4001,
                    "src_endpoint": { "ip": "10.0.0.9" },
                    "actor": { "user": { "name": "alice" } },
                    "traffic": { "bytes": 9 }
                }),
            ),
            make_record(
                2,
                now_ms - 30_000,
                4001,
                1,
                "firewall",
                json!({
                    "class_uid": 4001,
                    "src_endpoint": { "ip": "10.0.0.50" },
                    "actor": { "user": { "name": "bob" } },
                    "traffic": { "bytes": 50 }
                }),
            ),
            make_record(
                3,
                now_ms - 20_000,
                4001,
                1,
                "firewall",
                json!({
                    "class_uid": 4001,
                    "src_endpoint": { "ip": "10.0.0.250" },
                    "actor": { "user": { "name": "carol" } },
                    "traffic": { "bytes": 250 }
                }),
            ),
            make_record(
                4,
                now_ms - 10_000,
                4001,
                1,
                "firewall",
                json!({
                    "class_uid": 4001,
                    "src_endpoint": { "ip": "10.0.0.254" },
                    "actor": { "user": { "name": "dave" } },
                    "traffic": { "bytes": 1000 }
                }),
            ),
        ];

        let dir = std::env::temp_dir().join(format!(
            "duckdb_pushdown_cold_num_{}_{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let data_dir = dir.join("data");
        let cold_obj_dir = dir.join("cold_obj");
        let cache_dir = dir.join("cache");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&cold_obj_dir).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();

        let coord = ManifestCoordinator::open(&data_dir).unwrap();
        let (seg_meta, _) = write_segment_atomic_with_sidecar(
            data_dir.join("seg_cold_numeric_4001.seg"),
            recs,
            WriterConfig {
                segment_id: "seg_cold_numeric_4001".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(
                    &seg_meta,
                    "seg_cold_numeric_4001.seg".into(),
                    TIER_L2,
                ),
                None,
            )
            .unwrap();

        let cold_cfg = ColdTierConfig::local(&cold_obj_dir, 1, 90)
            .with_format(nano_spool::storage::ColdTierFormat::Parquet);
        let store: Arc<dyn ObjectStore> = cold_cfg.build_object_store().unwrap().unwrap();
        // Tier segment using an `eval_now_ms` 10 days after `now_ms` so it ages into cold Parquet.
        let rep = run_cold_tier_cycle_coordinated(
            &coord,
            &cold_cfg,
            store.as_ref(),
            &ColdTierOptions::from_config(&cold_cfg, 0),
            now_ms + 10 * 86_400_000,
        )
        .unwrap();
        assert_eq!(rep.segments_tiered, 1);
        let manifest = coord.snapshot();
        let cold_ref = manifest
            .cold_segments
            .first()
            .cloned()
            .expect("tiered cold segment ref");

        let rbac = RbacScope::default();
        let scope = ScopeSet::unrestricted();

        // 1. Cold-only window (`segments = &[]`) with DuckDB `| where traffic.bytes > 100`
        //    and `SELECT *` (`is_raw_output = true`): MUST treat `9 > 100` as FALSE and
        //    MUST preserve unreferenced cold columns (`actor.user.name`, `src_endpoint.ip`)!
        let where_gt = vec![Command::Where {
            condition: SearchExpr::FieldFilter {
                field: "traffic.bytes".to_string(),
                op: Comparator::Gt,
                value: CoreValue::Number(100.0),
            },
        }];
        let res = execute_duckdb_pushdown(
            &FilterExpr::True,
            &where_gt,
            &[],
            std::slice::from_ref(&cold_ref),
            Some(&store),
            Some(&cache_dir),
            &rbac,
            &scope,
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            Some(4001),
            true,
            false,
            100,
        )
        .unwrap();

        assert_eq!(
            res.rows.len(),
            2,
            "numeric `traffic.bytes > 100` on cold-only window MUST NOT match `9` (`\"9\" > \"100\"` bug), rows={:?}",
            res.rows
        );
        let bytes_vals: Vec<i64> = res
            .rows
            .iter()
            .filter_map(|r| r.get("traffic.bytes").and_then(val_to_i64))
            .collect();
        assert_eq!(bytes_vals, vec![1000, 250]);
        // Verify unreferenced `SELECT *` columns were NOT dropped!
        assert_eq!(res.rows[0]["actor.user.name"], json!("dave"));
        assert_eq!(res.rows[1]["actor.user.name"], json!("carol"));

        // 2. Cold-only columnar projection fast path (`scan_filter = traffic.bytes > 100`, `| table`):
        let scan_gt = FilterExpr::Compare {
            field: "traffic.bytes".to_string(),
            op: CmpOp::Gt,
            value: "100".to_string(),
        };
        let proj_stages = vec![Command::Table {
            fields: vec![
                TableField {
                    name: "src_endpoint.ip".to_string(),
                    alias: None,
                },
                TableField {
                    name: "traffic.bytes".to_string(),
                    alias: None,
                },
            ],
        }];
        let proj_res = execute_duckdb_pushdown(
            &scan_gt,
            &proj_stages,
            &[],
            std::slice::from_ref(&cold_ref),
            Some(&store),
            Some(&cache_dir),
            &rbac,
            &scope,
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            Some(4001),
            false,
            false,
            100,
        )
        .unwrap();
        assert_eq!(proj_res.rows.len(), 2);
        assert!(proj_res.cold_stats.cold_segments_read >= 1);

        // 3. Cold-only single-pass raw federated search with `traffic.bytes > 100`:
        let raw_res = execute_single_pass_federated_raw(
            &scan_gt,
            &[],
            std::slice::from_ref(&cold_ref),
            &store,
            &cache_dir,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            None,
            None,
            Some(4001),
            50,
            false,
            60_000,
            None,
        )
        .unwrap();
        assert_eq!(raw_res.total_count, 2);
        assert_eq!(raw_res.rows.len(), 2);
        assert_eq!(raw_res.rows[0]["actor.user.name"], json!("dave"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn w10_p1_9_cold_streaming_and_time_slicing_exact_aggregations_without_truncation() {
        use nano_spool::storage::{
            run_cold_tier_cycle_coordinated, write_segment_atomic_with_sidecar, ColdTierConfig,
            ColdTierOptions, ColdTierProvider, ManifestCoordinator, ManifestSegmentEntry,
            MemoryByteReader, ObjectStore, SegmentWriter, WriterConfig, TIER_L2,
        };
        use nano_spool::types::mint_uuidv8;

        // 1. Verify `compute_cold_time_slices` produces an exact gapless, overlap-free integer
        //    partition of `[min_ts, max_ts]` for large (>100k row) cold segments.
        let synthetic_big = ColdSegmentRef {
            segment_id: "big_seg".to_string(),
            object_key: "cold/big.parquet".to_string(),
            object_uri: "file://cold/big.parquet".to_string(),
            provider: ColdTierProvider::Local,
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_10,
            min_event_time_ms: 1_000,
            max_event_time_ms: 1_000 + 350_000,
            row_count: 350_000,
            raw_wire_bytes: 1,
            bytes: 1,
            source_type_ids: vec![1],
            source_type_names: BTreeMap::new(),
            source_type_counts: BTreeMap::new(),
            tenant_ids: vec!["default".to_string()],
            sha256: "abc".to_string(),
            tiered_at_ms: 0,
            trailer_sha256: None,
        };
        let slices = compute_cold_time_slices(&synthetic_big, None, None);
        assert!(slices.len() >= 4, "350k-row cold segment must be time-sliced, got {slices:?}");
        assert_eq!(slices.first().unwrap().0, Some(1_000));
        assert_eq!(slices.last().unwrap().1, Some(1_000 + 350_000));
        for pair in slices.windows(2) {
            let prev_hi = pair[0].1.unwrap();
            let next_lo = pair[1].0.unwrap();
            assert_eq!(
                next_lo,
                prev_hi + 1,
                "time slices must be strictly contiguous with 0 gaps and 0 overlaps"
            );
        }

        // 2. Multi-segment cold Parquet + hot segment `stats count` + `execute_single_pass_federated_raw`
        //    must aggregate 100% of matching rows accurately across all segments without pre-cap.
        let dir = std::env::temp_dir().join(format!("w10_p1_9_stream_{}", uuid::Uuid::now_v7()));
        let data_dir = dir.join("data");
        let obj_dir = dir.join("obj");
        let cache_dir = dir.join("cache");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&obj_dir).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();

        let cold_cfg = ColdTierConfig::local(&obj_dir, 1, 90)
            .with_format(nano_spool::storage::ColdTierFormat::Parquet);
        let store: Arc<dyn ObjectStore> = cold_cfg.build_object_store().unwrap().unwrap();
        let coord = ManifestCoordinator::open(&data_dir).unwrap();
        let base_ms = 1_760_800_000_000i64;
        let st_id = 42u16;

        for seg_idx in 0..3u64 {
            let mut recs = Vec::new();
            for row_i in 0..25u64 {
                let ts = base_ms + ((seg_idx * 25 + row_i) as i64) * 1_000;
                recs.push(OcsfRecord {
                    id: mint_uuidv8(ts, 4001, 1, seg_idx * 100 + row_i + 1),
                    event_time_ms: ts,
                    ingest_time_ms: ts + 5,
                    class_uid: 4001,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: st_id,
                    source_type: "netflow".to_string(),
                    payload: json!({
                        "class_uid": 4001,
                        "source_type": "netflow",
                        "src_endpoint": { "ip": if row_i % 2 == 0 { "10.0.0.1" } else { "10.0.0.2" } },
                        "traffic": { "bytes": 100 }
                    }),
                    wire_bytes: 120,
                    matched_rule_ids: Vec::new(),
                });
            }
            let seg_id = format!("seg_cold_{seg_idx}");
            let fname = format!("{seg_id}.seg");
            let (seg_meta, _) = write_segment_atomic_with_sidecar(
                data_dir.join(&fname),
                recs,
                WriterConfig {
                    segment_id: seg_id,
                    tenant_id: "default".to_string(),
                    ..Default::default()
                },
            )
            .unwrap();
            coord
                .commit_segment(
                    ManifestSegmentEntry::from_meta(&seg_meta, fname, TIER_L2),
                    None,
                )
                .unwrap();
        }
        let rep = run_cold_tier_cycle_coordinated(
            &coord,
            &cold_cfg,
            store.as_ref(),
            &ColdTierOptions::from_config(&cold_cfg, 0),
            base_ms + 10 * 86_400_000,
        )
        .unwrap();
        assert_eq!(rep.segments_tiered, 3);
        let cold_refs = coord.snapshot().cold_segments.clone();
        assert_eq!(cold_refs.len(), 3);

        // Also build 1 hot segment with 10 rows (total = 75 cold + 10 hot = 85 rows).
        let hot_recs: Vec<OcsfRecord> = (0..10u64)
            .map(|i| {
                let ts = base_ms + 100_000 + (i as i64) * 1_000;
                OcsfRecord {
                    id: mint_uuidv8(ts, 4001, 1, 500 + i),
                    event_time_ms: ts,
                    ingest_time_ms: ts + 5,
                    class_uid: 4001,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: st_id,
                    source_type: "netflow".to_string(),
                    payload: json!({
                        "class_uid": 4001,
                        "source_type": "netflow",
                        "src_endpoint": { "ip": "10.0.0.1" },
                        "traffic": { "bytes": 100 }
                    }),
                    wire_bytes: 120,
                    matched_rule_ids: Vec::new(),
                }
            })
            .collect();
        let (hot_bytes, _) = SegmentWriter::write_to_vec(
            hot_recs,
            WriterConfig {
                segment_id: "seg_hot_live".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        let hot_seg =
            Arc::new(SegmentReader::open_header(Arc::new(MemoryByteReader::new(hot_bytes))).unwrap());

        let rbac = RbacScope::unrestricted();
        let scope = ScopeSet::unrestricted();

        // A. `execute_duckdb_pushdown` with `stats count`: exact 85 total across 3 cold + 1 hot!
        let stats_stages = vec![Command::Stats {
            aggregations: vec![Aggregation {
                func: CoreAggFunc::Count,
                field: None,
                alias: Some("total".to_string()),
                condition: None,
                field_expr: None,
            }],
            group_by: None,
        }];
        let stats_res = execute_duckdb_pushdown(
            &FilterExpr::True,
            &stats_stages,
            std::slice::from_ref(&hot_seg),
            &cold_refs,
            Some(&store),
            Some(&cache_dir),
            &rbac,
            &scope,
            DuckDbConfig::default(),
            base_ms + 200_000,
            None,
            None,
            Some(4001),
            false,
            false,
            100,
        )
        .unwrap();
        assert_eq!(stats_res.rows.len(), 1);
        assert_eq!(stats_res.rows[0]["total"], json!(85));
        assert!(!stats_res.truncated);

        // B. `execute_single_pass_federated_raw` with `fetch_k = 5` + `want_histogram = true`:
        //    must return top 5 newest rows AND exact `total_count == 85` AND exact histogram sum == 85!
        let raw_res = execute_single_pass_federated_raw(
            &FilterExpr::True,
            std::slice::from_ref(&hot_seg),
            &cold_refs,
            &store,
            &cache_dir,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            None,
            None,
            Some(4001),
            5,
            true,
            60_000,
            None,
        )
        .unwrap();
        assert_eq!(raw_res.rows.len(), 5);
        assert_eq!(raw_res.total_count, 85);
        let hist_sum: u64 = raw_res
            .histogram
            .as_ref()
            .unwrap()
            .iter()
            .map(|b| b.count)
            .sum();
        assert_eq!(hist_sum, 85, "histogram buckets must sum to exact 85 with 0 double-counting");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn nan6140_time_extreme_aggs_are_rfc3339_and_bucket_ms_is_hidden() {
        use super::super::adapter::compile_core_query;
        use nano_spool::storage::{MemoryByteReader, SegmentWriter, WriterConfig};
        use nano_spool::types::{mint_uuidv8, OcsfRecord};
        use serde_json::json;

        let base_ms = 1_700_003_661_000i64; // 2023-11-14T23:14:21Z
        let mk = |seq: u32, host: &str| {
            let ts = base_ms + (seq as i64) * 1000;
            let payload = json!({
                "class_uid": 1007,
                "time": ts,
                "device": { "hostname": host },
                "process": { "name": "cmd.exe" },
            });
            OcsfRecord {
                id: mint_uuidv8(ts, 1007, 1, seq as u64),
                event_time_ms: ts,
                ingest_time_ms: ts + 2_500,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "sysmon".into(),
                wire_bytes: payload.to_string().len(),
                payload,
                matched_rule_ids: Vec::new(),
            }
        };
        let recs = vec![mk(1, "wks-1"), mk(2, "wks-1"), mk(3, "wks-2")];
        let (seg_bytes, _) = SegmentWriter::write_to_vec(recs, WriterConfig::default()).unwrap();
        let seg = Arc::new(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(seg_bytes))).unwrap(),
        );
        let rbac = RbacScope::unrestricted();
        let scope = ScopeSet::unrestricted();
        fn extract_cmds(q: &nanosiem_core::query::Query) -> Vec<nanosiem_core::query::Command> {
            match q {
                nanosiem_core::query::Query::Search(_) => Vec::new(),
                nanosiem_core::query::Query::Piped { source, command } => {
                    let mut cmds = extract_cmds(source);
                    cmds.push(command.clone());
                    cmds
                }
            }
        }
        let run = |q: &str, is_timechart: bool| {
            // Invoke `execute_duckdb_pushdown` directly with the parsed Command slice so the
            // DuckDB SQL generator stays 100% covered even though Gear-1 now handles `values()`.
            let comp = compile_core_query(q, None, base_ms + 10_000).unwrap();
            let cmds = extract_cmds(&nanosiem_core::query::parse_query(q).unwrap());
            assert!(!cmds.is_empty(), "{q} must carry pipe commands");
            execute_duckdb_pushdown(
                &comp.plan.scan_filter,
                &cmds,
                std::slice::from_ref(&seg),
                &[],
                None,
                None,
                &rbac,
                &scope,
                DuckDbConfig::default(),
                base_ms + 10_000,
                None,
                None,
                comp.class_uid_hint,
                false,
                is_timechart,
                100,
            )
            .unwrap()
        };

        let res = run(
            "class_uid=1007 | stats earliest(_time) as first_seen, latest(_time) as last_seen, min(_time) as mn, max(timestamp) as mx, values(process.name) as procs, count by device.hostname | sort device.hostname",
            false,
        );
        assert_eq!(res.rows.len(), 2);
        let r0 = &res.rows[0];
        assert_eq!(r0["first_seen"], json!("2023-11-14T23:14:22.000Z"), "{r0}");
        assert_eq!(r0["last_seen"], json!("2023-11-14T23:14:23.000Z"), "{r0}");
        assert_eq!(r0["mn"], json!("2023-11-14T23:14:22.000Z"), "{r0}");
        assert_eq!(r0["mx"], json!("2023-11-14T23:14:23.000Z"), "{r0}");
        assert_eq!(r0["count"], json!(2));

        // Mid-pipeline the values stay numeric epoch-ms, so arithmetic still works.
        let res = run(
            "class_uid=1007 | stats earliest(_time) as f, latest(_time) as l, values(process.name) as procs | eval span_ms=l-f",
            false,
        );
        assert_eq!(res.rows.len(), 1);
        assert_eq!(res.rows[0]["span_ms"].as_f64(), Some(2000.0), "{}", res.rows[0]);
        assert_eq!(res.rows[0]["f"], json!("2023-11-14T23:14:22.000Z"));

        // Timechart rows carry RFC3339 `_time`, never the internal `_time_bucket_ms` key.
        let res = run("class_uid=1007 | timechart span=1h values(process.name) as procs", true);
        assert!(!res.rows.is_empty());
        for row in &res.rows {
            assert!(row.get("_time_bucket_ms").is_none(), "{row}");
            assert!(row["_time"].is_string(), "{row}");
        }
        assert!(!res.columns.iter().any(|c| c == "_time_bucket_ms"), "{:?}", res.columns);
        assert!(res.columns.iter().any(|c| c == "_time"), "{:?}", res.columns);
    }

    #[test]
    fn wave_a_duckdb_pushdown_values_arrays_eval_ci_cidr_and_log_fix() {
        use super::super::adapter::compile_core_query;
        use nano_spool::storage::{MemoryByteReader, SegmentWriter, WriterConfig};
        use nano_spool::types::{mint_uuidv8, OcsfRecord};
        use serde_json::json;

        let base_ms = 1_700_003_661_000i64; // 2023-11-14T23:14:21Z
        let mk = |seq: u32, proc_name: &str, src_ip: &str, dst_ip: &str, host: &str| {
            let payload = json!({
                "class_uid": 1007,
                "time": base_ms + (seq as i64) * 1000,
                "device": { "hostname": host },
                "process": { "name": proc_name, "cmd_line": "hello world" },
                "src_endpoint": { "ip": src_ip },
                "dst_endpoint": { "ip": dst_ip },
                "http_request": { "url": { "url_string": "https://sub.evil.example.org/p" } }
            });
            OcsfRecord {
                id: mint_uuidv8(base_ms + (seq as i64) * 1000, 1007, 1, seq as u64),
                event_time_ms: base_ms + (seq as i64) * 1000,
                ingest_time_ms: base_ms + (seq as i64) * 1000,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "sysmon".into(),
                wire_bytes: payload.to_string().len(),
                payload,
                matched_rule_ids: Vec::new(),
            }
        };
        let recs = vec![
            mk(1, "WMIC.exe", "10.1.2.3", "2001:db8:abcd::1", "wks-1"),
            mk(2, "cmd.exe", "10.1.2.4", "2001:db8:abcd::2", "wks-1"),
            mk(3, "WMIC.exe", "8.8.8.8", "2001:db9::1", "wks-2"),
        ];
        let (seg_bytes, _) = SegmentWriter::write_to_vec(recs, WriterConfig::default()).unwrap();
        let seg = Arc::new(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(seg_bytes))).unwrap(),
        );
        let rbac = RbacScope::unrestricted();
        let scope = ScopeSet::unrestricted();

        // 1. `values()` and `list()` emit JSON arrays (not comma-joined strings!)
        fn extract_cmds(q: &nanosiem_core::query::Query) -> Vec<nanosiem_core::query::Command> {
            match q {
                nanosiem_core::query::Query::Search(_) => Vec::new(),
                nanosiem_core::query::Query::Piped { source, command } => {
                    let mut cmds = extract_cmds(source);
                    cmds.push(command.clone());
                    cmds
                }
            }
        }
        let q_arr = r#"class_uid=1007 | stats values(process.name) as procs, list(src_endpoint.ip) as ips by device.hostname | sort device.hostname"#;
        let comp = compile_core_query(q_arr, None, base_ms + 10_000).unwrap();
        let cmds_arr = extract_cmds(&nanosiem_core::query::parse_query(q_arr).unwrap());
        assert!(!cmds_arr.is_empty());
        let res = execute_duckdb_pushdown(
            &comp.plan.scan_filter,
            &cmds_arr,
            std::slice::from_ref(&seg),
            &[],
            None,
            None,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            base_ms + 10_000,
            None,
            None,
            comp.class_uid_hint,
            false,
            true,
            100,
        )
        .unwrap();
        assert_eq!(res.rows.len(), 2);
        assert_eq!(res.rows[0]["procs"], json!(["WMIC.exe", "cmd.exe"]));
        assert!(res.rows[0]["ips"].is_array());
        assert_eq!(res.rows[0]["ips"].as_array().unwrap().len(), 2);

        // 2. Pushdown eval functions (`log` = natural log, `log10` = base-10, `entropy`, `base64_encode`,
        //    `hex_decode`, `reverse`, `extract_tld`, `is_rfc1918`, `ip_version`, `tolong`, `urlencode`,
        //    `date_trunc`, `date_part`, `strftime`, `strptime`, `mvjoin` on scalar, `mvfind`) + CI & CIDR!
        let q_eval = r#"class_uid=1007 AND process.name="wmic.exe" AND src_endpoint.ip="10.0.0.0/8" AND dst_endpoint.ip="2001:db8::/32" | eval h=sha256(process.cmd_line), ln_e=round(log(2.718281828459045), 6), l10=round(log10(1000), 6), ent=round(entropy("abcd"), 4), b64=base64_encode("hi"), hexd=hex_decode("6869"), rev=reverse("abc"), tld=extract_tld(http_request.url.url_string), rfc=is_rfc1918(src_endpoint.ip), ll=is_rfc1918("169.254.1.1"), v6=ip_version(dst_endpoint.ip), tl=tolong("42.7"), ue=urlencode("a b"), dt=date_trunc("hour", event_time_ms), dp=date_part("hour", event_time_ms), sf=strftime(event_time_ms, "%Y-%m-%d %H:%M"), sp=strptime("2023-11-14 23:14:21", "%Y-%m-%d %H:%M:%S"), mj=mvjoin(missing_col, ","), mf=mvfind(split("alpha,error,beta", ","), "err") | where process.name="WMIC.EXE""#;
        let comp2 = compile_core_query(q_eval, None, base_ms + 10_000).unwrap();
        let cmds2 = extract_cmds(&nanosiem_core::query::parse_query(q_eval).unwrap());
        assert!(!cmds2.is_empty());
        let res2 = execute_duckdb_pushdown(
            &comp2.plan.scan_filter,
            &cmds2,
            std::slice::from_ref(&seg),
            &[],
            None,
            None,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            base_ms + 10_000,
            None,
            None,
            comp2.class_uid_hint,
            false,
            false,
            100,
        )
        .unwrap();
        assert_eq!(res2.rows.len(), 1);
        let row = &res2.rows[0];
        assert!((row["ln_e"].as_f64().unwrap() - 1.0).abs() < 1e-5);
        assert!((row["l10"].as_f64().unwrap() - 3.0).abs() < 1e-5);
        assert!((row["ent"].as_f64().unwrap() - 2.0).abs() < 1e-5);
        assert_eq!(row["b64"], json!("aGk="));
        assert_eq!(row["hexd"], json!("hi"));
        assert_eq!(row["rev"], json!("cba"));
        assert_eq!(row["tld"], json!("org"));
        assert_eq!(row["rfc"], json!(true));
        assert_eq!(row["ll"], json!(false));
        assert_eq!(row["v6"], json!(6));
        assert_eq!(row["tl"], json!(42));
        assert_eq!(row["ue"], json!("a%20b"));
        assert_eq!(row["dt"], json!("2023-11-14T23:00:00Z"));
        assert_eq!(row["dp"].as_f64(), Some(23.0));
        assert_eq!(row["sf"], json!("2023-11-14 23:14"));
        assert_eq!(row["sp"].as_f64(), Some(1700003661.0));
        assert_eq!(row["mj"], json!(""));
        assert_eq!(row["mf"], json!(1));
    }

    #[test]
    fn nan_6090_windowed_eventstats_single_pass_sql_and_fallback_parity() {
        use super::super::adapter::compile_core_query;
        use nano_spool::storage::{MemoryByteReader, SegmentWriter, WriterConfig};
        use nano_spool::types::{mint_uuidv8, OcsfRecord};
        use serde_json::json;

        let base_ms = 1_765_000_000_000i64;
        let mk = |seq: u64, st: &str, bytes: u64, ip: &str| {
            let payload = json!({
                "class_uid": 4001,
                "time": base_ms + (seq as i64) * 1000,
                "traffic": { "bytes": bytes },
                "src_endpoint": { "ip": ip }
            });
            OcsfRecord {
                id: mint_uuidv8(base_ms + (seq as i64) * 1000, 4001, if st == "fw" { 1 } else { 2 }, seq),
                event_time_ms: base_ms + (seq as i64) * 1000,
                ingest_time_ms: base_ms + (seq as i64) * 1000,
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: if st == "fw" { 1 } else { 2 },
                source_type: st.to_string(),
                wire_bytes: payload.to_string().len(),
                payload,
                matched_rule_ids: Vec::new(),
            }
        };
        // For "fw": bytes = [100, 100, 100, 100, 2000] -> avg = 480.
        //   row 2000: deviation = 2000 - 480 = 1520 > 480 * 2 = 960 -> MATCHES!
        // For "proxy": bytes = [10, 20, 30] -> avg = 20 -> max deviation 10 <= 40 -> 0 matches.
        let recs = vec![
            mk(1, "fw", 100, "10.0.0.1"),
            mk(2, "fw", 100, "10.0.0.2"),
            mk(3, "fw", 100, "10.0.0.2"),
            mk(4, "fw", 100, "10.0.0.3"),
            mk(5, "fw", 2000, "10.0.0.1"),
            mk(6, "proxy", 10, "10.0.1.1"),
            mk(7, "proxy", 20, "10.0.1.2"),
            mk(8, "proxy", 30, "10.0.1.2"),
        ];
        let (seg_bytes, _) = SegmentWriter::write_to_vec(recs, WriterConfig::default()).unwrap();
        let seg = Arc::new(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(seg_bytes))).unwrap(),
        );
        let rbac = RbacScope::unrestricted();
        let scope = ScopeSet::unrestricted();

        // 1. Exact 645/645 query: single-pass windowed SQL with ZERO `_stream_src AS MATERIALIZED`
        //    and ZERO `_evagg` / `LEFT JOIN`!
        fn extract_cmds(q: &nanosiem_core::query::Query) -> Vec<nanosiem_core::query::Command> {
            match q {
                nanosiem_core::query::Query::Search(_) => Vec::new(),
                nanosiem_core::query::Query::Piped { source, command } => {
                    let mut cmds = extract_cmds(source);
                    cmds.push(command.clone());
                    cmds
                }
            }
        }
        let q645 = r#"* | eventstats avg(traffic.bytes) as avg_bytes by source_type | eval deviation = traffic.bytes - avg_bytes | where deviation > avg_bytes * 2"#;
        let comp = compile_core_query(q645, None, base_ms + 20_000).unwrap();
        let cmds645 = extract_cmds(&nanosiem_core::query::parse_query(q645).unwrap());
        assert!(!cmds645.is_empty());
        let res = execute_duckdb_pushdown_with_cancel_and_lane(
            &comp.plan.scan_filter,
            &cmds645,
            std::slice::from_ref(&seg),
            &[],
            None,
            None,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            base_ms + 20_000,
            None,
            None,
            comp.class_uid_hint,
            false,
            false,
            100,
            None,
            SearchLane::Interactive,
        )
        .unwrap();
        assert!(
            res.generated_sql.contains("OVER (PARTITION BY \"source_type\")"),
            "windowed eventstats must emit OVER (PARTITION BY ...): {}",
            res.generated_sql
        );
        assert!(
            !res.generated_sql.contains("\"_stream_src\" AS MATERIALIZED"),
            "windowed eventstats must NOT materialize _stream_src: {}",
            res.generated_sql
        );
        assert!(
            !res.generated_sql.contains("LEFT JOIN"),
            "windowed eventstats must NOT emit LEFT JOIN: {}",
            res.generated_sql
        );
        assert_eq!(
            res.rows.len(),
            1,
            "q645 expected 1 row; scanned={} sql={}",
            res.rows_scanned,
            res.generated_sql
        );
        assert_eq!(res.rows[0]["avg_bytes"].as_f64(), Some(480.0));
        assert_eq!(res.rows[0]["deviation"].as_f64(), Some(1520.0));

        // 2. All 7 windowable aggregates (`count`, `sum`, `avg`, `min`, `max`, `stdev`, `var`),
        //    plus ungrouped `OVER ()` on HeavyLongHaul lane!
        let q_all_win = r#"* | eventstats count() as cnt, sum(traffic.bytes) as tot, avg(traffic.bytes) as av, min(traffic.bytes) as mn, max(traffic.bytes) as mx, stdev(traffic.bytes) as sd, var(traffic.bytes) as vr by source_type | eventstats count() as global_cnt | where source_type="proxy" | head 1"#;
        let comp_win = compile_core_query(q_all_win, None, base_ms + 20_000).unwrap();
        let cmds_win = extract_cmds(&nanosiem_core::query::parse_query(q_all_win).unwrap());
        let res_win = execute_duckdb_pushdown_with_cancel_and_lane(
            &comp_win.plan.scan_filter,
            &cmds_win,
            std::slice::from_ref(&seg),
            &[],
            None,
            None,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            base_ms + 20_000,
            None,
            None,
            comp_win.class_uid_hint,
            false,
            false,
            100,
            None,
            SearchLane::HeavyLongHaul,
        )
        .unwrap();
        assert!(!res_win.generated_sql.contains("\"_stream_src\" AS MATERIALIZED"));
        assert!(res_win.generated_sql.contains("OVER ()"));
        assert_eq!(res_win.rows.len(), 1);
        let r = &res_win.rows[0];
        assert_eq!(r["cnt"], json!(3));
        assert_eq!(r["tot"].as_f64(), Some(60.0));
        assert_eq!(r["av"].as_f64(), Some(20.0));
        assert_eq!(r["mn"].as_f64(), Some(10.0));
        assert_eq!(r["mx"].as_f64(), Some(30.0));
        assert!((r["vr"].as_f64().unwrap() - (200.0 / 3.0)).abs() < 1e-6);
        assert!((r["sd"].as_f64().unwrap() - (200.0_f64 / 3.0).sqrt()).abs() < 1e-6);
        assert_eq!(r["global_cnt"], json!(8));

        // 3. Non-windowable `dc()` + `median()` + conditional `count(eval(...))` MUST keep the
        //    companion `GROUP BY + LEFT JOIN` + `_stream_src AS MATERIALIZED` path!
        for q_non_win in [
            r#"* | eventstats dc(src_endpoint.ip) as uniq_ips by source_type | eval _h = sha256(source_type) | where source_type="fw" | head 1"#,
            r#"* | eventstats median(traffic.bytes) as med_bytes by source_type | where source_type="proxy" | head 1"#,
            r#"* | eventstats count(eval(traffic.bytes > 500)) as big_cnt by source_type | where source_type="fw" | head 1"#,
        ] {
            let comp_nw = compile_core_query(q_non_win, None, base_ms + 20_000).unwrap();
            let cmds_nw = extract_cmds(&nanosiem_core::query::parse_query(q_non_win).unwrap());
            assert!(!cmds_nw.is_empty(), "expected pipe commands for {q_non_win}");
            let res_nw = execute_duckdb_pushdown(
                &comp_nw.plan.scan_filter,
                &cmds_nw,
                std::slice::from_ref(&seg),
                &[],
                None,
                None,
                &rbac,
                &scope,
                DuckDbConfig::default(),
                base_ms + 20_000,
                None,
                None,
                comp_nw.class_uid_hint,
                false,
                false,
                100,
            )
            .unwrap();
            assert!(
                res_nw.generated_sql.contains("\"_stream_src\" AS MATERIALIZED")
                    && res_nw.generated_sql.contains("LEFT JOIN"),
                "non-windowable eventstats must keep companion CTE path: {}",
                res_nw.generated_sql
            );
            assert_eq!(res_nw.rows.len(), 1);
            if q_non_win.contains("uniq_ips") {
                assert_eq!(res_nw.rows[0]["uniq_ips"], json!(3));
            } else if q_non_win.contains("med_bytes") {
                assert_eq!(res_nw.rows[0]["med_bytes"].as_f64(), Some(20.0));
            } else {
                assert_eq!(res_nw.rows[0]["big_cnt"], json!(1));
            }
        }
    }

    fn build_wide_ocsf_segments(
        num_segs: usize,
        rows_per_seg: usize,
        stripe_rows: usize,
        base_ms: i64,
    ) -> Vec<Arc<SegmentReader>> {
        build_wide_ocsf_segments_with_step(num_segs, rows_per_seg, stripe_rows, base_ms, 1_000)
    }

    /// [`build_wide_ocsf_segments`] with row `i` at `base_ms + i * step_ms` (`step_ms == 0`
    /// puts every row on the same millisecond).
    fn build_wide_ocsf_segments_with_step(
        num_segs: usize,
        rows_per_seg: usize,
        stripe_rows: usize,
        base_ms: i64,
        step_ms: i64,
    ) -> Vec<Arc<SegmentReader>> {
        use nano_spool::storage::MemoryByteReader;
        build_wide_ocsf_segment_bytes_with_step(num_segs, rows_per_seg, stripe_rows, base_ms, step_ms)
            .into_iter()
            .map(|seg_bytes| {
                Arc::new(
                    SegmentReader::open_header(Arc::new(MemoryByteReader::new(seg_bytes))).unwrap(),
                )
            })
            .collect()
    }

    fn build_wide_ocsf_segment_bytes_with_step(
        num_segs: usize,
        rows_per_seg: usize,
        stripe_rows: usize,
        base_ms: i64,
        step_ms: i64,
    ) -> Vec<Vec<u8>> {
        use nano_spool::storage::{SegmentWriter, WriterConfig};
        use nano_spool::types::{mint_uuidv8, OcsfRecord};

        let mut segs = Vec::with_capacity(num_segs);
        let big_raw = "X".repeat(256);
        let big_msg = "Detailed network telemetry log entry for wide OCSF payload benchmarking ".repeat(3);
        let ips = ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6"];

        for seg_i in 0..num_segs {
            let mut recs = Vec::with_capacity(rows_per_seg);
            for r in 0..rows_per_seg {
                let global_i = (seg_i * rows_per_seg + r) as u64;
                let ts = base_ms + (global_i as i64) * step_ms;
                let is_fw = global_i % 3 != 0;
                let st_id: u16 = if is_fw { 1 } else { 2 };
                let st = if is_fw { "fw" } else { "proxy" };
                // Make ~1 in 40 `fw` rows a high-bytes outlier for the 645th query!
                let bytes: u64 = if is_fw && global_i % 41 == 5 {
                    50_000 + global_i * 10
                } else if is_fw {
                    100 + (global_i % 7) * 5
                } else {
                    50 + (global_i % 5) * 3
                };
                let ip = ips[(global_i as usize) % ips.len()];
                let mut payload = serde_json::Map::new();
                payload.insert("class_uid".into(), json!(4001));
                payload.insert("time".into(), json!(ts));
                payload.insert("severity_id".into(), json!((global_i % 5) + 1));
                payload.insert("status_code".into(), json!(if global_i % 2 == 0 { "200" } else { "403" }));
                payload.insert("activity_name".into(), json!("Traffic"));
                payload.insert("category_name".into(), json!("Network Activity"));
                payload.insert("message".into(), json!(format!("{big_msg} #{global_i}")));
                payload.insert("raw_data".into(), json!(format!("{big_raw}_{global_i}")));
                payload.insert("src_endpoint".into(), json!({
                    "ip": ip,
                    "port": 40000 + (global_i % 1000),
                    "hostname": format!("src-host-{global_i}"),
                    "domain": "corp.local",
                    "mac": "00:11:22:33:44:55",
                    "svc_name": "client-app",
                }));
                payload.insert("dst_endpoint".into(), json!({
                    "ip": format!("198.51.100.{}", (global_i % 200) + 1),
                    "port": 443,
                    "hostname": format!("dst-host-{}", global_i % 17),
                    "domain": "example.net",
                    "svc_name": "https",
                }));
                payload.insert("traffic".into(), json!({
                    "bytes": bytes,
                    "bytes_in": bytes / 2,
                    "bytes_out": bytes - bytes / 2,
                    "packets": 12 + (global_i % 50),
                    "packets_in": 6,
                    "packets_out": 6,
                }));
                payload.insert("device".into(), json!({
                    "hostname": format!("fw-node-{}", global_i % 8),
                    "ip": "172.16.0.1",
                    "os": { "name": "Linux", "version": "6.8", "type": "Server" },
                    "vendor_name": "NanoNet",
                    "region": "us-east-1",
                }));
                payload.insert("actor".into(), json!({
                    "user": {
                        "name": format!("user-{}", global_i % 11),
                        "uid": format!("u-{}", global_i % 11),
                        "email_addr": format!("user-{}@corp.local", global_i % 11),
                    },
                    "process": {
                        "name": "curl",
                        "pid": 1000 + (global_i % 500),
                        "cmd_line": format!("curl -s https://api.example.net/v1/item/{global_i} --header X-Trace-Id:{big_raw}"),
                    }
                }));
                payload.insert("connection_info".into(), json!({
                    "protocol_name": "TCP",
                    "direction": "Outbound",
                    "boundary": "Internet",
                    "uid": format!("conn-{global_i}"),
                }));
                payload.insert("metadata".into(), json!({
                    "version": "1.10.0",
                    "product": { "name": "EdgeFW", "vendor_name": "NanoSec", "version": "4.2" },
                    "log_name": "netflow_v9",
                }));
                // Extra wide OCSF-style columns to exceed 40+ columns reliably.
                let mut ext = serde_json::Map::new();
                for k in 0..16u32 {
                    ext.insert(
                        format!("attr_{k:02}"),
                        json!(format!("wide-payload-value-{k}-{global_i}-padding-abcdefghij")),
                    );
                }
                payload.insert("extra".into(), Value::Object(ext));
                let payload_val = Value::Object(payload);
                recs.push(OcsfRecord {
                    id: mint_uuidv8(ts, 4001, st_id, global_i + 1),
                    event_time_ms: ts,
                    ingest_time_ms: ts + 5,
                    class_uid: 4001,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: st_id,
                    source_type: st.to_string(),
                    wire_bytes: payload_val.to_string().len(),
                    payload: payload_val,
                    matched_rule_ids: Vec::new(),
                });
            }
            let (seg_bytes, _) = SegmentWriter::write_to_vec(
                recs,
                WriterConfig {
                    segment_id: format!("seg_wide_{seg_i}"),
                    tenant_id: "default".to_string(),
                    stripe_rows,
                    ..Default::default()
                },
            )
            .unwrap();
            segs.push(seg_bytes);
        }
        segs
    }

    #[test]
    fn deep_offset_page_compiles_to_limit_offset_and_refuses_unordered_pages() {
        let cols = vec!["event_time_ms".to_string(), "_row_addr".to_string()];
        let types = HashMap::from([
            ("event_time_ms".to_string(), DataType::Int64),
            ("_row_addr".to_string(), DataType::UInt64),
        ]);
        let c = compile_duckdb_pipeline_paged(
            "base",
            &cols,
            &types,
            &HashSet::new(),
            &deep_page_raw_stages(50),
            0,
            None,
            None,
            None,
            Some(51),
            false,
            1_500_000,
        )
        .unwrap();
        assert!(c.sql.contains("LIMIT 50 OFFSET 1500000"), "sql: {}", c.sql);
        // An OFFSET on a page whose last stage is not an ordering stage is refused.
        let err = compile_duckdb_pipeline_paged(
            "base",
            &cols,
            &types,
            &HashSet::new(),
            &[Command::Dedup {
                fields: vec!["event_time_ms".to_string()],
                keep_first: true,
            }],
            0,
            None,
            None,
            None,
            Some(51),
            false,
            10,
        );
        assert!(err.is_err());
    }

    #[test]
    fn deep_offset_pushdown_returns_exact_page_without_materializing_prior_rows() {
        let base_ms = 1_760_000_000_000i64;
        let segs = build_wide_ocsf_segments(3, 4_000, 1_000, base_ms);
        let total = 12_000usize;
        let rbac = RbacScope::unrestricted();
        let scope = ScopeSet::unrestricted();
        for (offset, limit) in [(10_500usize, 50usize), (11_990, 50), (5_000, 25)] {
            let res = execute_duckdb_deep_page_raw(
                &FilterExpr::True,
                &segs,
                &rbac,
                &scope,
                DuckDbConfig::default(),
                base_ms + 100_000_000,
                None,
                None,
                None,
                offset,
                limit,
                None,
                SearchLane::Interactive,
                None,
            )
            .unwrap();
            let want = limit.min(total.saturating_sub(offset));
            assert_eq!(res.rows.len(), want, "page size at offset {offset}");
            assert!(
                res.generated_sql.contains(&format!("OFFSET {offset}")),
                "OFFSET must execute inside DuckDB: {}",
                res.generated_sql
            );
            // Late materialization: only the page's winners were hydrated (never offset+limit).
            assert!(res.late_materialized, "deep page must use two-pass late materialization");
            // Exact rows: newest-first, row k of the page is global index total-1-(offset+k).
            for (k, row) in res.rows.iter().enumerate() {
                let expect = total - 1 - (offset + k);
                let body = row.to_string();
                assert!(
                    body.contains(&format!("\"conn-{expect}\"")),
                    "offset {offset} row {k} expected conn-{expect}, got {body:.200}"
                );
            }
        }
    }

    #[test]
    fn n2_deep_page_raw_over_live_matches_eager_deep_page_row_for_row() {
        use nano_spool::storage::{LiveSegment, MemoryByteReader};

        let base_ms = 1_760_000_000_000i64;
        for step_ms in [1_000i64, 0i64] {
            let raw_bytes = build_wide_ocsf_segment_bytes_with_step(3, 600, 200, base_ms, step_ms);
            let eager_segs: Vec<Arc<SegmentReader>> = raw_bytes
                .iter()
                .map(|b| Arc::new(SegmentReader::open_header(Arc::new(MemoryByteReader::new(b.clone()))).unwrap()))
                .collect();
            let live_segs: Vec<Arc<LiveSegment>> = raw_bytes
                .iter()
                .map(|b| LiveSegment::from_temp_segment_bytes(b).unwrap())
                .collect();

            let rbac = RbacScope::unrestricted();
            let scope = ScopeSet::unrestricted();
            let now_ms = base_ms + 100_000_000;

            for (offset, limit) in [(0usize, 25usize), (450, 50), (1_785, 50)] {
                let eager = execute_duckdb_deep_page_raw(
                    &FilterExpr::True,
                    &eager_segs,
                    &rbac,
                    &scope,
                    DuckDbConfig::default(),
                    now_ms,
                    None,
                    None,
                    None,
                    offset,
                    limit,
                    None,
                    SearchLane::Interactive,
                    None,
                )
                .unwrap();

                let mut open_failures = LiveSegmentOpenFailures::default();
                let live = execute_duckdb_deep_page_raw_over_live(
                    &FilterExpr::True,
                    &live_segs,
                    &rbac,
                    DuckDbConfig::default(),
                    now_ms,
                    None,
                    None,
                    None,
                    offset,
                    limit,
                    None,
                    None,
                    SearchLane::Interactive,
                    None,
                    &mut open_failures,
                )
                .unwrap();

                assert!(
                    open_failures.failed_segment_ids.is_empty(),
                    "step_ms={step_ms} offset={offset} failures={:?}",
                    open_failures.failed_segment_ids
                );
                assert_eq!(live.late_materialized, eager.late_materialized);
                assert_eq!(
                    live.rows, eager.rows,
                    "live vs eager deep-page rows diverged at step_ms={step_ms} offset={offset} limit={limit}"
                );
            }
        }
    }

    #[test]
    fn p1_3_deep_page_orders_by_id_tiebreak_and_refuses_offset_past_i64_max() {
        let cols = vec!["event_time_ms".to_string(), "_id".to_string()];
        let types = HashMap::from([
            ("event_time_ms".to_string(), DataType::Int64),
            ("_id".to_string(), DataType::Utf8),
        ]);
        let compile = |off: usize| {
            compile_duckdb_pipeline_paged(
                "base",
                &cols,
                &types,
                &HashSet::new(),
                &deep_page_raw_stages(50),
                0,
                None,
                None,
                None,
                Some(51),
                false,
                off,
            )
        };
        let c = compile(20_000).unwrap();
        assert!(
            c.sql.contains(
                "ORDER BY \"event_time_ms\" DESC NULLS LAST, \"_id\" DESC NULLS LAST LIMIT 50 OFFSET 20000"
            ),
            "sql: {}",
            c.sql
        );
        assert!(compile(i64::MAX as usize).is_ok());
        let err = compile(i64::MAX as usize + 1).err().expect("offset past i64::MAX refused");
        assert!(err.contains("exceeds the maximum"), "{err}");

        // The executor refuses it up front too (no DuckDB round trip, no segments touched).
        let err = execute_duckdb_deep_page_raw(
            &FilterExpr::True,
            &[],
            &RbacScope::unrestricted(),
            &ScopeSet::unrestricted(),
            DuckDbConfig::default(),
            0,
            None,
            None,
            None,
            usize::MAX,
            50,
            None,
            SearchLane::Interactive,
            None,
        )
        .unwrap_err();
        assert!(err.contains("exceeds the maximum"), "{err}");
    }

    #[test]
    fn p1_3_deep_pages_over_equal_millisecond_events_are_deterministic() {
        let base_ms = 1_761_000_000_000i64;
        // 3 segments x 400 rows, ALL on the same millisecond: only `_id` orders them.
        let segs = build_wide_ocsf_segments_with_step(3, 400, 100, base_ms, 0);
        let total = 1_200usize;
        let rbac = RbacScope::unrestricted();
        let scope = ScopeSet::unrestricted();
        let page = |offset: usize, limit: usize| -> Vec<String> {
            let res = execute_duckdb_deep_page_raw(
                &FilterExpr::True,
                &segs,
                &rbac,
                &scope,
                DuckDbConfig::default(),
                base_ms + 100_000,
                None,
                None,
                None,
                offset,
                limit,
                None,
                SearchLane::Interactive,
                None,
            )
            .unwrap();
            res.rows
                .iter()
                .map(|r| {
                    r.get("id")
                        .or_else(|| r.get("_id"))
                        .and_then(Value::as_str)
                        .unwrap_or_else(|| panic!("row without id: {r:.200}"))
                        .to_string()
                })
                .collect()
        };
        let mut all: Vec<String> = Vec::new();
        for offset in (0..total).step_by(50) {
            let ids = page(offset, 50);
            assert_eq!(ids.len(), 50, "page at offset {offset}");
            // Re-running the same page returns the same rows in the same order.
            assert_eq!(ids, page(offset, 50), "page at offset {offset} is not stable");
            all.extend(ids);
        }
        let unique: HashSet<&String> = all.iter().collect();
        assert_eq!(unique.len(), total, "adjacent pages duplicated or skipped rows");
        assert!(
            all.windows(2).all(|w| w[0] > w[1]),
            "equal-ms rows must be ordered by `_id` DESC across pages"
        );
        // Past the end: an empty page, not an error.
        assert!(page(total, 50).is_empty());
    }

    #[test]
    fn deep_offset_gate_only_routes_plain_raw_listings() {
        use crate::nano_ocsf::backend::deep_offset_raw_page;
        assert_eq!(deep_offset_raw_page(Some(1_500_000), Some(50), 10_000, false, false, false, &[]), Some((1_500_000, 50)));
        assert_eq!(deep_offset_raw_page(Some(0), Some(50), 10_000, false, false, false, &[]), None);
        assert_eq!(deep_offset_raw_page(Some(100), Some(50), 10_000, false, false, false, &[]), None);
        assert_eq!(deep_offset_raw_page(Some(20_000), Some(50), 10_000, true, false, false, &[]), None);
        assert_eq!(deep_offset_raw_page(Some(20_000), Some(50), 10_000, false, true, false, &[]), None);
        assert_eq!(
            deep_offset_raw_page(Some(20_000), Some(50), 10_000, false, false, false, &[nano_spool::query::PipeStage::Head(5)]),
            None
        );
    }

    #[test]
    fn nan_6092_two_pass_late_materialization_parity_and_10x_byte_reduction() {
        use super::super::adapter::compile_core_query;

        let base_ms = 1_766_000_000_000i64;
        // 3 segments × 96 rows with stripe_rows=32 -> 9 stripes, 45+ wide columns!
        let segs = build_wide_ocsf_segments(3, 96, 32, base_ms);
        assert!(
            segs[0].scalar_columns().len() >= 40,
            "expected >= 40 wide scalar columns, got {}",
            segs[0].scalar_columns().len()
        );
        let rbac = RbacScope::unrestricted();
        let scope = ScopeSet::unrestricted();
        let now_ms = base_ms + 1_000_000;

        fn extract_parsed_commands(q: &nanosiem_core::query::Query) -> Vec<Command> {
            match q {
                nanosiem_core::query::Query::Search(_) => Vec::new(),
                nanosiem_core::query::Query::Piped { source, command } => {
                    let mut cmds = extract_parsed_commands(source);
                    cmds.push(command.clone());
                    cmds
                }
            }
        }

        let run_pair = |npl: &str, limit: usize, is_raw: bool| {
            let parsed = nanosiem_core::query::parse_query(npl).unwrap();
            let comp = compile_core_query(npl, None, now_ms).unwrap();
            let stages: Vec<Command> = if !comp.duckdb_stages.is_empty() {
                comp.duckdb_stages.clone()
            } else {
                extract_parsed_commands(&parsed)
            };
            assert!(!stages.is_empty(), "expected stages for `{npl}`");
            let auto_res = execute_duckdb_pushdown_inner(
                &comp.plan.scan_filter,
                &stages,
                &segs,
                &[],
                None,
                None,
                &rbac,
                &scope,
                DuckDbConfig::default(),
                now_ms,
                None,
                None,
                comp.class_uid_hint,
                is_raw,
                false,
                limit,
                None,
                SearchLane::Interactive,
                None,
                LateMatMode::Auto,
            )
            .unwrap();
            let wide_res = execute_duckdb_pushdown_inner(
                &comp.plan.scan_filter,
                &stages,
                &segs,
                &[],
                None,
                None,
                &rbac,
                &scope,
                DuckDbConfig::default(),
                now_ms,
                None,
                None,
                comp.class_uid_hint,
                is_raw,
                false,
                limit,
                None,
                SearchLane::Interactive,
                None,
                LateMatMode::ForceWide,
            )
            .unwrap();
            (auto_res, wide_res)
        };

        // 1. Exact 645th query: windowed `eventstats` + `eval` + `where` on wide SELECT *!
        let q645 = r#"* | eventstats avg(traffic.bytes) as avg_bytes by source_type | eval deviation = traffic.bytes - avg_bytes | where deviation > avg_bytes * 2"#;
        let (auto_645, wide_645) = run_pair(q645, 50, true);
        assert!(auto_645.late_materialized, "q645 must activate Two-Pass late materialization");
        assert!(!wide_645.late_materialized);
        assert!(
            auto_645.duckdb_input_cols <= 6,
            "Pass 1 must project ONLY narrow columns (got {})",
            auto_645.duckdb_input_cols
        );
        assert!(
            wide_645.duckdb_input_cols >= 40,
            "wide baseline expected >= 40 cols (got {})",
            wide_645.duckdb_input_cols
        );
        assert!(
            wide_645.duckdb_streamed_bytes >= auto_645.duckdb_streamed_bytes.saturating_mul(10),
            "Two-Pass must drop DuckDB Arrow bytes by >10x (auto={} B vs wide={} B)",
            auto_645.duckdb_streamed_bytes,
            wide_645.duckdb_streamed_bytes
        );
        assert!(
            auto_645.generated_sql.contains("OVER (PARTITION BY \"source_type\")")
                && !auto_645.generated_sql.contains("\"_stream_src\" AS MATERIALIZED"),
            "q645 Pass 1 must preserve single-pass windowed eventstats SQL: {}",
            auto_645.generated_sql
        );
        assert!(!auto_645.rows.is_empty(), "q645 must match outlier rows");
        assert_eq!(auto_645.columns, wide_645.columns, "q645 columns must match wide pushdown");
        assert_eq!(auto_645.truncated, wide_645.truncated);
        assert_eq!(
            auto_645.rows, wide_645.rows,
            "q645 Two-Pass rows must be byte-for-byte identical to wide pushdown"
        );
        assert!(
            auto_645.rows[0].get(ROW_ADDR_COL).is_none(),
            "synthetic _row_addr must never leak onto output rows"
        );
        assert!(
            auto_645.rows[0]["extra.attr_00"].as_str().is_some(),
            "Pass 2 must hydrate non-referenced wide OCSF columns"
        );
        assert!(
            auto_645.rows[0]["avg_bytes"].as_f64().is_some()
                && auto_645.rows[0]["deviation"].as_f64().is_some(),
            "Pass 2 must overlay Pass 1 derived columns"
        );

        // 2. `sort` + `head`: exact ordering, truncation, and full wide fields!
        let q_sort = r#"* | sort -traffic.bytes, -event_time_ms | head 12"#;
        let (auto_sort, wide_sort) = run_pair(q_sort, 50, true);
        assert!(auto_sort.late_materialized);
        assert!(auto_sort.duckdb_input_cols <= 4);
        assert_eq!(auto_sort.rows.len(), 12);
        assert_eq!(auto_sort.columns, wide_sort.columns);
        assert_eq!(auto_sort.rows, wide_sort.rows);

        // 3. `dedup`: exact parity on winning row per unique key!
        // Note `dedup src_endpoint.ip` with default `keep_first=false` orders by `event_time_ms DESC`
        // so the winning row per IP is uniquely deterministic across both paths!
        let q_dedup = r#"* | dedup src_endpoint.ip | sort src_endpoint.ip"#;
        let (auto_dedup, wide_dedup) = run_pair(q_dedup, 50, true);
        assert!(auto_dedup.late_materialized);
        assert!(auto_dedup.duckdb_input_cols <= 4);
        assert_eq!(auto_dedup.rows.len(), 6);
        assert_eq!(auto_dedup.columns, wide_dedup.columns);
        assert_eq!(auto_dedup.rows, wide_dedup.rows);

        // 4. Combined `bin` + `eval` overwrite + `rename` + `fields -` + `where` + `tail`!
        let q_combo = r#"* | bin span=1m as minute_bucket | eval raw_data = "redacted", kbytes = round(traffic.bytes / 1000, 2) | rename device.hostname as host_alias | fields - message | where traffic.bytes >= 100 | tail 8"#;
        let (auto_combo, wide_combo) = run_pair(q_combo, 50, true);
        assert!(auto_combo.late_materialized);
        assert_eq!(auto_combo.rows.len(), 8);
        assert_eq!(auto_combo.columns, wide_combo.columns);
        assert_eq!(auto_combo.rows, wide_combo.rows);
        assert_eq!(auto_combo.rows[0]["raw_data"], json!("redacted"));
        assert!(auto_combo.rows[0].get("message").is_none());
        assert!(auto_combo.rows[0].get("device.hostname").is_none());
        assert!(auto_combo.rows[0].get("host_alias").is_some());

        // 5. Guardrails: aggregations (`stats`) and narrow `table` stay on single-pass fast path!
        let (stats_auto, _) = run_pair(r#"* | stats count() as cnt by source_type"#, 50, false);
        assert!(!stats_auto.late_materialized, "stats must stay on single-pass fast path");
        let (tbl_auto, _) = run_pair(r#"* | table src_endpoint.ip, traffic.bytes | head 5"#, 50, true);
        assert!(!tbl_auto.late_materialized, "narrow table projection must stay on single-pass fast path");
    }

    #[test]
    fn nan_6092_parallel_hot_stripe_producer_telemetry_topk_prune_cancel_and_pool() {
        use super::super::adapter::compile_core_query;

        let base_ms = 1_767_000_000_000i64;
        // 4 segments × 256 rows, stripe_rows=64 -> 16 stripes total (1,024 rows).
        let segs = build_wide_ocsf_segments(4, 256, 64, base_ms);
        let total_stripes: u64 = segs.iter().map(|s| s.stripe_count() as u64).sum();
        assert_eq!(total_stripes, 16, "expected 16 hot stripes across 4 segments");
        let rbac = RbacScope::unrestricted();
        let scope = ScopeSet::unrestricted();
        let now_ms = base_ms + 2_000_000;

        fn extract_cmds(q: &nanosiem_core::query::Query) -> Vec<Command> {
            match q {
                nanosiem_core::query::Query::Search(_) => Vec::new(),
                nanosiem_core::query::Query::Piped { source, command } => {
                    let mut cmds = extract_cmds(source);
                    cmds.push(command.clone());
                    cmds
                }
            }
        }

        // 1. Parallel hot stripe producer records exact per-stripe `QueryTelemetry` across all 16 stripes
        //    and reuses pooled DuckDB connections cleanly on `Interactive` lane.
        let q_stats = r#"* | stats count() as cnt, sum(traffic.bytes) as tot by source_type | sort source_type"#;
        let comp = compile_core_query(q_stats, None, now_ms).unwrap();
        let stats_stages = if !comp.duckdb_stages.is_empty() {
            comp.duckdb_stages.clone()
        } else {
            extract_cmds(&nanosiem_core::query::parse_query(q_stats).unwrap())
        };
        let tel = Arc::new(QueryTelemetry::new(1_767_000_000_123));
        let pool_before = SearchLane::Interactive.duckdb_pool().stats();
        let res1 = execute_duckdb_pushdown_with_telemetry(
            &comp.plan.scan_filter,
            &stats_stages,
            &segs,
            &[],
            None,
            None,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            comp.class_uid_hint,
            false,
            false,
            100,
            None,
            SearchLane::Interactive,
            Some(Arc::clone(&tel)),
        )
        .unwrap();
        let snap = tel.snapshot();
        assert_eq!(snap.started_at_ms, 1_767_000_000_123);
        assert_eq!(snap.stripes_total, 16);
        assert_eq!(snap.stripes_done, 16);
        assert_eq!(snap.rows_scanned, 1024);
        assert!(snap.decompressed_bytes > 0);
        assert_eq!(res1.rows_scanned, 1024);
        assert_eq!(res1.rows.len(), 2);
        let total_cnt: i64 = res1
            .rows
            .iter()
            .filter_map(|r| r["cnt"].as_i64())
            .sum();
        assert_eq!(total_cnt, 1024);

        // Second identical execution on Interactive lane should hit the pooled DuckDB connection!
        let res2 = execute_duckdb_pushdown_with_telemetry(
            &comp.plan.scan_filter,
            &stats_stages,
            &segs,
            &[],
            None,
            None,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            comp.class_uid_hint,
            false,
            false,
            100,
            None,
            SearchLane::Interactive,
            None,
        )
        .unwrap();
        assert_eq!(res2.rows, res1.rows);
        let pool_after = SearchLane::Interactive.duckdb_pool().stats();
        assert!(
            pool_after.hits > pool_before.hits,
            "second query must reuse pooled Interactive DuckDB conn: before={pool_before:?} after={pool_after:?}"
        );

        // 2. Newest-first Top-K temporal segment/stripe pruning stays lossless under parallel waves
        //    AND skips older stripes!
        let q_topk = r#"* | eval doubled = traffic.bytes * 2"#;
        let comp_topk = compile_core_query(q_topk, None, now_ms).unwrap();
        let topk_stages = if !comp_topk.duckdb_stages.is_empty() {
            comp_topk.duckdb_stages.clone()
        } else {
            extract_cmds(&nanosiem_core::query::parse_query(q_topk).unwrap())
        };
        let tel_topk = Arc::new(QueryTelemetry::now());
        let topk_res = execute_duckdb_pushdown_with_telemetry(
            &comp_topk.plan.scan_filter,
            &topk_stages,
            &segs,
            &[],
            None,
            None,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            comp_topk.class_uid_hint,
            true,
            false,
            5,
            None,
            SearchLane::Interactive,
            Some(Arc::clone(&tel_topk)),
        )
        .unwrap();
        assert!(topk_res.late_materialized);
        assert_eq!(topk_res.rows.len(), 5);
        assert!(topk_res.truncated);
        // Newest row must be global_i == 1023 (`base_ms + 1_023_000`).
        assert_eq!(
            topk_res.rows[0]["timestamp"],
            json!(format_epoch_ms_rfc3339(base_ms + 1_023_000))
        );
        assert_eq!(
            topk_res.rows[4]["timestamp"],
            json!(format_epoch_ms_rfc3339(base_ms + 1_019_000))
        );
        let topk_snap = tel_topk.snapshot();
        assert!(
            topk_snap.stripes_done < topk_snap.stripes_total,
            "newest-first Top-K pruning must skip older stripes: done={} total={}",
            topk_snap.stripes_done,
            topk_snap.stripes_total
        );

        // 3. Cooperative `cancel_token` stops promptly with 0 stripes decoded!
        let cancel_tok = AgentLaneCancelToken::new();
        cancel_tok.cancel();
        let tel_cancel = Arc::new(QueryTelemetry::now());
        let cancel_err = execute_duckdb_pushdown_with_telemetry(
            &comp.plan.scan_filter,
            &stats_stages,
            &segs,
            &[],
            None,
            None,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            comp.class_uid_hint,
            false,
            false,
            100,
            Some(&cancel_tok),
            SearchLane::Interactive,
            Some(Arc::clone(&tel_cancel)),
        )
        .unwrap_err();
        assert!(
            cancel_err.to_lowercase().contains("cancelled"),
            "expected cancellation error, got `{cancel_err}`"
        );
        assert_eq!(
            tel_cancel.snapshot().stripes_done,
            0,
            "cancelled query must stop immediately without decoding stripes"
        );

        // 4. Late cancellation of a previously completed query's token MUST NOT poison or
        //    interrupt a subsequent query reusing the same pooled DuckDB connection!
        let old_tok = AgentLaneCancelToken::new();
        let ok_first = execute_duckdb_pushdown_with_telemetry(
            &comp.plan.scan_filter,
            &stats_stages,
            &segs,
            &[],
            None,
            None,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            comp.class_uid_hint,
            false,
            false,
            100,
            Some(&old_tok),
            SearchLane::Interactive,
            None,
        )
        .unwrap();
        assert_eq!(ok_first.rows, res1.rows);
        // Fire cancellation AFTER `ok_first` already returned its connection to the pool!
        old_tok.cancel();
        let ok_second = execute_duckdb_pushdown_with_telemetry(
            &comp.plan.scan_filter,
            &stats_stages,
            &segs,
            &[],
            None,
            None,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            comp.class_uid_hint,
            false,
            false,
            100,
            None,
            SearchLane::Interactive,
            None,
        )
        .unwrap();
        assert_eq!(ok_second.rows, res1.rows);
    }

    #[test]
    fn nan_6099_can_topk_time_prune_requires_unmodified_projected_time_column() {
        let parse_stages = |q: &str| -> Vec<Command> {
            let parsed = nanosiem_core::query::parse_query(q)
                .unwrap_or_else(|e| panic!("failed parsing `{q}`: {e}"));
            let mut cmds = Vec::new();
            let mut cur = &parsed;
            while let nanosiem_core::query::Query::Piped { source, command } = cur {
                cmds.push(command.clone());
                cur = source;
            }
            cmds.reverse();
            assert!(
                !cmds.is_empty(),
                "test query `{q}` must produce non-empty pipeline stages"
            );
            cmds
        };

        // Allowed: `event_time_ms` stays projected and unmodified!
        for ok_q in [
            r#"* | eval tag="ok""#,
            r#"* | table timestamp, device.hostname"#,
            r#"* | table event_time_ms, device.hostname"#,
            r#"* | table *"#,
            r#"* | fields timestamp, device.hostname"#,
            r#"* | fields - device.ip"#,
            r#"* | rename device.hostname AS host"#,
            r#"* | bin span=1h as time_bucket"#,
        ] {
            let stages = parse_stages(ok_q);
            assert!(
                stages_allow_topk_time_prune(&stages, None, &[]),
                "expected topk time prune ALLOWED for `{ok_q}` (stages={stages:?})"
            );
        }

        // Rejected: dropping, renaming, or mutating `event_time_ms` / `timestamp`, or unordered `head`!
        for bad_q in [
            r#"* | table device.hostname"#,
            r#"* | table timestamp AS ts, device.hostname"#,
            r#"* | fields device.hostname"#,
            r#"* | fields *"#,
            r#"* | fields - timestamp"#,
            r#"* | fields - event_time_ms"#,
            r#"* | rename timestamp AS ts"#,
            r#"* | rename timestamp AS timestamp"#,
            r#"* | rename event_time_ms AS ts"#,
            r#"* | rename device.hostname AS event_time_ms"#,
            r#"* | eval event_time_ms=0"#,
            r#"* | eval timestamp="2026-01-01T00:00:00Z""#,
            r#"* | bin span=1h as event_time_ms"#,
            r#"* | where device.hostname="a""#,
            r#"* | sort device.hostname"#,
            r#"* | head 50"#,
        ] {
            let stages = parse_stages(bad_q);
            assert!(
                !stages_allow_topk_time_prune(&stages, None, &[]),
                "expected topk time prune REJECTED for `{bad_q}` (stages={stages:?})"
            );
        }
        // Physical `"timestamp"` column shadowing envelope `event_time_ms` MUST reject alias-based
        // sort/table/fields while still allowing explicit `event_time_ms`!
        let shadowed = vec!["event_time_ms".to_string(), "timestamp".to_string()];
        assert!(!stages_allow_topk_time_prune(
            &parse_stages(r#"* | sort -timestamp | head 10"#),
            None,
            &shadowed
        ));
        assert!(!stages_allow_topk_time_prune(
            &parse_stages(r#"* | table timestamp, device.hostname"#),
            None,
            &shadowed
        ));
        assert!(!stages_allow_topk_time_prune(
            &parse_stages(r#"* | fields timestamp, device.hostname"#),
            None,
            &shadowed
        ));
        assert!(stages_allow_topk_time_prune(
            &parse_stages(r#"* | sort -event_time_ms | head 10"#),
            None,
            &shadowed
        ));
        // Synthetic multi-field `Table { ["*", "device.hostname"] }` also drops `event_time_ms` in DuckDB SQL.
        assert!(!stages_allow_topk_time_prune(
            &[Command::Table {
                fields: vec![
                    nanosiem_core::query::TableField {
                        name: "*".to_string(),
                        alias: None,
                    },
                    nanosiem_core::query::TableField {
                        name: "device.hostname".to_string(),
                        alias: None,
                    },
                ],
            }],
            None,
            &[],
        ));
    }

    #[test]
    fn nan_6099_select_all_dremel_arrays_and_unmapped_tail_hydration() {
        use crate::nano_ocsf::adapter::compile_core_query_with_dataset;
        use nano_spool::types::mint_uuidv8;

        let base_ms = 1_750_000_000_000i64;
        // Build 32 wide scalar columns + Dremel array (`observables`) + rare `unmapped.*` fields
        // (present on only 1/120 rows so they remain unshredded in `unmapped_tail`, < 1% ratio!).
        let mut records = Vec::with_capacity(120);
        for i in 0..120usize {
            let ts = base_ms + (i as i64) * 1_000;
            let mut payload = Map::new();
            payload.insert("class_uid".to_string(), json!(1007));
            payload.insert(
                "device".to_string(),
                json!({ "hostname": format!("wide-host-{i}") }),
            );
            for c in 0..30usize {
                payload.insert(format!("extra_col_{c:02}"), json!(format!("val_{i}_{c}")));
            }
            payload.insert(
                "observables".to_string(),
                json!([{ "name": "user", "value": format!("user-{i}"), "type": "User Name" }]),
            );
            if i == 119 {
                // Sparse <1% unmapped fields stay inside `unmapped_tail` JSON blob!
                payload.insert(
                    "unmapped".to_string(),
                    json!({
                        "vendor_tag": "tail_value_119",
                        "secret": "drop_me_119",
                        "nested": { "flag": "deep_ok" }
                    }),
                );
            }
            records.push(OcsfRecord {
                id: mint_uuidv8(ts, 1007, 1, (i + 1) as u64),
                event_time_ms: ts,
                ingest_time_ms: ts + 5,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "edr_process".to_string(),
                payload: Value::Object(payload),
                wire_bytes: 512,
                matched_rule_ids: Vec::new(),
            });
        }

        let (seg_bytes, _) = SegmentWriter::write_to_vec(
            records,
            WriterConfig {
                segment_id: "seg_array_tail".into(),
                ..WriterConfig::default()
            },
        )
        .unwrap();
        let reader = Arc::new(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(seg_bytes))).unwrap(),
        );
        assert!(
            reader.array_paths().iter().any(|p| p == "observables"),
            "segment must store observables as Dremel array"
        );
        assert!(
            reader.scalar_columns().iter().any(|c| c == UNMAPPED_TAIL_COLUMN),
            "sparse <1% unmapped keys must reside in unmapped_tail"
        );

        let segs = vec![reader];
        let rbac = RbacScope::unrestricted();
        let scope = ScopeSet::unrestricted();
        let now_ms = base_ms + 200_000;

        // 1. Two-Pass Late Materialization (`hydrate_winning_rows_from_segments`):
        //    `eval unmapped.vendor_tag="overridden" | fields - unmapped.secret`
        fn extract_cmds(q: &nanosiem_core::query::Query) -> Vec<nanosiem_core::query::Command> {
            match q {
                nanosiem_core::query::Query::Search(_) => Vec::new(),
                nanosiem_core::query::Query::Piped { source, command } => {
                    let mut cmds = extract_cmds(source);
                    cmds.push(command.clone());
                    cmds
                }
            }
        }
        let q = r#"class_uid=1007 | eval unmapped.vendor_tag="overridden" | fields - unmapped.secret"#;
        let comp = compile_core_query_with_dataset(q, None, None, now_ms).unwrap();
        let cmds = extract_cmds(&nanosiem_core::query::parse_query(q).unwrap());
        assert!(!cmds.is_empty());

        let two_pass = execute_duckdb_pushdown_inner(
            &comp.plan.scan_filter,
            &cmds,
            &segs,
            &[],
            None,
            None,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            comp.class_uid_hint,
            true,
            false,
            5,
            None,
            SearchLane::Interactive,
            None,
            LateMatMode::Auto,
        )
        .unwrap();
        assert!(
            two_pass.late_materialized,
            "wide 30+ col pipeline must execute via Two-Pass hydrate_winning_rows_from_segments"
        );
        assert_eq!(two_pass.rows.len(), 5);
        let row0_tp = &two_pass.rows[0]; // newest row (i = 119)
        assert_eq!(row0_tp["device.hostname"], json!("wide-host-119"));
        assert!(
            row0_tp.get("unmapped_tail").is_none(),
            "internal unmapped_tail column must never leak to UI rows"
        );
        assert_eq!(
            row0_tp["observables"],
            json!([{ "name": "user", "value": "user-119", "type": "User Name" }]),
            "Two-Pass select_all_fields must hydrate Dremel array_paths"
        );
        assert_eq!(
            row0_tp["unmapped.nested.flag"],
            json!("deep_ok"),
            "Two-Pass must unpack unmapped_tail nested keys"
        );
        assert_eq!(
            row0_tp["unmapped.vendor_tag"],
            json!("overridden"),
            "Two-Pass Pass-1 overlay must take precedence over unmapped_tail"
        );
        assert!(
            row0_tp.get("unmapped.secret").is_none(),
            "Two-Pass must respect dropped_orig_cols for unmapped_tail keys"
        );

        // 2. Single-Pass (`arrow_batches_to_json_rows_with_array_leaves`):
        let single_pass = execute_duckdb_pushdown_inner(
            &comp.plan.scan_filter,
            &cmds,
            &segs,
            &[],
            None,
            None,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            comp.class_uid_hint,
            true,
            false,
            5,
            None,
            SearchLane::Interactive,
            None,
            LateMatMode::ForceWide,
        )
        .unwrap();
        assert!(!single_pass.late_materialized);
        assert_eq!(single_pass.rows.len(), 5);
        let row0_sp = &single_pass.rows[0];
        assert_eq!(row0_sp["device.hostname"], json!("wide-host-119"));
        assert!(row0_sp.get("unmapped_tail").is_none());
        assert_eq!(
            row0_sp["observables"],
            json!([{ "name": "user", "value": "user-119", "type": "User Name" }]),
            "Single-Pass select_all_fields must preserve Dremel array_paths"
        );
        assert_eq!(
            row0_sp["unmapped.nested.flag"],
            json!("deep_ok"),
            "Single-Pass must unpack unmapped_tail nested keys"
        );
        assert_eq!(
            row0_sp["unmapped.vendor_tag"],
            json!("overridden"),
            "Single-Pass eval overlay must take precedence over unmapped_tail"
        );
        assert!(
            row0_sp.get("unmapped.secret").is_none(),
            "Single-Pass must respect dropped fields for unmapped_tail keys"
        );
    }

    #[test]
    fn a3_10_sample_tail_reverse_and_case_insensitive_regex_parity() {
        use super::super::adapter::compile_core_query;

        let base_ms = 1_767_600_000_000i64;
        let mut records = Vec::new();
        for i in 1..=10usize {
            let mut payload = serde_json::json!({
                "class_uid": 4001,
                "category_uid": 4,
                "device": { "hostname": format!("srv-{i:02}") },
                "process": { "name": if i % 2 == 0 { "PowerShell.EXE" } else { "svchost.exe" } },
                "traffic": { "bytes": (i as i64) * 100 },
            });
            payload["metadata"] = serde_json::json!({ "uid": format!("a310-{i:02}") });
            records.push(nano_spool::types::OcsfRecord {
                id: nano_spool::types::mint_uuidv8(base_ms + (i as i64) * 1_000, 4001, 1, i as u64),
                event_time_ms: base_ms + (i as i64) * 1_000,
                ingest_time_ms: base_ms + (i as i64) * 1_000,
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_9,
                source_type_id: 1,
                source_type: "netflow".to_string(),
                payload,
                wire_bytes: 120,
                matched_rule_ids: Vec::new(),
            });
        }
        let (seg_bytes, _) = nano_spool::storage::SegmentWriter::write_to_vec(
            records,
            nano_spool::storage::WriterConfig {
                segment_id: "a310".into(),
                tenant_id: "default".into(),
                stripe_rows: 5,
                ..nano_spool::storage::WriterConfig::default()
            },
        )
        .unwrap();
        let segs = vec![Arc::new(
            SegmentReader::open_header(Arc::new(nano_spool::storage::MemoryByteReader::new(
                seg_bytes,
            )))
            .unwrap(),
        )];
        let rbac = RbacScope::unrestricted();
        let scope = ScopeSet::unrestricted();
        let now_ms = base_ms + 60_000;

        fn extract_cmds(q: &nanosiem_core::query::Query) -> Vec<Command> {
            match q {
                nanosiem_core::query::Query::Search(_) => Vec::new(),
                nanosiem_core::query::Query::Piped { source, command } => {
                    let mut cmds = extract_cmds(source);
                    cmds.push(command.clone());
                    cmds
                }
            }
        }

        let run_q = |q: &str| {
            let comp = compile_core_query(q, None, now_ms).unwrap();
            let stages = if !comp.duckdb_stages.is_empty() {
                comp.duckdb_stages.clone()
            } else {
                extract_cmds(&nanosiem_core::query::parse_query(q).unwrap())
            };
            assert!(
                !stages.is_empty() && stages.iter().all(command_pushable_to_duckdb),
                "expected all stages of `{q}` to be DuckDB-pushable, got: {stages:?}"
            );
            execute_duckdb_pushdown_with_telemetry(
                &comp.plan.scan_filter,
                &stages,
                &segs,
                &[],
                None,
                None,
                &rbac,
                &scope,
                DuckDbConfig::default(),
                now_ms,
                None,
                None,
                comp.class_uid_hint,
                true,
                false,
                100,
                None,
                SearchLane::Interactive,
                None,
            )
            .unwrap()
        };

        // 1. `sample 3` compiles to `USING SAMPLE 3 ROWS` and returns 3 rows.
        let r_sample = run_q(r#"* | eval x = 1 | sample 3"#);
        assert!(
            r_sample.generated_sql.contains("USING SAMPLE 3 ROWS"),
            "expected USING SAMPLE 3 ROWS in SQL, got: {}",
            r_sample.generated_sql
        );
        assert_eq!(r_sample.rows.len(), 3);

        // 2. `sort +traffic.bytes | table device.hostname, traffic.bytes | tail 3` preserves prior
        //    sort order even when `event_time_ms` was dropped by `table`!
        let r_tail = run_q(r#"* | sort traffic.bytes | table device.hostname, traffic.bytes | tail 3"#);
        let tail_bytes: Vec<i64> = r_tail
            .rows
            .iter()
            .map(|r| r["traffic.bytes"].as_i64().unwrap())
            .collect();
        assert_eq!(tail_bytes, vec![1000, 900, 800]);

        // 3. `sort +traffic.bytes | table device.hostname, traffic.bytes | reverse` reverses exact
        //    sorted order without `event_time_ms`!
        let r_rev = run_q(r#"* | sort traffic.bytes | table device.hostname, traffic.bytes | reverse"#);
        let rev_bytes: Vec<i64> = r_rev
            .rows
            .iter()
            .map(|r| r["traffic.bytes"].as_i64().unwrap())
            .collect();
        assert_eq!(rev_bytes, vec![1000, 900, 800, 700, 600, 500, 400, 300, 200, 100]);

        // 4. Regex `/powershell/` is case-insensitive by default (matching `condition.rs` & `pipes.rs`),
        //    while `/(?-i)powershell/` respects explicit case sensitivity!
        let r_re_ci = run_q(r#"* | eval p = process.name | where p = /powershell/"#);
        assert_eq!(
            r_re_ci.rows.len(),
            5,
            "default /powershell/ regex must match PowerShell.EXE case-insensitively"
        );
        let r_re_cs = run_q(r#"* | eval p = process.name | where p = /(?-i)powershell/"#);
        assert_eq!(
            r_re_cs.rows.len(),
            0,
            "explicit /(?-i)powershell/ must remain case-sensitive"
        );
    }

    fn f008_state() -> SqlCompileState {
        SqlCompileState {
            now_ms: 0,
            start_ms: None,
            end_ms: None,
            class_uid_hint: None,
            cur_cols: vec!["a".into()],
            cur_types: HashMap::from([("a".to_string(), SqlValType::Str)]),
            array_leaf_cols: HashSet::new(),
            derived_fields: BTreeSet::new(),
            agg_alias_by_call: HashMap::new(),
            time_bucket_aliases: HashSet::new(),
            epoch_ms_cols: HashSet::new(),
            logical_to_duckdb: HashMap::new(),
            duckdb_to_logical: HashMap::new(),
        }
    }

    fn f008_nest(name: &str, depth: usize) -> EvalExpression {
        let mut e = EvalExpression::Field("a".into());
        for _ in 0..depth {
            e = EvalExpression::FunctionCall { name: name.into(), args: vec![e] };
        }
        e
    }

    #[test]
    fn f008_nested_duplicating_eval_functions_fail_fast_not_exponential() {
        let st = f008_state();
        for name in ["isnull", "isnotnull", "exists"] {
            let t = std::time::Instant::now();
            let err = eval_expr_to_duckdb_sql(&st, &f008_nest(name, 40)).unwrap_err();
            assert!(err.contains("bytes of DuckDB SQL"), "{err}");
            assert!(t.elapsed() < std::time::Duration::from_millis(500), "{:?}", t.elapsed());
        }
        // Through the whole pipeline compiler, as a parsed nPL `eval` reaches it (the nPL parser
        // admits 30 nested calls; that used to be ~2^30 bytes of SQL).
        let stages = vec![Command::Eval {
            assignments: vec![nanosiem_core::query::EvalAssignment {
                field: "x".into(),
                expression: f008_nest("isnull", 30),
            }],
        }];
        let t = std::time::Instant::now();
        let err = compile_duckdb_pipeline_with_opts(
            "base",
            &["a".to_string()],
            &HashMap::from([("a".to_string(), DataType::Utf8)]),
            &HashSet::new(),
            &stages,
            0,
            None,
            None,
            None,
            None,
            false,
        )
        .err()
        .expect("exponential eval SQL must be refused");
        assert!(err.contains("bytes of DuckDB SQL"), "{err}");
        assert!(t.elapsed() < std::time::Duration::from_millis(500), "{:?}", t.elapsed());
        // Shallow nesting still compiles and the depth counter was restored.
        assert!(eval_expr_to_duckdb_sql(&st, &f008_nest("isnull", 5)).is_ok());
        EVAL_SQL_DEPTH.with(|d| assert_eq!(d.get(), 0));
    }

    #[test]
    fn f008_eval_sql_depth_cap_is_a_clean_error() {
        let st = f008_state();
        let err = eval_expr_to_duckdb_sql(&st, &f008_nest("abs", MAX_EVAL_SQL_DEPTH + 10)).unwrap_err();
        assert!(err.contains("nested too deeply"), "{err}");
        EVAL_SQL_DEPTH.with(|d| assert_eq!(d.get(), 0));
        assert!(eval_expr_to_duckdb_sql(&st, &f008_nest("abs", 50)).is_ok());
    }

    #[test]
    fn carbon_482_split_duckdb_memory_limit_prevents_2x_overcommit() {
        assert_eq!(
            split_duckdb_memory_limit("512MB"),
            ("256MB".to_string(), "256MB".to_string())
        );
        assert_eq!(
            split_duckdb_memory_limit("1GB"),
            ("512MB".to_string(), "512MB".to_string())
        );
        // Tiny budget still yields safe non-zero floors and never exceeds budget unreasonably.
        let (outer, cold) = split_duckdb_memory_limit("128MB");
        let outer_mib = nano_spool::sizing::parse_human_memory_mib(&outer).unwrap();
        let cold_mib = nano_spool::sizing::parse_human_memory_mib(&cold).unwrap();
        assert!(outer_mib >= 64 && cold_mib >= 64);
        assert!(outer_mib + cold_mib <= 128, "outer={outer} cold={cold}");
    }

    #[test]
    fn carbon_480_heavy_lane_cold_parquet_uses_heavy_duckdb_pool() {
        assert!(
            std::ptr::eq(
                SearchLane::HeavyLongHaul.cold_parquet_pool(),
                nano_spool::query::gear2_duckdb::heavy_duckdb_pool(),
            ),
            "HeavyLongHaul must route cold Parquet streaming onto heavy_duckdb_pool()"
        );
        assert!(
            !std::ptr::eq(
                SearchLane::HeavyLongHaul.cold_parquet_pool(),
                nano_spool::query::gear2_duckdb::cold_parquet_duckdb_pool(),
            ),
            "HeavyLongHaul must not keep a separate 4th cold_parquet_duckdb_pool() warm"
        );
    }

    #[test]
    fn carbon_482_federated_pushdown_acquires_gate_unconditionally_under_contention() {
        use crate::nano_ocsf::adapter::compile_core_query;
        use nano_spool::query::gear2_duckdb::{export_records_to_parquet_bytes, global_duckdb_concurrency_gate};
        use nano_spool::storage::object_store::{ColdTierProvider, InMemoryObjectStore, ObjectStore};
        use sha2::{Digest, Sha256};

        let tmp_dir = std::env::temp_dir().join(format!(
            "c482_fed_gate_{}",
            uuid::Uuid::now_v7()
        ));
        let scratch = tmp_dir.join("scratch");
        let cache_dir = tmp_dir.join("cold_cache");
        std::fs::create_dir_all(&scratch).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();
        let base_ms: i64 = 1_760_100_000_000;
        let recs: Vec<nano_spool::types::OcsfRecord> = (0..4)
            .map(|i| nano_spool::types::OcsfRecord {
                id: nano_spool::types::mint_uuidv8(base_ms + i * 1000, 4001, 1, i as u64 + 1),
                event_time_ms: base_ms + i * 1000,
                ingest_time_ms: base_ms + i * 1000,
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_9,
                source_type_id: 1,
                source_type: "netflow".to_string(),
                payload: serde_json::json!({
                    "class_uid": 4001,
                    "device": { "hostname": format!("h{i}") },
                    "traffic": { "bytes": (i + 1) * 100 }
                }),
                wire_bytes: 120,
                matched_rule_ids: Vec::new(),
            })
            .collect();
        let test_tenant = format!("c482-gate-{}", uuid::Uuid::now_v7());
        let pq = export_records_to_parquet_bytes(
            &recs,
            &test_tenant,
            &["device.hostname".into(), "traffic.bytes".into()],
            &scratch,
        )
        .unwrap();
        let store = Arc::new(InMemoryObjectStore::new());
        let store_dyn: Arc<dyn ObjectStore> = store.clone();
        store.put("cold/gate.parquet", &pq).unwrap();
        let cold_ref = ColdSegmentRef {
            segment_id: "c-gate".into(),
            object_key: "cold/gate.parquet".into(),
            object_uri: "s3://bucket/cold/gate.parquet".into(),
            provider: ColdTierProvider::S3,
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_9,
            min_event_time_ms: base_ms,
            max_event_time_ms: base_ms + 3_000,
            row_count: 4,
            raw_wire_bytes: pq.len() as u64,
            bytes: pq.len() as u64,
            source_type_ids: vec![1],
            source_type_names: BTreeMap::from([(1, "netflow".into())]),
            source_type_counts: BTreeMap::from([(1, 4)]),
            tenant_ids: vec![test_tenant.clone()],
            sha256: Sha256::digest(&pq)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
            tiered_at_ms: base_ms + 5_000,
            trailer_sha256: None,
        };

        let now_ms = base_ms + 60_000;
        let q = "* | eval doubled = traffic.bytes * 2 | sort -doubled | table device.hostname, doubled";
        let comp = compile_core_query(q, None, now_ms).unwrap();
        fn extract_test_cmds(q: &nanosiem_core::query::Query) -> Vec<Command> {
            match q {
                nanosiem_core::query::Query::Search(_) => Vec::new(),
                nanosiem_core::query::Query::Piped { source, command } => {
                    let mut cmds = extract_test_cmds(source);
                    cmds.push(command.clone());
                    cmds
                }
            }
        }
        let stages = if !comp.duckdb_stages.is_empty() {
            comp.duckdb_stages.clone()
        } else {
            extract_test_cmds(&nanosiem_core::query::parse_query(q).unwrap())
        };
        assert!(!stages.is_empty(), "test must exercise real DuckDB pushdown stages");
        let mut rbac = RbacScope::unrestricted();
        rbac.tenant_id = Some(test_tenant.clone());
        let scope = ScopeSet::unrestricted();

        // 1. Hold 1 sibling tenant permit + all `per_tenant_cap()` permits for `test_tenant` so
        //    work-conserving fairness engages immediately and saturates `test_tenant`'s budget
        //    (without locking out unrelated parallel tests on >= 8-slot hosts), then cancel after
        //    80ms: federated cold+hot pushdown MUST wait on the gate and fail on cancellation
        //    rather than bypassing the gate ungated!
        let gate = global_duckdb_concurrency_gate();
        let tenant_cap = gate.per_tenant_cap().max(1);
        let mut held = Vec::with_capacity(tenant_cap + 1);
        if gate.max_concurrent() > 1 {
            held.push(
                gate.acquire_timeout_for(
                    Some("__federated_cancel_sibling_guard__"),
                    std::time::Duration::from_secs(10),
                    None,
                )
                .expect("acquire sibling guard gate permit"),
            );
        }
        for _ in 0..tenant_cap {
            held.push(
                gate.acquire_timeout_for(
                    Some(test_tenant.as_str()),
                    std::time::Duration::from_secs(10),
                    None,
                )
                .expect("acquire test-tenant gate permit"),
            );
        }

        let cancel = Arc::new(AgentLaneCancelToken::new());
        let cancel_bg = Arc::clone(&cancel);
        let killer = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(80));
            cancel_bg.cancel();
        });
        let blocked = execute_duckdb_pushdown_with_telemetry(
            &comp.plan.scan_filter,
            &stages,
            &[],
            std::slice::from_ref(&cold_ref),
            Some(&store_dyn),
            Some(cache_dir.as_path()),
            &rbac,
            &scope,
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            comp.class_uid_hint,
            false,
            false,
            100,
            Some(cancel.as_ref()),
            SearchLane::Interactive,
            None,
        );
        killer.join().unwrap();
        drop(held);
        assert!(
            blocked.is_err(),
            "federated pushdown MUST block/cancel on full DuckDbConcurrencyGate instead of bypassing ungated"
        );

        // 2. Once permits are free, the exact same federated cold Arrow-only pushdown succeeds!
        let ok = execute_duckdb_pushdown_with_telemetry(
            &comp.plan.scan_filter,
            &stages,
            &[],
            std::slice::from_ref(&cold_ref),
            Some(&store_dyn),
            Some(cache_dir.as_path()),
            &rbac,
            &scope,
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            comp.class_uid_hint,
            false,
            false,
            100,
            None,
            SearchLane::Interactive,
            None,
        )
        .unwrap();
        assert_eq!(ok.rows.len(), 4);
        assert_eq!(ok.rows[0]["doubled"].as_f64(), Some(800.0));
        assert!(!ok.truncated);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn lazy_stream_materialization_upgrades_head_cte_before_non_windowable_eventstats() {
        let parsed = nanosiem_core::query::parse_query(
            "* | head 250 | eventstats dc(src_endpoint.ip) as uniq_src | head 10",
        )
        .unwrap();
        let mut stages = Vec::new();
        let mut cur = &parsed;
        while let nanosiem_core::Query::Piped { source, command } = cur {
            stages.push(command.clone());
            cur = source;
        }
        stages.reverse();

        let cols = vec!["event_time_ms".to_string(), "src_endpoint.ip".to_string()];
        let mut types = HashMap::new();
        types.insert("event_time_ms".to_string(), DataType::Int64);
        types.insert("src_endpoint.ip".to_string(), DataType::Utf8);
        let compiled = compile_duckdb_pipeline_paged(
            "ocsf_stream_arrow(7)",
            &cols,
            &types,
            &HashSet::new(),
            &stages,
            1_700_000_000_000,
            None,
            None,
            None,
            None,
            false,
            0,
        )
        .unwrap();
        assert!(
            !compiled.sql.contains("\"_stream_src\" AS MATERIALIZED"),
            "head-before-eventstats must NOT eagerly materialize _stream_src: {}",
            compiled.sql
        );
        assert!(
            compiled
                .sql
                .contains("\"_p0\" AS MATERIALIZED (SELECT * FROM ocsf_stream_arrow(7) LIMIT 250)"),
            "expected _p0 LIMIT 250 CTE to be lazily materialized: {}",
            compiled.sql
        );
    }

    #[test]
    fn multiclass_two_pass_deep_page_allows_wide_union_when_each_segment_is_narrow() {
        let now_ms = 1_770_000_000_000i64;
        // 10 distinct OCSF classes x 60 distinct fields each = 600+ unioned columns (> 512),
        // while every individual segment stays well under MAX_CROSS_TENANT_SELECT_ALL_COLS (<= 70).
        let class_uids = [1001u32, 1005, 1007, 3001, 3002, 3003, 4001, 4002, 4003, 6003];
        let rows_per_seg = 2usize;
        let total_rows = class_uids.len() * rows_per_seg;
        let mut segs: Vec<Arc<SegmentReader>> = Vec::with_capacity(class_uids.len());
        let mut union_cols: BTreeSet<String> = BTreeSet::new();

        for (seg_idx, &class_uid) in class_uids.iter().enumerate() {
            let mut recs = Vec::with_capacity(rows_per_seg);
            for local_i in 0..rows_per_seg {
                let global_idx = seg_idx * rows_per_seg + local_i;
                let mut payload = serde_json::Map::new();
                payload.insert("class_uid".into(), json!(class_uid));
                payload.insert(
                    format!("c{seg_idx}_f0"),
                    json!(format!("row-{global_idx}")),
                );
                for k in 1..60usize {
                    payload.insert(format!("c{seg_idx}_f{k}"), json!(k + global_idx));
                }
                recs.push(make_record(
                    (global_idx + 1) as u8,
                    now_ms - 1_000 * ((total_rows - global_idx) as i64),
                    class_uid,
                    (seg_idx + 1) as u16,
                    &format!("src_class_{class_uid}"),
                    Value::Object(payload),
                ));
            }
            let cfg = WriterConfig {
                segment_id: format!("seg_multiclass_deep_{seg_idx}"),
                tenant_id: format!("tenant_{}", seg_idx % 3),
                ..Default::default()
            };
            let (bytes, _) = SegmentWriter::write_to_vec(recs, cfg).unwrap();
            let reader = Arc::new(
                SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes))).unwrap(),
            );
            let single_seg_cols = reader.scalar_columns().len() + reader.array_paths().len();
            assert!(
                single_seg_cols <= 70,
                "each individual class segment must stay narrow (<= 70), got {single_seg_cols}"
            );
            for c in reader.scalar_columns() {
                union_cols.insert(c.clone());
            }
            segs.push(reader);
        }
        assert!(
            union_cols.len() > nano_spool::query::gear2_duckdb::MAX_CROSS_TENANT_SELECT_ALL_COLS,
            "multi-class union must exceed MAX_CROSS_TENANT_SELECT_ALL_COLS (got {})",
            union_cols.len()
        );

        // Cross-tenant (`tenant_id: None`) deep pagination at offset=10, limit=5 MUST succeed
        // via Two-Pass late materialization (narrow ordering columns in Pass 1, exact 5 hydrated rows).
        let res = execute_duckdb_deep_page_raw(
            &FilterExpr::True,
            &segs,
            &RbacScope::default(),
            &ScopeSet::unrestricted(),
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            None,
            10,
            5,
            None,
            SearchLane::Interactive,
            None,
        )
        .expect("multi-class deep pagination with narrow per-class segments must succeed");
        assert!(
            res.late_materialized,
            "multi-class deep pagination must use Two-Pass late materialization"
        );
        assert!(
            res.duckdb_input_cols <= 4,
            "Pass 1 must stream only narrow ordering/addressing columns into DuckDB (got {})",
            res.duckdb_input_cols
        );
        assert_eq!(res.rows.len(), 5, "expected exact 5 paged rows");
        for (k, row) in res.rows.iter().enumerate() {
            let expected_global = total_rows - 1 - (10 + k);
            let expected_seg = expected_global / rows_per_seg;
            let field_name = format!("c{expected_seg}_f0");
            assert_eq!(
                row.get(&field_name).and_then(Value::as_str),
                Some(format!("row-{expected_global}").as_str()),
                "page row {k} expected {field_name}=row-{expected_global}, got {row}"
            );
        }

        // Single 600-column segment MUST STILL be refused even at `page_offset > 0`!
        let wide_recs: Vec<OcsfRecord> = (0..6u8)
            .map(|i| {
                let mut payload = serde_json::Map::new();
                payload.insert("class_uid".into(), json!(4001));
                for k in 0..100usize {
                    payload.insert(format!("w{i}_{k}"), json!(k));
                }
                make_record(
                    i + 1,
                    now_ms - 1_000 * (i as i64 + 1),
                    4001,
                    1,
                    "wide_single",
                    Value::Object(payload),
                )
            })
            .collect();
        let wide_cfg = WriterConfig {
            segment_id: "seg_single_600_deep_refuse".to_string(),
            tenant_id: "default".to_string(),
            ..Default::default()
        };
        let (wide_bytes, _) = SegmentWriter::write_to_vec(wide_recs, wide_cfg).unwrap();
        let wide_reader = Arc::new(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(wide_bytes))).unwrap(),
        );
        assert!(
            wide_reader.scalar_columns().len() + wide_reader.array_paths().len()
                > nano_spool::query::gear2_duckdb::MAX_CROSS_TENANT_SELECT_ALL_COLS
        );
        let err = execute_duckdb_deep_page_raw(
            &FilterExpr::True,
            &[wide_reader],
            &RbacScope::default(),
            &ScopeSet::unrestricted(),
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            Some(4001),
            2,
            2,
            None,
            SearchLane::Interactive,
            None,
        )
        .expect_err("single 600-column segment must still be refused even at page_offset > 0");
        assert!(
            err.contains("cross-tenant") && err.contains("| table"),
            "unexpected error for single 600-col segment: {err}"
        );
    }

    #[test]
    fn multiclass_deep_page_ignores_envelope_and_masked_cols_and_enforces_union_cap() {
        use nano_spool::types::{SegmentRowMask, SegmentRowMaskMap, StripeRowMask};

        let now_ms = 1_770_000_000_000i64;
        let max_single = nano_spool::query::gear2_duckdb::MAX_CROSS_TENANT_SELECT_ALL_COLS;

        // 1. Internal envelope columns (`_event_time_ms`, `_ingest_time_ms`, `_class_uid`,
        //    `_source_type_id`, `_source_type`, `_ocsf_version`, `_json_meta`) MUST NOT push an
        //    otherwise <=512-column segment over `MAX_CROSS_TENANT_SELECT_ALL_COLS`.
        let mut env_recs = Vec::with_capacity(2);
        for local_i in 0..2usize {
            let mut payload = serde_json::Map::new();
            payload.insert("class_uid".into(), json!(4001));
            for k in 0..509usize {
                payload.insert(format!("env_f{k}"), json!(k + local_i));
            }
            env_recs.push(make_record(
                (local_i + 1) as u8,
                now_ms - 10_000 + (local_i as i64) * 1_000,
                4001,
                1,
                "env_near_cap",
                Value::Object(payload),
            ));
        }
        let (env_bytes, _) = SegmentWriter::write_to_vec(
            env_recs,
            WriterConfig {
                segment_id: "seg_env_near_cap".to_string(),
                tenant_id: "tenant_a".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        let env_reader =
            Arc::new(SegmentReader::open_header(Arc::new(MemoryByteReader::new(env_bytes))).unwrap());
        let env_raw_cols = env_reader.scalar_columns().len() + env_reader.array_paths().len();
        let env_visible_cols = env_reader
            .scalar_columns()
            .iter()
            .filter(|c| !is_internal_envelope_disk_col(c))
            .count()
            + env_reader.array_paths().len();
        assert!(
            env_raw_cols > max_single,
            "raw disk column count ({env_raw_cols}) must exceed {max_single} due to internal envelope cols"
        );
        assert!(
            env_visible_cols <= max_single,
            "non-internal column count ({env_visible_cols}) must stay <= {max_single}"
        );

        let mut companion_payload = serde_json::Map::new();
        companion_payload.insert("class_uid".into(), json!(1007));
        for k in 0..40usize {
            companion_payload.insert(format!("comp_f{k}"), json!(k));
        }
        let (comp_bytes, _) = SegmentWriter::write_to_vec(
            vec![make_record(
                10,
                now_ms - 1_000,
                1007,
                2,
                "companion_narrow",
                Value::Object(companion_payload),
            )],
            WriterConfig {
                segment_id: "seg_companion_narrow".to_string(),
                tenant_id: "tenant_b".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        let comp_reader = Arc::new(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(comp_bytes))).unwrap(),
        );

        let env_res = execute_duckdb_deep_page_raw(
            &FilterExpr::True,
            &[Arc::clone(&env_reader), Arc::clone(&comp_reader)],
            &RbacScope::default(),
            &ScopeSet::unrestricted(),
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            None,
            1,
            2,
            None,
            SearchLane::Interactive,
            None,
        )
        .expect("internal envelope cols must not falsely reject cross-tenant deep pagination");
        assert!(env_res.late_materialized);
        assert_eq!(env_res.rows.len(), 2);

        // 2. RBAC masked hidden columns MUST NOT count toward `max_single_seg_cols` (no false
        //    rejection and no masked-column count oracle!).
        //    Row 0 (earlier ts -> sorted first in stripe 0) is visible with 300 fields;
        //    Rows 1 & 2 (later ts -> sorted 2nd/3rd in stripe 0; count >= 2 meets the unmapped
        //    auto-shred threshold) are masked-hidden with 300 shredded `unmapped.hid_f*` fields.
        let mut vis_payload = serde_json::Map::new();
        vis_payload.insert("class_uid".into(), json!(4001));
        for k in 0..300usize {
            vis_payload.insert(format!("vis_f{k}"), json!(k));
        }
        let mk_hid_payload = || {
            let mut hid_payload = serde_json::Map::new();
            hid_payload.insert("class_uid".into(), json!(4001));
            let mut unmapped_hid = serde_json::Map::new();
            for k in 0..300usize {
                unmapped_hid.insert(format!("hid_f{k}"), json!(k));
            }
            hid_payload.insert("unmapped".into(), Value::Object(unmapped_hid));
            Value::Object(hid_payload)
        };

        let (masked_bytes, _) = SegmentWriter::write_to_vec(
            vec![
                make_record(
                    20,
                    now_ms - 20_000,
                    4001,
                    1,
                    "mixed_masked",
                    Value::Object(vis_payload),
                ),
                make_record(
                    21,
                    now_ms - 15_000,
                    4001,
                    1,
                    "mixed_masked",
                    mk_hid_payload(),
                ),
                make_record(
                    22,
                    now_ms - 14_000,
                    4001,
                    1,
                    "mixed_masked",
                    mk_hid_payload(),
                ),
            ],
            WriterConfig {
                segment_id: "seg_masked_oracle".to_string(),
                tenant_id: "tenant_a".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        let masked_reader = Arc::new(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(masked_bytes))).unwrap(),
        );
        let unmasked_non_internal = masked_reader
            .scalar_columns()
            .iter()
            .filter(|c| !is_internal_envelope_disk_col(c))
            .count();
        assert!(
            unmasked_non_internal > max_single,
            "unmasked segment must have > {max_single} non-internal cols (got {unmasked_non_internal})"
        );
        let mut seg_mask = SegmentRowMask {
            stripes: vec![StripeRowMask::from_bools(&[true, false, false])],
            visible_rows: 1,
            visible_columns: None,
        };
        let vis_set = masked_reader.compute_visible_columns_for_row_mask(&seg_mask);
        assert!(
            vis_set.len() <= max_single,
            "visible columns after row mask ({}) must stay <= {max_single}",
            vis_set.len()
        );
        seg_mask.visible_columns = Some(Arc::new(vis_set));

        let mut mask_map: SegmentRowMaskMap = HashMap::new();
        mask_map.insert(
            masked_reader.meta().segment_id.clone(),
            (
                masked_reader.file_len(),
                masked_reader.expected_sha256(),
                Arc::new(seg_mask),
            ),
        );
        let masked_rbac = RbacScope {
            segment_row_masks: Some(Arc::new(mask_map)),
            ..RbacScope::default()
        };

        // Pair with a second segment adding 250 distinct visible fields so total visible union > 512.
        let mut peer_payload = serde_json::Map::new();
        peer_payload.insert("class_uid".into(), json!(3002));
        for k in 0..250usize {
            peer_payload.insert(format!("peer_f{k}"), json!(k));
        }
        let (peer_bytes, _) = SegmentWriter::write_to_vec(
            vec![make_record(
                23,
                now_ms - 5_000,
                3002,
                2,
                "peer_visible",
                Value::Object(peer_payload),
            )],
            WriterConfig {
                segment_id: "seg_peer_visible".to_string(),
                tenant_id: "tenant_b".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        let peer_reader = Arc::new(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(peer_bytes))).unwrap(),
        );

        let masked_res = execute_duckdb_deep_page_raw(
            &FilterExpr::True,
            &[Arc::clone(&masked_reader), Arc::clone(&peer_reader)],
            &masked_rbac,
            &ScopeSet::unrestricted(),
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            None,
            1,
            1,
            None,
            SearchLane::Interactive,
            None,
        )
        .expect("masked hidden columns must not falsely reject deep pagination");
        assert!(masked_res.late_materialized);
        assert_eq!(masked_res.rows.len(), 1);
        assert_eq!(masked_res.rows[0]["vis_f0"], json!(0));
        assert!(
            masked_res.rows[0].get("unmapped.hid_f0").is_none(),
            "hidden masked column must never leak into hydrated row"
        );

        // 3. Exceeding `MAX_TWO_PASS_DEEP_PAGE_UNION_COLS` (4_096) across many narrow segments
        //    MUST STILL be refused cleanly even at `page_offset > 0`!
        let mut many_segs: Vec<Arc<SegmentReader>> = Vec::with_capacity(22);
        for s_idx in 0..22usize {
            let mut payload = serde_json::Map::new();
            payload.insert("class_uid".into(), json!(4001));
            for k in 0..200usize {
                payload.insert(format!("u{s_idx}_f{k}"), json!(k));
            }
            let (bytes, _) = SegmentWriter::write_to_vec(
                vec![make_record(
                    (s_idx + 40) as u8,
                    now_ms - 1_000 * ((s_idx + 1) as i64),
                    4001,
                    (s_idx + 1) as u16,
                    &format!("src_cap_{s_idx}"),
                    Value::Object(payload),
                )],
                WriterConfig {
                    segment_id: format!("seg_union_cap_{s_idx}"),
                    tenant_id: format!("tenant_{}", s_idx % 4),
                    ..Default::default()
                },
            )
            .unwrap();
            many_segs.push(Arc::new(
                SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes))).unwrap(),
            ));
        }
        let union_err = execute_duckdb_deep_page_raw(
            &FilterExpr::True,
            &many_segs,
            &RbacScope::default(),
            &ScopeSet::unrestricted(),
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            None,
            5,
            2,
            None,
            SearchLane::Interactive,
            None,
        )
        .expect_err("cross-tenant union exceeding MAX_TWO_PASS_DEEP_PAGE_UNION_COLS (4096) must be refused");
        assert!(
            union_err.contains("cross-tenant") && union_err.contains("| table"),
            "unexpected error when exceeding 4096 union cap: {union_err}"
        );
    }

    #[test]
    fn single_pass_federated_raw_reports_result_bytes_capped_before_histogram_or_count() {
        let now_ms = 1_770_000_000_000i64;
        let big_msg = "X".repeat(512);
        let recs: Vec<OcsfRecord> = (0..10u8)
            .map(|i| {
                make_record(
                    i + 1,
                    now_ms - 1_000 * ((10 - i) as i64),
                    4001,
                    1,
                    "firewall",
                    json!({
                        "class_uid": 4001,
                        "device": { "hostname": format!("host-{i}") },
                        "message": big_msg,
                    }),
                )
            })
            .collect();
        let (bytes, _) = SegmentWriter::write_to_vec(
            recs,
            WriterConfig {
                segment_id: "seg_sp_fed_byte_cap".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        let hot_seg =
            Arc::new(SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes))).unwrap());

        let dir = std::env::temp_dir().join(format!(
            "duckdb_sp_fed_cap_{}_{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let cold_obj_dir = dir.join("cold_obj");
        let cache_dir = dir.join("cache");
        std::fs::create_dir_all(&cold_obj_dir).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();
        let cold_cfg = ColdTierConfig::local(&cold_obj_dir, 1, 90);
        let store: Arc<dyn ObjectStore> = cold_cfg.build_object_store().unwrap().unwrap();
        let rbac = RbacScope::default();
        let scope = ScopeSet::unrestricted();

        // Both `want_histogram = true` and `want_histogram = false` run a second query on the same
        // pooled DuckDB executor after fetching rows; `truncated` must still report `true` when the
        // rows query hit the Gear-2 result byte cap!
        for want_histogram in [true, false] {
            // P2-09: When even rank #1 exceeds `max_result_bytes` (64 B < ~650 B row), fail closed
            // with an explicit size-limit error (NO first-row exemption!).
            let too_small_err = execute_single_pass_federated_raw_inner(
                &FilterExpr::True,
                std::slice::from_ref(&hot_seg),
                &[],
                &store,
                &cache_dir,
                &rbac,
                &scope,
                DuckDbConfig::default(),
                None,
                None,
                Some(4001),
                10,
                want_histogram,
                60_000,
                None,
                None,
                SearchLane::Interactive,
                None,
                Some(64),
            )
            .expect_err("P2-09: cap smaller than rank-#1 row must fail explicitly");
            assert!(
                too_small_err.contains("Result byte limit exceeded"),
                "unexpected error for 64-byte cap: {too_small_err}"
            );

            // Partial cap (1,500 B fits ~2 of 10 rows): stops mid-page, preserves exact count &
            // histogram, and reports both `truncated` and `bytes_truncated`.
            let capped = execute_single_pass_federated_raw_inner(
                &FilterExpr::True,
                std::slice::from_ref(&hot_seg),
                &[],
                &store,
                &cache_dir,
                &rbac,
                &scope,
                DuckDbConfig::default(),
                None,
                None,
                Some(4001),
                10,
                want_histogram,
                60_000,
                None,
                None,
                SearchLane::Interactive,
                None,
                Some(1_500),
            )
            .unwrap();
            assert!(
                capped.truncated && capped.bytes_truncated,
                "SinglePassFederatedRawResult must capture rows_bytes_capped (want_histogram={want_histogram})"
            );
            assert!(
                !capped.rows.is_empty() && capped.rows.len() < 10,
                "1500B cap should return a strict non-empty prefix, got {}",
                capped.rows.len()
            );
            assert_eq!(capped.total_count, 10);
            if want_histogram {
                assert!(capped.histogram.is_some());
            }

            let uncapped = execute_single_pass_federated_raw_inner(
                &FilterExpr::True,
                std::slice::from_ref(&hot_seg),
                &[],
                &store,
                &cache_dir,
                &rbac,
                &scope,
                DuckDbConfig::default(),
                None,
                None,
                Some(4001),
                10,
                want_histogram,
                60_000,
                None,
                None,
                SearchLane::Interactive,
                None,
                None,
            )
            .unwrap();
            assert!(
                !uncapped.truncated,
                "uncapped single-pass federated query must report truncated=false (want_histogram={want_histogram})"
            );
            assert_eq!(uncapped.rows.len(), 10);
            assert_eq!(uncapped.total_count, 10);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rc9_deep_page_raw_enables_lossless_newest_first_stripe_wave_pruning_with_tie_parity() {
        // 1. `stages_allow_topk_time_prune` accepts `deep_page_raw_stages` (`Sort(-event_time_ms,
        //    -_id) | Head(k)`) and rejects ascending time sorts, bare `Head`, or non-time sorts.
        assert!(stages_allow_topk_time_prune(
            &deep_page_raw_stages(100),
            None,
            &[]
        ));
        assert!(stages_allow_topk_time_prune(
            &[
                Command::Sort {
                    fields: vec![nanosiem_core::query::SortField {
                        field: "event_time_ms".to_string(),
                        descending: true,
                    }],
                    limit: None,
                },
                Command::Head { count: 50 },
            ],
            None,
            &[]
        ));
        // Bare `Head` without a preceding `Sort` MUST NOT prune (it suppresses `default_order`).
        assert!(!stages_allow_topk_time_prune(
            &[Command::Head { count: 50 }],
            None,
            &[]
        ));
        // Ascending time sort MUST NOT prune newest-first!
        assert!(!stages_allow_topk_time_prune(
            &[
                Command::Sort {
                    fields: vec![nanosiem_core::query::SortField {
                        field: "event_time_ms".to_string(),
                        descending: false,
                    }],
                    limit: None,
                },
                Command::Head { count: 50 },
            ],
            None,
            &[]
        ));
        // `Head` before `Sort` MUST NOT prune!
        assert!(!stages_allow_topk_time_prune(
            &[
                Command::Head { count: 50 },
                Command::Sort {
                    fields: vec![nanosiem_core::query::SortField {
                        field: "event_time_ms".to_string(),
                        descending: true,
                    }],
                    limit: None,
                },
            ],
            None,
            &[]
        ));

        // 2. Build 10 non-overlapping time-ordered segments (each 20 rows = 200 total rows) plus
        //    equal-millisecond ties straddling the page boundary (offset=25, limit=10).
        //    Verify older segments are pruned (`stripes_done < stripes_total`) AND results match
        //    exact global `(event_time_ms DESC, _id DESC)` ordering with zero tie drops!
        let base_ts: i64 = 1_796_000_000_000;
        let mut all_expected: Vec<(i64, String)> = Vec::new();
        let mut segs: Vec<Arc<SegmentReader>> = Vec::new();

        for seg_i in 0..10usize {
            let mut recs = Vec::new();
            for row_j in 0..20usize {
                // Segments 8 and 9 share boundary ties at `base_ts + 85_000` so `offset=25`
                // straddles equal-millisecond ties across two separate stripes!
                let ts = if seg_i == 8 && row_j >= 15 {
                    base_ts + 85_000
                } else if seg_i == 9 && row_j < 5 {
                    base_ts + 85_000
                } else {
                    base_ts + (seg_i as i64) * 10_000 + (row_j as i64) * 100
                };
                let seq = (seg_i * 20 + row_j + 1) as u8;
                let rec = make_record(
                    seq,
                    ts,
                    4001,
                    1,
                    "firewall",
                    json!({
                        "class_uid": 4001,
                        "device": { "hostname": format!("h-{seg_i}-{row_j}") },
                        "message": format!("msg-{seg_i}-{row_j}"),
                    }),
                );
                let id_str = uuid::Uuid::from_bytes(rec.id).to_string();
                all_expected.push((ts, id_str));
                recs.push(rec);
            }
            let (bytes, _) = SegmentWriter::write_to_vec(
                recs,
                WriterConfig {
                    segment_id: format!("seg_rc9_dp_{seg_i:02}"),
                    tenant_id: "default".to_string(),
                    ..Default::default()
                },
            )
            .unwrap();
            segs.push(Arc::new(
                SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes))).unwrap(),
            ));
        }

        all_expected.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        let want_slice: Vec<(i64, String)> = all_expected[25..35].to_vec();

        let telemetry = Arc::new(QueryTelemetry::now());
        let rbac = RbacScope::default();
        let scope = ScopeSet::unrestricted();
        let res = execute_duckdb_deep_page_raw(
            &FilterExpr::True,
            &segs,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            base_ts + 200_000,
            None,
            None,
            Some(4001),
            25,
            10,
            None,
            SearchLane::Interactive,
            Some(Arc::clone(&telemetry)),
        )
        .unwrap();

        assert_eq!(res.rows.len(), 10);
        let got: Vec<String> = res
            .rows
            .iter()
            .map(|r| {
                r.get("id")
                    .or_else(|| r.get("_id"))
                    .and_then(Value::as_str)
                    .unwrap_or_else(|| panic!("row without id: {r:.200}"))
                    .to_string()
            })
            .collect();
        let want_ids: Vec<String> = want_slice.into_iter().map(|(_, id)| id).collect();
        assert_eq!(
            got, want_ids,
            "wave-pruned deep page must preserve exact (event_time_ms DESC, _id DESC) order across equal-ms boundary ties"
        );
        let snap = telemetry.snapshot();
        assert!(
            snap.stripes_done < snap.stripes_total,
            "expected newest-first wave pruning to skip older segments (done={} total={})",
            snap.stripes_done,
            snap.stripes_total
        );
    }

    #[test]
    fn rc12_finding9_federated_raw_topk_heap_zero_duckdb_spill_across_high_match_hot_and_cold() {
        use nano_spool::storage::{
            run_cold_tier_cycle_coordinated, write_segment_atomic_with_sidecar, ColdTierConfig,
            ColdTierOptions, ManifestCoordinator, ManifestSegmentEntry, MemoryByteReader,
            ObjectStore, SegmentWriter, WriterConfig, TIER_L2,
        };
        use nano_spool::types::mint_uuidv8;

        // Reproduce Finding #9 (`class_uid=3002 status_id=2`, `limit=20, offset=0`):
        // - Hot segment: 25,000 matching rows with wide 2 KiB `raw_data` (~50 MB raw hot payload
        //   across multiple stripes) + 500 non-matching `status_id=1` rows.
        // - Cold Parquet segment: 500 matching `status_id=2` rows whose newest 10 rows INTERLEAVE
        //   across the top-20 boundary with the newest 10 hot rows!
        // Run with a tiny `DuckDbConfig { memory_limit: "32MB" }` — previously `_fed_scan` tried
        // to ingest all 25,000 wide hot rows into DuckDB and crashed with `"federated flush failed"`.
        let dir = std::env::temp_dir().join(format!(
            "rc12_finding9_fed_topk_{}_{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let data_dir = dir.join("data");
        let obj_dir = dir.join("obj");
        let cache_dir = dir.join("cache");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&obj_dir).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();

        let cold_cfg = ColdTierConfig::local(&obj_dir, 1, 90)
            .with_format(nano_spool::storage::ColdTierFormat::Parquet);
        let store: Arc<dyn ObjectStore> = cold_cfg.build_object_store().unwrap().unwrap();
        let coord = ManifestCoordinator::open(&data_dir).unwrap();

        let base_ms = 1_767_000_000_000i64;
        let boundary_ts = base_ms + 100_000_000;
        let wide_raw = "R".repeat(2048);

        // 1. Cold segment: 490 older matching rows + 10 boundary-interleaved matching rows (even offsets)
        //    + 50 non-matching `status_id=1` rows -> exact 500 cold matches!
        let mut cold_recs = Vec::with_capacity(550);
        for i in 0..490u64 {
            let ts = base_ms + (i as i64) * 1_000;
            cold_recs.push(OcsfRecord {
                id: mint_uuidv8(ts, 3002, 1, i + 1),
                event_time_ms: ts,
                ingest_time_ms: ts + 5,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 9,
                source_type: "okta".to_string(),
                payload: json!({
                    "class_uid": 3002,
                    "status_id": 2,
                    "actor": { "user": { "name": format!("cold_old_{i}") } },
                    "raw_data": format!("cold-old-{i}")
                }),
                wire_bytes: 160,
                matched_rule_ids: Vec::new(),
            });
        }
        for i in 0..10u64 {
            // Even offsets: boundary_ts + 0, +2000, ..., +18000 (interleaved with hot odd offsets!)
            let ts = boundary_ts + (i as i64) * 2_000;
            cold_recs.push(OcsfRecord {
                id: mint_uuidv8(ts, 3002, 1, 10_000 + i),
                event_time_ms: ts,
                ingest_time_ms: ts + 5,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 9,
                source_type: "okta".to_string(),
                payload: json!({
                    "class_uid": 3002,
                    "status_id": 2,
                    "actor": { "user": { "name": format!("cold_top_{i}") } },
                    "raw_data": format!("cold-top-raw-{i}")
                }),
                wire_bytes: 160,
                matched_rule_ids: Vec::new(),
            });
        }
        for i in 0..50u64 {
            let ts = boundary_ts + 50_000 + (i as i64) * 1_000;
            cold_recs.push(OcsfRecord {
                id: mint_uuidv8(ts, 3002, 1, 20_000 + i),
                event_time_ms: ts,
                ingest_time_ms: ts + 5,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 9,
                source_type: "okta".to_string(),
                payload: json!({
                    "class_uid": 3002,
                    "status_id": 1,
                    "actor": { "user": { "name": format!("cold_skip_{i}") } }
                }),
                wire_bytes: 120,
                matched_rule_ids: Vec::new(),
            });
        }
        let (cold_meta, _) = write_segment_atomic_with_sidecar(
            data_dir.join("seg_cold_3002.seg"),
            cold_recs,
            WriterConfig {
                segment_id: "seg_cold_3002".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&cold_meta, "seg_cold_3002.seg".into(), TIER_L2),
                None,
            )
            .unwrap();
        let rep = run_cold_tier_cycle_coordinated(
            &coord,
            &cold_cfg,
            store.as_ref(),
            &ColdTierOptions::from_config(&cold_cfg, 0),
            boundary_ts + 10 * 86_400_000,
        )
        .unwrap();
        assert_eq!(rep.segments_tiered, 1);
        let cold_refs = coord.snapshot().cold_segments.clone();

        // 2. Hot segment: 24,990 older matching wide rows + 10 boundary-interleaved matching rows
        //    (odd offsets) + 500 non-matching rows -> exact 25,000 hot matches (>50 MB raw_data!).
        const HOT_OLDER_MATCHES: usize = 24_990;
        let mut hot_recs = Vec::with_capacity(HOT_OLDER_MATCHES + 10 + 500);
        for i in 0..HOT_OLDER_MATCHES {
            let ts = base_ms + 1_000_000 + (i as i64) * 10;
            hot_recs.push(OcsfRecord {
                id: mint_uuidv8(ts, 3002, 1, 100_000 + i as u64),
                event_time_ms: ts,
                ingest_time_ms: ts + 5,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 9,
                source_type: "okta".to_string(),
                payload: json!({
                    "class_uid": 3002,
                    "status_id": 2,
                    "actor": { "user": { "name": format!("hot_old_{}", i % 64) } },
                    "raw_data": format!("{wide_raw}-{i}")
                }),
                wire_bytes: 2150,
                matched_rule_ids: Vec::new(),
            });
        }
        for i in 0..10u64 {
            // Odd offsets: boundary_ts + 1000, +3000, ..., +19000 (strictly interleaved with cold!)
            let ts = boundary_ts + (i as i64) * 2_000 + 1_000;
            hot_recs.push(OcsfRecord {
                id: mint_uuidv8(ts, 3002, 1, 200_000 + i),
                event_time_ms: ts,
                ingest_time_ms: ts + 5,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 9,
                source_type: "okta".to_string(),
                payload: json!({
                    "class_uid": 3002,
                    "status_id": 2,
                    "actor": { "user": { "name": format!("hot_top_{i}") } },
                    "raw_data": format!("hot-top-raw-{i}")
                }),
                wire_bytes: 180,
                matched_rule_ids: Vec::new(),
            });
        }
        for i in 0..500u64 {
            let ts = boundary_ts + 80_000 + (i as i64) * 10;
            hot_recs.push(OcsfRecord {
                id: mint_uuidv8(ts, 3002, 1, 300_000 + i),
                event_time_ms: ts,
                ingest_time_ms: ts + 5,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 9,
                source_type: "okta".to_string(),
                payload: json!({
                    "class_uid": 3002,
                    "status_id": 1,
                    "actor": { "user": { "name": "skip_user" } }
                }),
                wire_bytes: 120,
                matched_rule_ids: Vec::new(),
            });
        }
        let (hot_bytes, _) = SegmentWriter::write_to_vec(
            hot_recs,
            WriterConfig {
                segment_id: "seg_hot_3002_wide".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        let hot_seg = Arc::new(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(hot_bytes))).unwrap(),
        );
        assert!(hot_seg.stripe_count() >= 3);

        let filter = FilterExpr::And(vec![
            FilterExpr::Compare {
                field: "class_uid".to_string(),
                op: CmpOp::Eq,
                value: "3002".to_string(),
            },
            FilterExpr::Compare {
                field: "status_id".to_string(),
                op: CmpOp::Eq,
                value: "2".to_string(),
            },
        ]);
        let rbac = RbacScope::unrestricted();
        let scope = ScopeSet::unrestricted();
        let tight_duck = DuckDbConfig {
            memory_limit: "32MB".to_string(),
            ..Default::default()
        };

        for want_histogram in [true, false] {
            let res = execute_single_pass_federated_raw(
                &filter,
                std::slice::from_ref(&hot_seg),
                &cold_refs,
                &store,
                &cache_dir,
                &rbac,
                &scope,
                tight_duck.clone(),
                None,
                None,
                Some(3002),
                20,
                want_histogram,
                3_600_000,
                None,
            )
            .expect("bounded Rust top-K heap must handle high-match wide hot+cold search with zero DuckDB spill");

            assert_eq!(res.total_count, 25_500, "exact 25,000 hot + 500 cold matches");
            assert_eq!(res.rows.len(), 20);
            assert!(!res.truncated);
            assert_eq!(res.executed_gear, "gear1-rust+cold-duckdb");

            // Verify exact strictly-descending `event_time_ms` interleaving across hot/cold boundary!
            for (idx, row) in res.rows.iter().enumerate() {
                let expected_ts = boundary_ts + ((19 - idx) as i64) * 1_000;
                let expected_user = if idx % 2 == 0 {
                    format!("hot_top_{}", 9 - idx / 2)
                } else {
                    format!("cold_top_{}", 9 - idx / 2)
                };
                assert_eq!(
                    row["actor.user.name"],
                    json!(expected_user),
                    "mismatch at top-20 pos {idx} (want_histogram={want_histogram})"
                );
                let got_ts = row
                    .get("timestamp")
                    .or_else(|| row.get("_time"))
                    .or_else(|| row.get("time"))
                    .and_then(Value::as_str)
                    .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                    .map(|dt| dt.timestamp_millis())
                    .or_else(|| row.get("event_time_ms").and_then(Value::as_i64))
                    .expect("winning row must carry timestamp");
                assert_eq!(got_ts, expected_ts, "timestamp mismatch at pos {idx}");
            }

            if want_histogram {
                let hist_sum: u64 = res
                    .histogram
                    .as_ref()
                    .unwrap()
                    .iter()
                    .map(|b| b.count)
                    .sum();
                assert_eq!(
                    hist_sum, 25_500,
                    "histogram buckets must sum to exact 25,500 across hot + cold"
                );
            }
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rc12_review_equal_ts_pagination_one_row_floor_and_time_class_bounds() {
        use nano_spool::storage::{
            ColdTierConfig, MemoryByteReader, ObjectStore, SegmentWriter, WriterConfig,
        };
        use nano_spool::types::mint_uuidv8;

        let dir = std::env::temp_dir().join(format!(
            "rc12_review_fed_p0_4_{}_{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let obj_dir = dir.join("obj");
        let cache_dir = dir.join("cache");
        std::fs::create_dir_all(&obj_dir).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();
        let cold_cfg = ColdTierConfig::local(&obj_dir, 1, 90)
            .with_format(nano_spool::storage::ColdTierFormat::Parquet);
        let store: Arc<dyn ObjectStore> = cold_cfg.build_object_store().unwrap().unwrap();
        let rbac = RbacScope::unrestricted();
        let scope = ScopeSet::unrestricted();

        // --- P0 #4: Equal-timestamp tie-break parity across paginated `fetch_k` calls ---
        // Build 35 rows sharing the EXACT SAME `event_time_ms` across 2 segments / multiple stripes.
        let same_ts = 1_768_500_000_000i64;
        let mk_seg = |seg_id: &str, start_seq: usize, count: usize| -> Arc<SegmentReader> {
            let recs: Vec<OcsfRecord> = (0..count)
                .map(|i| {
                    let seq = start_seq + i;
                    OcsfRecord {
                        id: mint_uuidv8(same_ts, 4001, 1, (seq + 1) as u64),
                        event_time_ms: same_ts,
                        ingest_time_ms: same_ts + 5,
                        class_uid: 4001,
                        ocsf_version: OcsfVersion::V1_10,
                        source_type_id: 1,
                        source_type: "netflow".to_string(),
                        payload: json!({
                            "class_uid": 4001,
                            "actor": { "user": { "name": format!("eq_user_{seq:03}") } }
                        }),
                        wire_bytes: 120,
                        matched_rule_ids: Vec::new(),
                    }
                })
                .collect();
            let (bytes, _) = SegmentWriter::write_to_vec(
                recs,
                WriterConfig {
                    segment_id: seg_id.to_string(),
                    tenant_id: "default".to_string(),
                    stripe_rows: 8,
                    ..Default::default()
                },
            )
            .unwrap();
            Arc::new(SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes))).unwrap())
        };
        let seg_a = mk_seg("eq_seg_a", 0, 18);
        let seg_b = mk_seg("eq_seg_b", 18, 17);
        let segs = vec![seg_a, seg_b];

        let full = execute_single_pass_federated_raw(
            &FilterExpr::True,
            &segs,
            &[],
            &store,
            &cache_dir,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            None,
            None,
            Some(4001),
            35,
            false,
            60_000,
            None,
        )
        .unwrap();
        assert_eq!(full.total_count, 35);
        assert_eq!(full.rows.len(), 35);
        assert_eq!(full.executed_gear, nano_spool::query::EXECUTED_GEAR_GEAR1_RUST);
        let full_users: Vec<String> = full
            .rows
            .iter()
            .map(|r| r["actor.user.name"].as_str().unwrap().to_string())
            .collect();

        // Paginate with `fetch_k = 10` (offset 0), `20` (offset 10), `30` (offset 20), `35` (offset 30):
        // every page slice MUST match `full_users` 1:1 with ZERO duplicates and 100% reachability!
        let mut seen_pages: Vec<String> = Vec::new();
        for (offset, fetch_k) in [(0usize, 10usize), (10, 20), (20, 30), (30, 35)] {
            let page_res = execute_single_pass_federated_raw(
                &FilterExpr::True,
                &segs,
                &[],
                &store,
                &cache_dir,
                &rbac,
                &scope,
                DuckDbConfig::default(),
                None,
                None,
                Some(4001),
                fetch_k,
                false,
                60_000,
                None,
            )
            .unwrap();
            let page_users: Vec<String> = page_res
                .rows
                .iter()
                .map(|r| r["actor.user.name"].as_str().unwrap().to_string())
                .collect();
            assert_eq!(
                page_users,
                full_users[..fetch_k],
                "P0 #4: heap eviction order must match final sort order for fetch_k={fetch_k}"
            );
            seen_pages.extend_from_slice(&page_users[offset..]);
        }
        let uniq: HashSet<&String> = seen_pages.iter().collect();
        assert_eq!(seen_pages.len(), 35);
        assert_eq!(uniq.len(), 35, "all 35 equal-timestamp rows must be reachable with 0 duplicates");

        // --- P2-09: No first-row byte-budget exemption: an oversized winning row exceeding a
        //     64-byte `byte_budget` MUST return an explicit size-limit error (never emit the
        //     oversized row with `truncated=false`)! ---
        let one_seg = mk_seg("one_row_seg", 0, 1);
        let one_err = execute_single_pass_federated_raw_inner(
            &FilterExpr::True,
            std::slice::from_ref(&one_seg),
            &[],
            &store,
            &cache_dir,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            None,
            None,
            Some(4001),
            10,
            false,
            60_000,
            None,
            None,
            SearchLane::Interactive,
            None,
            Some(64),
        )
        .expect_err("P2-09: oversized winning row exceeding 64-byte cap must fail explicitly");
        assert!(
            one_err.contains("Result byte limit exceeded"),
            "expected explicit byte-limit error, got: {one_err}"
        );

        // --- P2 #10: Hot Pass 1 enforces `(start_ms, end_ms)` on straddling stripes and `class_uid_hint` ---
        let straddle_recs: Vec<OcsfRecord> = (0..10u64)
            .map(|i| {
                let ts = same_ts + (i as i64) * 1_000; // same_ts .. same_ts + 9_000
                OcsfRecord {
                    id: mint_uuidv8(ts, 4001, 1, 500 + i),
                    event_time_ms: ts,
                    ingest_time_ms: ts + 5,
                    class_uid: 4001,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: 1,
                    source_type: "netflow".to_string(),
                    payload: json!({
                        "class_uid": 4001,
                        "actor": { "user": { "name": format!("s_{i}") } }
                    }),
                    wire_bytes: 110,
                    matched_rule_ids: Vec::new(),
                }
            })
            .collect();
        let (sb, _) = SegmentWriter::write_to_vec(
            straddle_recs,
            WriterConfig {
                segment_id: "straddle_4001".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        let seg_straddle =
            Arc::new(SegmentReader::open_header(Arc::new(MemoryByteReader::new(sb))).unwrap());
        let other_cls_recs = vec![OcsfRecord {
            id: mint_uuidv8(same_ts + 5_000, 1007, 1, 999),
            event_time_ms: same_ts + 5_000,
            ingest_time_ms: same_ts + 5_005,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 2,
            source_type: "sysmon".to_string(),
            payload: json!({
                "class_uid": 1007,
                "actor": { "user": { "name": "wrong_class" } }
            }),
            wire_bytes: 110,
            matched_rule_ids: Vec::new(),
        }];
        let (ob, _) = SegmentWriter::write_to_vec(
            other_cls_recs,
            WriterConfig {
                segment_id: "other_1007".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        let seg_other =
            Arc::new(SegmentReader::open_header(Arc::new(MemoryByteReader::new(ob))).unwrap());

        let bounded = execute_single_pass_federated_raw(
            &FilterExpr::True,
            &[seg_straddle, seg_other],
            &[],
            &store,
            &cache_dir,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            Some(same_ts + 2_000),
            Some(same_ts + 6_000),
            Some(4001),
            20,
            true,
            1_000,
            None,
        )
        .unwrap();
        assert_eq!(
            bounded.total_count, 5,
            "P2 #10: hot Pass 1 must enforce [start_ms, end_ms] (5 rows: indices 2..=6) and class_uid_hint=4001"
        );
        assert_eq!(bounded.rows.len(), 5);
        assert_eq!(bounded.rows[0]["actor.user.name"], json!("s_6"));
        assert_eq!(bounded.rows[4]["actor.user.name"], json!("s_2"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rc12_fable_p0_2_and_p2_6_reject_native_seg_in_parquet_raw_and_equal_ts_cold_pagination_stable()
    {
        use nano_spool::storage::{
            run_cold_tier_cycle_coordinated, write_segment_atomic_with_sidecar, ColdTierConfig,
            ColdTierFormat, ColdTierOptions, ManifestCoordinator, ManifestSegmentEntry,
            ObjectStore, WriterConfig, TIER_L2,
        };
        use nano_spool::types::mint_uuidv8;

        let dir = std::env::temp_dir().join(format!(
            "rc12_fable_p0_2_p2_6_{}_{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let data_seg_dir = dir.join("data_seg");
        let obj_seg_dir = dir.join("obj_seg");
        let data_pq_dir = dir.join("data_pq");
        let obj_pq_dir = dir.join("obj_pq");
        let cache_dir = dir.join("cache");
        for d in [&data_seg_dir, &obj_seg_dir, &data_pq_dir, &obj_pq_dir, &cache_dir] {
            std::fs::create_dir_all(d).unwrap();
        }
        let now_ms = Utc::now().timestamp_millis();
        let old_ts = now_ms - 10 * 86_400_000;
        let rbac = RbacScope::unrestricted();
        let scope = ScopeSet::unrestricted();

        // 1. P0-2: Native `.seg` cold segment MUST fail fast & explicitly in Parquet federated raw!
        let seg_cfg = ColdTierConfig::local(&obj_seg_dir, 1, 90);
        let seg_store: Arc<dyn ObjectStore> = seg_cfg.build_object_store().unwrap().unwrap();
        let seg_coord = ManifestCoordinator::open(&data_seg_dir).unwrap();
        let rec1 = OcsfRecord {
            id: mint_uuidv8(old_ts, 4001, 1, 1),
            event_time_ms: old_ts,
            ingest_time_ms: old_ts + 5,
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "netflow".to_string(),
            payload: json!({ "class_uid": 4001, "src_endpoint": { "ip": "10.0.0.1" } }),
            wire_bytes: 120,
            matched_rule_ids: Vec::new(),
        };
        let (meta_seg, _) = write_segment_atomic_with_sidecar(
            &data_seg_dir.join("native_seg.seg"),
            vec![rec1],
            WriterConfig {
                segment_id: "native_seg".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        seg_coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta_seg, "native_seg.seg".into(), TIER_L2),
                None,
            )
            .unwrap();
        let opts = ColdTierOptions::from_config(&seg_cfg, 0);
        run_cold_tier_cycle_coordinated(&seg_coord, &seg_cfg, seg_store.as_ref(), &opts, now_ms)
            .unwrap();
        let native_refs = seg_coord.snapshot().cold_segments.clone();
        assert_eq!(native_refs.len(), 1);
        assert!(native_refs[0].is_native_seg());

        let err = execute_single_pass_federated_raw(
            &FilterExpr::True,
            &[],
            &native_refs,
            &seg_store,
            &cache_dir,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            None,
            None,
            None,
            10,
            false,
            60_000,
            None,
        )
        .expect_err("P0-2: native .seg cold ref must fail explicitly on Parquet raw pushdown");
        assert!(
            err.contains("native .seg"),
            "unexpected error for native .seg guard: {err}"
        );

        // 2. P2-6: 30 cold Parquet rows sharing the EXACT SAME `event_time_ms` across 2 Parquet
        //    files -> fetching top-10, top-20, top-30 MUST form strict prefixes ordered by `_id ASC`
        //    so pagination across offsets never duplicates or skips a single row!
        let pq_cfg =
            ColdTierConfig::local(&obj_pq_dir, 1, 90).with_format(ColdTierFormat::Parquet);
        let pq_store: Arc<dyn ObjectStore> = pq_cfg.build_object_store().unwrap().unwrap();
        let pq_coord = ManifestCoordinator::open(&data_pq_dir).unwrap();

        let tied_ts = old_ts;
        for seg_n in 0..2u64 {
            let mut batch = Vec::new();
            for i in 0..15u64 {
                let seq = seg_n * 15 + i + 1;
                batch.push(OcsfRecord {
                    id: mint_uuidv8(tied_ts, 4001, 1, seq),
                    event_time_ms: tied_ts,
                    ingest_time_ms: tied_ts + 5,
                    class_uid: 4001,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: 1,
                    source_type: "netflow".to_string(),
                    payload: json!({
                        "class_uid": 4001,
                        "actor": { "user": { "name": format!("u_{seq:02}") } }
                    }),
                    wire_bytes: 120,
                    matched_rule_ids: Vec::new(),
                });
            }
            let sid = format!("tied_pq_{seg_n}");
            let fname = format!("{sid}.seg");
            let (m, _) = write_segment_atomic_with_sidecar(
                &data_pq_dir.join(&fname),
                batch,
                WriterConfig {
                    segment_id: sid,
                    tenant_id: "default".to_string(),
                    ..Default::default()
                },
            )
            .unwrap();
            pq_coord
                .commit_segment(ManifestSegmentEntry::from_meta(&m, fname, TIER_L2), None)
                .unwrap();
        }
        run_cold_tier_cycle_coordinated(&pq_coord, &pq_cfg, pq_store.as_ref(), &opts, now_ms)
            .unwrap();
        let pq_refs = pq_coord.snapshot().cold_segments.clone();
        assert_eq!(pq_refs.len(), 2);

        let top10 = execute_single_pass_federated_raw(
            &FilterExpr::True,
            &[],
            &pq_refs,
            &pq_store,
            &cache_dir,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            None,
            None,
            None,
            10,
            false,
            60_000,
            None,
        )
        .unwrap();
        let top20 = execute_single_pass_federated_raw(
            &FilterExpr::True,
            &[],
            &pq_refs,
            &pq_store,
            &cache_dir,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            None,
            None,
            None,
            20,
            false,
            60_000,
            None,
        )
        .unwrap();
        let top30 = execute_single_pass_federated_raw(
            &FilterExpr::True,
            &[],
            &pq_refs,
            &pq_store,
            &cache_dir,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            None,
            None,
            None,
            30,
            false,
            60_000,
            None,
        )
        .unwrap();

        let ids10: Vec<String> = top10
            .rows
            .iter()
            .map(|r| r["id"].as_str().unwrap().to_string())
            .collect();
        let ids20: Vec<String> = top20
            .rows
            .iter()
            .map(|r| r["id"].as_str().unwrap().to_string())
            .collect();
        let ids30: Vec<String> = top30
            .rows
            .iter()
            .map(|r| r["id"].as_str().unwrap().to_string())
            .collect();

        assert_eq!(ids10.len(), 10);
        assert_eq!(ids20.len(), 20);
        assert_eq!(ids30.len(), 30);
        assert_eq!(
            &ids20[..10],
            &ids10[..],
            "P2-6: equal-timestamp cold top-10 must be exact prefix of top-20"
        );
        assert_eq!(
            &ids30[..20],
            &ids20[..],
            "P2-6: equal-timestamp cold top-20 must be exact prefix of top-30"
        );
        let mut sorted_ids30 = ids30.clone();
        sorted_ids30.sort();
        assert_eq!(
            ids30, sorted_ids30,
            "P2-6: equal-timestamp cold rows must be strictly sorted by _id ASC"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rc15_pushdown_m04_multi_dc_values_single_pass_parity_and_caps() {
        use super::super::adapter::compile_core_query;
        use nano_spool::storage::{MemoryByteReader, SegmentWriter, WriterConfig};
        use nano_spool::types::{mint_uuidv8, OcsfRecord};
        use serde_json::json;

        fn extract_cmds(q: &nanosiem_core::query::Query) -> Vec<nanosiem_core::query::Command> {
            match q {
                nanosiem_core::query::Query::Search(_) => Vec::new(),
                nanosiem_core::query::Query::Piped { source, command } => {
                    let mut cmds = extract_cmds(source);
                    cmds.push(command.clone());
                    cmds
                }
            }
        }

        let base_ms = 1_765_000_000_000i64;
        let mut recs = Vec::new();
        let mut seq = 1u64;

        // Group "10.1.0.1": 150x port=80 + ports 1..=125 + 3 classes + 25 distinct dst IPs
        for i in 0..150usize {
            let ts = base_ms + (seq as i64) * 1000;
            let cls = [4001u32, 4002, 4003][i % 3];
            let payload = json!({
                "class_uid": cls,
                "time": ts,
                "src_endpoint": { "ip": "10.1.0.1" },
                "dst_endpoint": { "ip": format!("172.16.0.{}", i % 25), "port": 80 },
                "traffic": { "bytes_out": (i % 10 + 1) * 100 }
            });
            recs.push(OcsfRecord {
                id: mint_uuidv8(ts, cls, 1, seq),
                event_time_ms: ts,
                ingest_time_ms: ts + 2_500,
                class_uid: cls,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "netflow".into(),
                wire_bytes: payload.to_string().len(),
                payload,
                matched_rule_ids: Vec::new(),
            });
            seq += 1;
        }
        for p in (1..=125usize).rev() {
            let ts = base_ms + (seq as i64) * 1000;
            let payload = json!({
                "class_uid": 4001,
                "time": ts,
                "src_endpoint": { "ip": "10.1.0.1" },
                "dst_endpoint": { "ip": format!("172.16.0.{}", p % 25), "port": p },
                "traffic": { "bytes_out": p * 10 }
            });
            recs.push(OcsfRecord {
                id: mint_uuidv8(ts, 4001, 1, seq),
                event_time_ms: ts,
                ingest_time_ms: ts + 2_500,
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "netflow".into(),
                wire_bytes: payload.to_string().len(),
                payload,
                matched_rule_ids: Vec::new(),
            });
            seq += 1;
        }

        // Group "10.1.0.empty": 6 rows with NO dst_endpoint at all -> MUST survive with ports=[]!
        for _ in 0..6 {
            let ts = base_ms + (seq as i64) * 1000;
            let payload = json!({
                "class_uid": 3002,
                "time": ts,
                "src_endpoint": { "ip": "10.1.0.empty" },
                "traffic": { "bytes_out": 50 }
            });
            recs.push(OcsfRecord {
                id: mint_uuidv8(ts, 3002, 1, seq),
                event_time_ms: ts,
                ingest_time_ms: ts + 2_500,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "auth".into(),
                wire_bytes: payload.to_string().len(),
                payload,
                matched_rule_ids: Vec::new(),
            });
            seq += 1;
        }

        // Actual NULL group key (`src_endpoint.ip` absent): 6 rows with 2 dst IPs & 2 ports!
        for i in 0..6usize {
            let ts = base_ms + (seq as i64) * 1000;
            let payload = json!({
                "class_uid": 4002,
                "time": ts,
                "dst_endpoint": { "ip": format!("198.51.100.{}", i % 2), "port": if i % 2 == 0 { 53 } else { 443 } },
                "traffic": { "bytes_out": 200 },
                "raw_data": format!("raw_null_src_{i}")
            });
            recs.push(OcsfRecord {
                id: mint_uuidv8(ts, 4002, 1, seq),
                event_time_ms: ts,
                ingest_time_ms: ts + 2_500,
                class_uid: 4002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "netflow".into(),
                wire_bytes: payload.to_string().len(),
                payload,
                matched_rule_ids: Vec::new(),
            });
            seq += 1;
        }

        // Group records by `class_uid` (1 segment per class, matching real nano/spool storage).
        let mut by_class: BTreeMap<u32, Vec<OcsfRecord>> = BTreeMap::new();
        for r in recs {
            by_class.entry(r.class_uid).or_default().push(r);
        }
        let segs: Vec<Arc<SegmentReader>> = by_class
            .into_values()
            .map(|class_recs| {
                let (seg_bytes, _) =
                    SegmentWriter::write_to_vec(class_recs, WriterConfig::default()).unwrap();
                Arc::new(
                    SegmentReader::open_header(Arc::new(MemoryByteReader::new(seg_bytes))).unwrap(),
                )
            })
            .collect();
        let rbac = RbacScope::unrestricted();
        let scope = ScopeSet::unrestricted();
        let now_ms = base_ms + 1_000_000;

        let run_q = |q: &str| {
            let comp = compile_core_query(q, None, now_ms).unwrap();
            let cmds = extract_cmds(&nanosiem_core::query::parse_query(q).unwrap());
            execute_duckdb_pushdown(
                &comp.plan.scan_filter,
                &cmds,
                &segs,
                &[],
                None,
                None,
                &rbac,
                &scope,
                DuckDbConfig::default(),
                now_ms,
                None,
                None,
                comp.class_uid_hint,
                false,
                true,
                100,
            )
            .unwrap()
        };

        // 1. Exact m04 query: verify adapter targets Gear1PureRust AND pushdown uses
        //    single-pass 2-stage per-branch UNION ALL + spillable ROW_NUMBER() with ZERO
        //    `_stream_src AS MATERIALIZED`!
        let m04 = "* | stats count, dc(dst_endpoint.ip) as uniq_dst, dc(class_uid) as uniq_classes, \
                   values(dst_endpoint.port) as ports, min(time) as first_seen, max(time) as last_seen \
                   by src_endpoint.ip | where count >= 5 | sort -uniq_dst, -count | head 50";
        let comp = compile_core_query(m04, None, now_ms).unwrap();
        assert_eq!(
            comp.plan.gear,
            nano_spool::query::ExecutionGear::Gear1PureRust,
            "m04 must compile cleanly to Gear1PureRust (with transparent Gear-2 fallback)"
        );
        assert!(comp.post_stages.is_empty());

        let res = run_q(m04);
        assert!(
            !res.generated_sql.contains("\"_stream_src\" AS MATERIALIZED"),
            "m04 pushdown must NOT emit _stream_src AS MATERIALIZED: {}",
            res.generated_sql
        );
        assert!(
            res.generated_sql.contains("UNION ALL")
                && res.generated_sql.contains("ROW_NUMBER()"),
            "m04 pushdown must emit 2-stage spillable UNION ALL + ROW_NUMBER(): {}",
            res.generated_sql
        );
        assert_eq!(res.rows.len(), 3, "expected 10.1.0.1, NULL src, and 10.1.0.empty");
        assert_eq!(res.rows[0]["src_endpoint.ip"], json!("10.1.0.1"));
        assert_eq!(res.rows[0]["count"], json!(275));
        assert_eq!(res.rows[0]["uniq_dst"], json!(25));
        assert_eq!(res.rows[0]["uniq_classes"], json!(3));
        assert!(res.rows[0]["first_seen"].is_string(), "min(time) must format as RFC3339");
        assert!(res.rows[0]["last_seen"].is_string(), "max(time) must format as RFC3339");
        let mut expected_ports: Vec<String> = (1..=125).map(|p| p.to_string()).collect();
        expected_ports.sort();
        expected_ports.truncate(100);
        let got_ports: Vec<String> = res.rows[0]["ports"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert_eq!(got_ports, expected_ports);

        // Actual NULL group key (`src_endpoint.ip` absent -> null): count=6, uniq_dst=2, ports=["443","53"]
        assert!(
            res.rows[1].get("src_endpoint.ip").is_none()
                || res.rows[1]["src_endpoint.ip"].is_null()
                || res.rows[1]["src_endpoint.ip"] == json!(""),
            "row 1 must be NULL/empty src_endpoint.ip group: {:?}",
            res.rows[1]
        );
        assert_eq!(res.rows[1]["count"], json!(6));
        assert_eq!(res.rows[1]["uniq_dst"], json!(2));
        assert_eq!(res.rows[1]["ports"], json!(["443", "53"]));

        assert_eq!(res.rows[2]["src_endpoint.ip"], json!("10.1.0.empty"));
        assert_eq!(res.rows[2]["count"], json!(6));
        assert_eq!(res.rows[2]["uniq_dst"], json!(0));
        assert_eq!(res.rows[2]["uniq_classes"], json!(1));
        assert_eq!(res.rows[2]["ports"], json!([]));

        // 2. Timechart with multi-dc + values AND stale pre-existing `_time_bucket_ms`!
        let tc = "* | eval _time_bucket_ms = 0 | timechart span=1h count, dc(dst_endpoint.ip) as udst, values(class_uid) as classes";
        let res_tc = run_q(tc);
        assert!(!res_tc.generated_sql.contains("\"_stream_src\" AS MATERIALIZED"));
        assert!(
            res_tc.generated_sql.contains("UNION ALL")
                && res_tc.generated_sql.contains("ROW_NUMBER()")
        );
        assert_eq!(res_tc.rows.len(), 1);
        assert_eq!(res_tc.rows[0]["count"], json!(287));
        assert_eq!(res_tc.rows[0]["udst"], json!(27));
        assert_eq!(res_tc.rows[0]["classes"], json!(["3002", "4001", "4002", "4003"]));
        assert_ne!(
            res_tc.rows[0]["_time_bucket_ms"],
            json!(0),
            "timechart must recompute _time_bucket_ms instead of grouping on stale 0"
        );

        // 3. `bin _time span=1h | stats ... by _time` fusion with multi-dc + values!
        let bin_q = "* | bin _time span=1h | stats count, dc(dst_endpoint.ip) as udst, values(class_uid) as classes by _time";
        let res_bin = run_q(bin_q);
        assert!(!res_bin.generated_sql.contains("\"_stream_src\" AS MATERIALIZED"));
        assert_eq!(res_bin.rows.len(), 1);
        assert_eq!(res_bin.rows[0]["count"], json!(287));
        assert_eq!(res_bin.rows[0]["udst"], json!(27));

        // 4. `avg`, `range`, `earliest(time)`, `latest(time)`, `count(eval(...))`, and duplicate `by`!
        let rich_q = "* | stats count(eval(class_uid=4001)) as c4001, avg(traffic.bytes_out) as avg_b, range(traffic.bytes_out) as rng_b, earliest(time) as t0, latest(time) as t1, dc(dst_endpoint.ip) as udst, values(class_uid) as classes by src_endpoint.ip, src_endpoint.ip";
        let res_rich = run_q(rich_q);
        assert_eq!(res_rich.rows.len(), 3);
        let r1 = res_rich
            .rows
            .iter()
            .find(|r| r["src_endpoint.ip"] == json!("10.1.0.1"))
            .unwrap();
        assert_eq!(r1["c4001"], json!(175));
        assert_eq!(r1["rng_b"].as_f64(), Some(1240.0));
        assert!(r1["avg_b"].as_f64().unwrap() > 0.0);
        assert!(r1["t0"].is_string() && r1["t1"].is_string());

        // 5. Case 0 `by`-column shortcut: `dc(src_endpoint.ip)` + `values(src_endpoint.ip)` by `src_endpoint.ip`
        let case0_q = "* | stats count, dc(src_endpoint.ip) as u_src, values(src_endpoint.ip) as v_src by src_endpoint.ip";
        let res_c0 = run_q(case0_q);
        assert!(
            !res_c0.generated_sql.contains("_dc_stage1") && !res_c0.generated_sql.contains("UNION ALL"),
            "Case 0 by-column dc/values should skip 2-stage rewrite: {}",
            res_c0.generated_sql
        );
        let r_c0_1 = res_c0
            .rows
            .iter()
            .find(|r| r["src_endpoint.ip"] == json!("10.1.0.1"))
            .unwrap();
        assert_eq!(r_c0_1["u_src"], json!(1));
        assert_eq!(r_c0_1["v_src"], json!(["10.1.0.1"]));
        let r_c0_null = res_c0
            .rows
            .iter()
            .find(|r| {
                r.get("src_endpoint.ip").is_none()
                    || r["src_endpoint.ip"].is_null()
                    || r["src_endpoint.ip"] == json!("")
            })
            .unwrap();
        assert_eq!(r_c0_null["u_src"], json!(0));
        assert_eq!(r_c0_null["v_src"], json!([]));

        // 6. Internal prefix collision safety (P0 #1)!
        let col_q = "* | eval __nano_s2_b = 99, __nano_s2_dc_0 = \"fake\", __nano_s2_rn = 1000 | stats count, dc(dst_endpoint.ip) as udst, values(class_uid) as classes by __nano_s2_b, __nano_s2_dc_0";
        let res_col = run_q(col_q);
        assert_eq!(res_col.rows.len(), 1);
        assert_eq!(res_col.rows[0]["__nano_s2_b"].as_f64(), Some(99.0));
        assert_eq!(res_col.rows[0]["__nano_s2_dc_0"], json!("fake"));
        assert_eq!(res_col.rows[0]["count"], json!(287));
        assert_eq!(res_col.rows[0]["udst"], json!(27));

        // 7. `eventstats` P1 #4 edge cases:
        //    (a) alias == `by` stays 2-stage spillable and overwrites cleanly
        let ev_alias = "* | eventstats dc(dst_endpoint.ip) as src_endpoint.ip by src_endpoint.ip | sort -src_endpoint.ip | head 5";
        let res_ev_alias = run_q(ev_alias);
        assert_eq!(res_ev_alias.rows.len(), 5);
        assert!(
            res_ev_alias.generated_sql.contains("_dc_stage1"),
            "eventstats alias==by must still use 2-stage spillable companion CTE: {}",
            res_ev_alias.generated_sql
        );
        assert_eq!(res_ev_alias.rows[0]["src_endpoint.ip"], json!(25));
        //    (b) missing `by` column must NOT fail with Binder Error `l."nonexistent_col"`
        let ev_missing = "* | eventstats dc(dst_endpoint.ip) as udst, values(class_uid) as classes by nonexistent_col | head 3";
        let res_ev_missing = run_q(ev_missing);
        assert_eq!(res_ev_missing.rows.len(), 3);
        assert_eq!(res_ev_missing.rows[0]["udst"], json!(27));
        //    (c) duplicate `by` column + `__nano_s2_evagg_0` column collision
        let ev_dup = "* | eval __nano_s2_evagg_0 = \"keep\" | eventstats dc(dst_endpoint.ip) as udst by src_endpoint.ip, src_endpoint.ip | head 3";
        let res_ev_dup = run_q(ev_dup);
        assert_eq!(res_ev_dup.rows.len(), 3);
        assert_eq!(res_ev_dup.rows[0]["__nano_s2_evagg_0"], json!("keep"));

        // 8. Empty 0-row filtered input: global emits 1 zero row, grouped emits 0 rows!
        let empty_global = "class_uid=999999 | stats count, dc(dst_endpoint.ip) as udst, values(class_uid) as classes";
        let res_eg = run_q(empty_global);
        assert_eq!(res_eg.rows.len(), 1);
        assert_eq!(res_eg.rows[0]["count"], json!(0));
        assert_eq!(res_eg.rows[0]["udst"], json!(0));
        assert_eq!(res_eg.rows[0]["classes"], json!([]));

        let empty_grp = "class_uid=999999 | stats count, dc(dst_endpoint.ip) as udst, values(class_uid) as classes by src_endpoint.ip";
        let res_egrp = run_q(empty_grp);
        assert_eq!(res_egrp.rows.len(), 0);

        // 9. 1-stage fallback (`median` + multi-`dc` + `values` + `list` + wide `values(eval(raw_data))`):
        //    `values()` / `list()` MUST be capped at 100, wide expr MUST use `min(DISTINCT`, and
        //    `_stream_src AS MATERIALIZED` MUST NOT be emitted!
        let mix = "* | stats median(traffic.bytes_out) as med, dc(dst_endpoint.ip) as udst, dc(class_uid) as ucls, values(dst_endpoint.port) as ports, list(dst_endpoint.port) as port_list, values(eval(raw_data)) as raws by src_endpoint.ip | sort src_endpoint.ip";
        let res_mix = run_q(mix);
        assert!(!res_mix.generated_sql.contains("\"_stream_src\" AS MATERIALIZED"));
        assert!(
            res_mix.generated_sql.contains("list_slice(list(DISTINCT")
                && res_mix.generated_sql.contains("min(DISTINCT"),
            "1-stage fallback must use list_slice for narrow port and min(DISTINCT for wide eval(raw_data): {}",
            res_mix.generated_sql
        );
        assert_eq!(res_mix.rows.len(), 3);
        let r_mix_1 = res_mix
            .rows
            .iter()
            .find(|r| r["src_endpoint.ip"] == json!("10.1.0.1"))
            .unwrap();
        assert_eq!(r_mix_1["udst"], json!(25));
        assert_eq!(r_mix_1["ucls"], json!(3));
        assert_eq!(r_mix_1["ports"].as_array().unwrap().len(), 100);
        assert_eq!(r_mix_1["port_list"].as_array().unwrap().len(), 100);
        let r_mix_empty = res_mix
            .rows
            .iter()
            .find(|r| r["src_endpoint.ip"] == json!("10.1.0.empty"))
            .unwrap();
        assert_eq!(r_mix_empty["ports"], json!([]));
        assert_eq!(r_mix_empty["port_list"], json!([]));
    }

    #[test]
    fn astra_p1_19_pushdown_list_and_values_enforce_2048b_utf8_and_16kib_cell_cap() {
        use nano_spool::storage::{MemoryByteReader, SegmentReader, SegmentWriter, WriterConfig};
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion, RbacScope};
        use nanosiem_core::auth::ScopeSet;
        use nanosiem_core::query::{parse_query, Query};

        let now_ms: i64 = 1_767_600_000_000;
        let ascii_long = "M".repeat(4_096);
        let emoji_long = "🦀".repeat(1_000); // 4,000 UTF-8 bytes -> 512 emojis = 2,048 B
        let recs: Vec<OcsfRecord> = (0..10u64)
            .map(|i| {
                let ts = now_ms - 10_000 + (i as i64) * 1_000;
                OcsfRecord {
                    id: mint_uuidv8(ts, 4001, 1, i + 1),
                    event_time_ms: ts,
                    ingest_time_ms: ts + 5,
                    class_uid: 4001,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: 1,
                    source_type: "net".to_string(),
                    wire_bytes: 5_000,
                    payload: json!({
                        "class_uid": 4001,
                        "message": ascii_long,
                        "raw_data": format!("{i:02}_{emoji_long}"),
                    }),
                    matched_rule_ids: Vec::new(),
                }
            })
            .collect();
        let (bytes, _) = SegmentWriter::write_to_vec(
            recs,
            WriterConfig {
                segment_id: "seg_pushdown_p1_19".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let seg = Arc::new(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes))).unwrap(),
        );

        let mut stages = Vec::new();
        fn collect_cmds(q: &Query, out: &mut Vec<Command>) {
            if let Query::Piped { source, command } = q {
                collect_cmds(source, out);
                out.push(command.clone());
            }
        }
        let parsed = parse_query(
            "* | stats list(message) as ascii_list, list(raw_data) as utf8_list, values(raw_data) as utf8_vals by class_uid",
        )
        .unwrap();
        collect_cmds(&parsed, &mut stages);

        let res = execute_duckdb_pushdown(
            &FilterExpr::True,
            &stages,
            &[Arc::clone(&seg)],
            &[],
            None,
            None,
            &RbacScope::unrestricted(),
            &ScopeSet::unrestricted(),
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            None,
            false,
            false,
            100,
        )
        .unwrap();
        assert_eq!(res.rows.len(), 1);
        for field in ["ascii_list", "utf8_list", "utf8_vals"] {
            let items = res.rows[0][field].as_array().unwrap();
            assert_eq!(
                items.len(),
                7,
                "pushdown {field} must cap at 7 x 2048B items under 16 KiB cell limit, got {}",
                items.len()
            );
            let total_bytes: usize = items
                .iter()
                .enumerate()
                .map(|(idx, v)| v.as_str().unwrap().len() + if idx == 0 { 0 } else { 2 })
                .sum();
            assert!(total_bytes <= 16 * 1024);
            assert!(items.iter().all(|v| v.as_str().unwrap().len() <= 2048));
        }

        // P1-19 R2: Mixed `stats mode(device.hostname), list(message) by class_uid` must NEVER
        // build an unbounded `list(` before slicing — must use bounded streaming `arg_min(..., 100)`!
        let mut mixed_stages = Vec::new();
        let parsed_mix = parse_query(
            "* | stats mode(device.hostname) as top_host, list(message) as msgs, list(raw_data) as utf8_msgs by class_uid",
        )
        .unwrap();
        collect_cmds(&parsed_mix, &mut mixed_stages);
        let res_mix = execute_duckdb_pushdown(
            &FilterExpr::True,
            &mixed_stages,
            &[seg],
            &[],
            None,
            None,
            &RbacScope::unrestricted(),
            &ScopeSet::unrestricted(),
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            None,
            false,
            false,
            100,
        )
        .unwrap();
        assert!(
            !res_mix.generated_sql.contains("list_slice(list("),
            "mixed pushdown stats must NEVER emit unbounded list_slice(list(...)): {}",
            res_mix.generated_sql
        );
        assert!(
            res_mix.generated_sql.contains("arg_min("),
            "mixed pushdown list() must use bounded arg_min(..., 100): {}",
            res_mix.generated_sql
        );
        assert_eq!(res_mix.rows.len(), 1);
        for field in ["msgs", "utf8_msgs"] {
            let items = res_mix.rows[0][field].as_array().unwrap();
            assert_eq!(items.len(), 7, "mixed {field} must enforce 16 KiB UTF-8 byte cap");
            let total_bytes: usize = items
                .iter()
                .enumerate()
                .map(|(idx, v)| v.as_str().unwrap().len() + if idx == 0 { 0 } else { 2 })
                .sum();
            assert!(total_bytes <= 16 * 1024);
            assert!(items.iter().all(|v| v.as_str().unwrap().len() <= 2048));
        }
    }

    #[test]
    fn astra_p2_09_r2_federated_raw_no_first_row_exemption() {
        use nano_spool::storage::{
            ColdTierConfig, MemoryByteReader, ObjectStore, SegmentReader, SegmentWriter,
            WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion, RbacScope};
        use nanosiem_core::auth::ScopeSet;

        let dir = std::env::temp_dir().join(format!(
            "astra_p2_09_r2_{}_{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let obj_dir = dir.join("obj");
        let cache_dir = dir.join("cache");
        std::fs::create_dir_all(&obj_dir).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();
        let cold_cfg = ColdTierConfig::local(&obj_dir, 1, 90)
            .with_format(nano_spool::storage::ColdTierFormat::Parquet);
        let store: Arc<dyn ObjectStore> = cold_cfg.build_object_store().unwrap().unwrap();

        let now_ms: i64 = 1_768_600_000_000;
        let wide_msg = "M".repeat(200 * 1024);
        let recs = vec![OcsfRecord {
            id: mint_uuidv8(now_ms, 4001, 1, 1),
            event_time_ms: now_ms,
            ingest_time_ms: now_ms + 5,
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "netflow".to_string(),
            payload: json!({
                "class_uid": 4001,
                "message": wide_msg,
            }),
            wire_bytes: 205_000,
            matched_rule_ids: Vec::new(),
        }];
        let (bytes, _) = SegmentWriter::write_to_vec(
            recs,
            WriterConfig {
                segment_id: "seg_p2_09_wide".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        let seg = Arc::new(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes))).unwrap(),
        );

        let err = execute_single_pass_federated_raw_inner(
            &FilterExpr::True,
            std::slice::from_ref(&seg),
            &[],
            &store,
            &cache_dir,
            &RbacScope::unrestricted(),
            &ScopeSet::unrestricted(),
            DuckDbConfig::default(),
            None,
            None,
            Some(4001),
            10,
            false,
            60_000,
            None,
            None,
            SearchLane::Interactive,
            None,
            Some(128 * 1024),
        )
        .expect_err("P2-09: oversized rank-#1 row must fail explicitly under 128 KiB cap with NO first-row exemption");
        assert!(
            err.contains("Result byte limit exceeded"),
            "unexpected error: {err}"
        );

        let ok = execute_single_pass_federated_raw_inner(
            &FilterExpr::True,
            std::slice::from_ref(&seg),
            &[],
            &store,
            &cache_dir,
            &RbacScope::unrestricted(),
            &ScopeSet::unrestricted(),
            DuckDbConfig::default(),
            None,
            None,
            Some(4001),
            10,
            false,
            60_000,
            None,
            None,
            SearchLane::Interactive,
            None,
            Some(1024 * 1024),
        )
        .expect("same row must succeed when byte cap accommodates it");
        assert_eq!(ok.rows.len(), 1);
        assert!(!ok.bytes_truncated);
        assert_eq!(ok.rows[0]["message"].as_str().unwrap().len(), 200 * 1024);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn astra_new_p1_07_r2_byte_stop_never_promotes_older_hot_and_rejects_empty_paged_eventstats() {
        use nano_spool::storage::{
            run_cold_tier_cycle_coordinated, write_segment_atomic_with_sidecar, ColdTierConfig,
            ColdTierOptions, ManifestCoordinator, ManifestSegmentEntry, MemoryByteReader,
            ObjectStore, SegmentReader, SegmentWriter, WriterConfig, TIER_L2,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion, RbacScope};
        use nanosiem_core::auth::ScopeSet;
        use nanosiem_core::query::{parse_query, Query};

        let dir = std::env::temp_dir().join(format!(
            "astra_new_p1_07_r2_{}_{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let data_dir = dir.join("data");
        let obj_dir = dir.join("obj");
        let cache_dir = dir.join("cache");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&obj_dir).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();

        let cold_cfg = ColdTierConfig::local(&obj_dir, 1, 90)
            .with_format(nano_spool::storage::ColdTierFormat::Parquet);
        let store: Arc<dyn ObjectStore> = cold_cfg.build_object_store().unwrap().unwrap();
        let coord = ManifestCoordinator::open(&data_dir).unwrap();
        let rbac = RbacScope::unrestricted();
        let scope = ScopeSet::unrestricted();

        let now_ms: i64 = 1_768_700_000_000;
        let wide_msg = "C".repeat(200 * 1024);

        // (a) Cold newest row is 200 KiB; hot older row is tiny. Under 128 KiB cap + fetch_k=1,
        //     federated raw search MUST fail closed rather than silently promoting the older hot row!
        let cold_a_recs = vec![OcsfRecord {
            id: mint_uuidv8(now_ms, 4001, 1, 10),
            event_time_ms: now_ms,
            ingest_time_ms: now_ms + 5,
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "netflow".to_string(),
            payload: json!({
                "class_uid": 4001,
                "device": { "hostname": "cold-host" },
                "src_endpoint": { "ip": "10.0.0.1" },
                "actor": { "user": { "name": "cold_newest_wide" } },
                "message": wide_msg,
            }),
            wire_bytes: 205_000,
            matched_rule_ids: Vec::new(),
        }];
        let (cold_a_meta, _) = write_segment_atomic_with_sidecar(
            data_dir.join("seg_cold_a.seg"),
            cold_a_recs,
            WriterConfig {
                segment_id: "seg_cold_a".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&cold_a_meta, "seg_cold_a.seg".into(), TIER_L2),
                None,
            )
            .unwrap();
        let rep = run_cold_tier_cycle_coordinated(
            &coord,
            &cold_cfg,
            store.as_ref(),
            &ColdTierOptions::from_config(&cold_cfg, 0),
            now_ms + 10 * 86_400_000,
        )
        .unwrap();
        assert_eq!(rep.segments_tiered, 1);
        let cold_a_refs = coord.snapshot().cold_segments.clone();

        let hot_older_recs = vec![OcsfRecord {
            id: mint_uuidv8(now_ms - 10_000, 4001, 1, 20),
            event_time_ms: now_ms - 10_000,
            ingest_time_ms: now_ms - 9_995,
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "netflow".to_string(),
            payload: json!({
                "class_uid": 4001,
                "actor": { "user": { "name": "hot_older_small" } },
                "message": "tiny-hot-msg",
            }),
            wire_bytes: 180,
            matched_rule_ids: Vec::new(),
        }];
        let (hot_bytes, _) = SegmentWriter::write_to_vec(
            hot_older_recs,
            WriterConfig {
                segment_id: "seg_hot_older".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        let hot_seg = Arc::new(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(hot_bytes))).unwrap(),
        );

        let err_a = execute_single_pass_federated_raw_inner(
            &FilterExpr::True,
            std::slice::from_ref(&hot_seg),
            &cold_a_refs,
            &store,
            &cache_dir,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            None,
            None,
            Some(4001),
            1,
            false,
            60_000,
            None,
            None,
            SearchLane::Interactive,
            None,
            Some(128 * 1024),
        )
        .expect_err("NEW-P1-07: byte-stopped cold rank #1 must NEVER silently promote older hot row");
        assert!(
            err_a.contains("Result byte limit exceeded"),
            "unexpected error: {err_a}"
        );

        // (b) Partial cold truncation (`fetch_k = 2`): cold has 1 small newest row + 1 wide 200 KiB
        //     second-newest row; hot has 1 older small row. Must return ONLY the certified cold row
        //     with `truncated && bytes_truncated` and NEVER promote the older hot row into rank #2!
        let data_dir_b = dir.join("data_b");
        std::fs::create_dir_all(&data_dir_b).unwrap();
        let coord_b = ManifestCoordinator::open(&data_dir_b).unwrap();
        let cold_b_recs = vec![
            OcsfRecord {
                id: mint_uuidv8(now_ms, 4001, 1, 30),
                event_time_ms: now_ms,
                ingest_time_ms: now_ms + 5,
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "netflow".to_string(),
                payload: json!({
                    "class_uid": 4001,
                    "actor": { "user": { "name": "cold_1_small" } },
                    "message": "small-cold-winner",
                }),
                wire_bytes: 180,
                matched_rule_ids: Vec::new(),
            },
            OcsfRecord {
                id: mint_uuidv8(now_ms - 2_000, 4001, 1, 31),
                event_time_ms: now_ms - 2_000,
                ingest_time_ms: now_ms - 1_995,
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "netflow".to_string(),
                payload: json!({
                    "class_uid": 4001,
                    "actor": { "user": { "name": "cold_2_wide" } },
                    "message": wide_msg,
                }),
                wire_bytes: 205_000,
                matched_rule_ids: Vec::new(),
            },
        ];
        let (cold_b_meta, _) = write_segment_atomic_with_sidecar(
            data_dir_b.join("seg_cold_b.seg"),
            cold_b_recs,
            WriterConfig {
                segment_id: "seg_cold_b".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord_b
            .commit_segment(
                ManifestSegmentEntry::from_meta(&cold_b_meta, "seg_cold_b.seg".into(), TIER_L2),
                None,
            )
            .unwrap();
        let rep_b = run_cold_tier_cycle_coordinated(
            &coord_b,
            &cold_cfg,
            store.as_ref(),
            &ColdTierOptions::from_config(&cold_cfg, 0),
            now_ms + 10 * 86_400_000,
        )
        .unwrap();
        assert_eq!(rep_b.segments_tiered, 1);
        let cold_b_refs = coord_b.snapshot().cold_segments.clone();

        let partial = execute_single_pass_federated_raw_inner(
            &FilterExpr::True,
            std::slice::from_ref(&hot_seg),
            &cold_b_refs,
            &store,
            &cache_dir,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            None,
            None,
            Some(4001),
            2,
            false,
            60_000,
            None,
            None,
            SearchLane::Interactive,
            None,
            Some(128 * 1024),
        )
        .expect("partial cold truncation with a valid rank-#1 cold row should return certified prefix");
        assert_eq!(
            partial.rows.len(),
            1,
            "older hot row must NOT be promoted ahead of dropped cold row #2: {:?}",
            partial.rows
        );
        assert_eq!(partial.rows[0]["actor.user.name"], json!("cold_1_small"));
        assert!(partial.truncated, "partial federated result must set truncated");
        assert!(
            partial.bytes_truncated,
            "partial federated result must set bytes_truncated"
        );

        // (c) Non-aggregating paged pushdown (`eventstats ... | table message`) with 1 wide match
        //     under 128 KiB cap must return explicit error (NEVER 0 rows with no warning!) on BOTH
        //     hot-only AND cold-only!
        let mut stages = Vec::new();
        fn collect_cmds(q: &Query, out: &mut Vec<Command>) {
            if let Query::Piped { source, command } = q {
                collect_cmds(source, out);
                out.push(command.clone());
            }
        }
        let parsed = parse_query(
            "* | eventstats mode(device.hostname) as top_host by src_endpoint.ip | table message",
        )
        .unwrap();
        collect_cmds(&parsed, &mut stages);

        // Cold-only:
        let err_cold_ev = execute_duckdb_pushdown_inner_paged(
            &FilterExpr::True,
            &stages,
            &[],
            &cold_a_refs,
            Some(&store),
            Some(&cache_dir),
            &rbac,
            &scope,
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            Some(4001),
            true,
            false,
            50,
            None,
            SearchLane::Interactive,
            None,
            LateMatMode::Auto,
            0,
            Some(128 * 1024),
        )
        .expect_err("NEW-P1-07: cold-only paged eventstats with 0 rows fitting byte cap must fail loudly");
        assert!(
            err_cold_ev.contains("Result byte limit exceeded"),
            "unexpected error: {err_cold_ev}"
        );

        // Hot-only:
        let (hot_wide_bytes, _) = SegmentWriter::write_to_vec(
            vec![OcsfRecord {
                id: mint_uuidv8(now_ms, 4001, 1, 99),
                event_time_ms: now_ms,
                ingest_time_ms: now_ms + 5,
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "netflow".to_string(),
                payload: json!({
                    "class_uid": 4001,
                    "device": { "hostname": "hot-host" },
                    "src_endpoint": { "ip": "10.0.0.1" },
                    "message": wide_msg,
                }),
                wire_bytes: 205_000,
                matched_rule_ids: Vec::new(),
            }],
            WriterConfig {
                segment_id: "seg_hot_wide_ev".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        let hot_wide_seg = Arc::new(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(hot_wide_bytes))).unwrap(),
        );
        let err_hot_ev = execute_duckdb_pushdown_inner_paged(
            &FilterExpr::True,
            &stages,
            std::slice::from_ref(&hot_wide_seg),
            &[],
            None,
            None,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            Some(4001),
            true,
            false,
            50,
            None,
            SearchLane::Interactive,
            None,
            LateMatMode::Auto,
            0,
            Some(128 * 1024),
        )
        .expect_err("NEW-P1-07: hot-only paged eventstats with 0 rows fitting byte cap must fail loudly");
        assert!(
            err_hot_ev.contains("Result byte limit exceeded"),
            "unexpected error: {err_hot_ev}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn astra_new_p1_08_r2_select_all_cold_schema_discovery_independent_of_byte_cap() {
        use nano_spool::storage::{
            run_cold_tier_cycle_coordinated, write_segment_atomic_with_sidecar, ColdTierConfig,
            ColdTierOptions, ManifestCoordinator, ManifestSegmentEntry, ObjectStore, WriterConfig,
            TIER_L2,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion, RbacScope};
        use nanosiem_core::auth::ScopeSet;
        use nanosiem_core::query::{parse_query, Query};

        let dir = std::env::temp_dir().join(format!(
            "astra_new_p1_08_r2_{}_{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let data_dir = dir.join("data");
        let obj_dir = dir.join("obj");
        let cache_dir = dir.join("cache");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&obj_dir).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();

        let cold_cfg = ColdTierConfig::local(&obj_dir, 1, 90)
            .with_format(nano_spool::storage::ColdTierFormat::Parquet);
        let store: Arc<dyn ObjectStore> = cold_cfg.build_object_store().unwrap().unwrap();
        let coord = ManifestCoordinator::open(&data_dir).unwrap();
        let rbac = RbacScope::unrestricted();
        let scope = ScopeSet::unrestricted();

        let now_ms: i64 = 1_768_800_000_000;
        let wide_msg = "W".repeat(200 * 1024);
        let recs = vec![OcsfRecord {
            id: mint_uuidv8(now_ms, 4001, 1, 1),
            event_time_ms: now_ms,
            ingest_time_ms: now_ms + 5,
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "netflow".to_string(),
            payload: json!({
                "class_uid": 4001,
                "device": { "hostname": "edge-01" },
                "src_endpoint": { "ip": "10.9.8.7" },
                "message": wide_msg,
                "unmapped": { "custom_wide_tag": "keep-me" },
            }),
            wire_bytes: 205_000,
            matched_rule_ids: Vec::new(),
        }];
        let (cold_meta, _) = write_segment_atomic_with_sidecar(
            data_dir.join("seg_cold_p1_08.seg"),
            recs,
            WriterConfig {
                segment_id: "seg_cold_p1_08".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&cold_meta, "seg_cold_p1_08.seg".into(), TIER_L2),
                None,
            )
            .unwrap();
        let rep = run_cold_tier_cycle_coordinated(
            &coord,
            &cold_cfg,
            store.as_ref(),
            &ColdTierOptions::from_config(&cold_cfg, 0),
            now_ms + 10 * 86_400_000,
        )
        .unwrap();
        assert_eq!(rep.segments_tiered, 1);
        let cold_refs = coord.snapshot().cold_segments.clone();

        // 1. Metadata + arrow-stream schema probe must discover BOTH promoted (`message`) AND
        //    unpromoted (`unmapped.custom_wide_tag`) columns with zero dependency on byte caps.
        let mut req_cols: BTreeSet<String> = BTreeSet::new();
        req_cols.insert("device.hostname".to_string());
        req_cols.insert("src_endpoint.ip".to_string());
        let (probed_types, extra_cols) = probe_cold_parquet_schema(
            &FilterExpr::True,
            &cold_refs,
            &store,
            &cache_dir,
            &rbac,
            &DuckDbConfig::default(),
            SearchLane::Interactive,
            None,
            None,
            Some(4001),
            true,
            false,
            &req_cols,
            None,
        )
        .expect("cold Parquet schema discovery must succeed");
        assert!(
            probed_types.contains_key("message") && extra_cols.contains("message"),
            "metadata schema probe must discover unreferenced wide column `message`: types={:?}, extra={:?}",
            probed_types.keys().collect::<Vec<_>>(),
            extra_cols
        );
        assert!(
            extra_cols.contains("unmapped.custom_wide_tag"),
            "arrow-only unpromoted schema probe must discover `unmapped.custom_wide_tag`: extra={:?}",
            extra_cols
        );

        // 2. Full `SELECT *` `eventstats` pushdown (NO `| table`) under 128 KiB cap:
        //    MUST NEVER return the row with `message` silently stripped — must reject with
        //    Result byte limit exceeded!
        let mut stages = Vec::new();
        fn collect_cmds(q: &Query, out: &mut Vec<Command>) {
            if let Query::Piped { source, command } = q {
                collect_cmds(source, out);
                out.push(command.clone());
            }
        }
        let parsed =
            parse_query("* | eventstats mode(device.hostname) as top_host by src_endpoint.ip")
                .unwrap();
        collect_cmds(&parsed, &mut stages);

        let capped_err = execute_duckdb_pushdown_inner_paged(
            &FilterExpr::True,
            &stages,
            &[],
            &cold_refs,
            Some(&store),
            Some(&cache_dir),
            &rbac,
            &scope,
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            Some(4001),
            true,
            false,
            50,
            None,
            SearchLane::Interactive,
            None,
            LateMatMode::Auto,
            0,
            Some(128 * 1024),
        )
        .expect_err("NEW-P1-08: 128 KiB cap must reject oversized row rather than returning it with `message` stripped");
        assert!(
            capped_err.contains("Result byte limit exceeded"),
            "unexpected error: {capped_err}"
        );

        // 3. Same `SELECT *` `eventstats` pushdown under a 2 MiB cap: returns the complete row
        //    WITH `message` (200 KiB), `top_host`, and `unmapped.custom_wide_tag` intact!
        let uncapped = execute_duckdb_pushdown_inner_paged(
            &FilterExpr::True,
            &stages,
            &[],
            &cold_refs,
            Some(&store),
            Some(&cache_dir),
            &rbac,
            &scope,
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            Some(4001),
            true,
            false,
            50,
            None,
            SearchLane::Interactive,
            None,
            LateMatMode::Auto,
            0,
            Some(2 * 1024 * 1024),
        )
        .expect("uncapped cold-only SELECT * eventstats must preserve all columns");
        assert_eq!(uncapped.rows.len(), 1);
        assert_eq!(uncapped.rows[0]["top_host"], json!("edge-01"));
        assert_eq!(
            uncapped.rows[0]["message"].as_str().map(str::len),
            Some(200 * 1024),
            "unreferenced wide `message` column must be preserved in SELECT * eventstats"
        );
        assert_eq!(
            uncapped.rows[0]["unmapped.custom_wide_tag"],
            json!("keep-me")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn astra_p2_10_r2_sub_gib_federated_executor_budget_256_and_512_mib() {
        use nano_spool::query::gear2_duckdb::DuckDbExecutor;
        use nano_spool::sizing::{
            parse_human_memory_mib, resolve_auto_sized_config, ContainerResourceProfile,
        };

        let empty_env = |_: &str| -> Option<String> { None };
        for mem_mib in [256u64, 512u64] {
            let profile = ContainerResourceProfile {
                memory_bytes: mem_mib * 1024 * 1024,
                memory_from_cgroup: true,
                effective_cpus: 2,
                cpus_from_cgroup: true,
            };
            let cfg = resolve_auto_sized_config(profile, &empty_env);
            let max_allowed = (mem_mib * 60) / 100;
            assert!(
                cfg.worst_case_total_budgeted_mib() <= max_allowed,
                "{mem_mib} MiB worst-case memory {} MiB exceeded 60% ({max_allowed} MiB)",
                cfg.worst_case_total_budgeted_mib()
            );
            assert_eq!(
                cfg.worst_case_combined_federated_duckdb_mib(),
                cfg.worst_case_combined_duckdb_mib(),
                "{mem_mib} MiB federated split must charge BOTH executors against the single slot budget"
            );

            let lane_slots = [
                ("interactive", cfg.duckdb_memory_limit_mib),
                ("priority0", cfg.duckdb_memory_limit_mib),
                ("heavy", cfg.bg_duckdb_memory_limit_mib),
            ];
            let mut simultaneous_federated_mib = 0u64;
            for (lane_name, slot_mib) in lane_slots {
                let slot_str = nano_spool::sizing::format_duckdb_memory_limit(slot_mib);
                let (outer_str, cold_str) = split_duckdb_memory_limit(&slot_str);
                let outer_mib =
                    parse_human_memory_mib(&outer_str).expect("outer split limit must parse");
                let cold_mib =
                    parse_human_memory_mib(&cold_str).expect("cold split limit must parse");
                assert_eq!(
                    outer_mib + cold_mib,
                    slot_mib,
                    "{mem_mib} MiB {lane_name} slot {slot_mib} MiB split ({outer_str} + {cold_str}) must not exceed slot budget"
                );
                assert!(
                    outer_mib < 64 && cold_mib < 64,
                    "{mem_mib} MiB {lane_name} split ({outer_str}, {cold_str}) must NEVER inflate to 64MB floor"
                );
                simultaneous_federated_mib += outer_mib + cold_mib;

                // Prove live DuckDB executor checkout succeeds at the actual split sub-GiB limits!
                let outer_exec = DuckDbExecutor::open(DuckDbConfig {
                    memory_limit: outer_str.clone(),
                    threads: 1,
                    ..Default::default()
                })
                .unwrap_or_else(|e| panic!("outer DuckDB open failed at {outer_str}: {e}"));
                let cold_exec = DuckDbExecutor::open(DuckDbConfig {
                    memory_limit: cold_str.clone(),
                    threads: 1,
                    ..Default::default()
                })
                .unwrap_or_else(|e| panic!("cold DuckDB open failed at {cold_str}: {e}"));
                let r1 = outer_exec
                    .query_arrow_batches_limited("SELECT 1 AS ok", 10)
                    .expect("outer query must succeed");
                let r2 = cold_exec
                    .query_arrow_batches_limited("SELECT 2 AS ok", 10)
                    .expect("cold query must succeed");
                assert_eq!(r1.iter().map(|b| b.num_rows()).sum::<usize>(), 1);
                assert_eq!(r2.iter().map(|b| b.num_rows()).sum::<usize>(), 1);
            }
            const MIB: u64 = 1024 * 1024;
            let live_combined_total = simultaneous_federated_mib
                + cfg
                    .worst_case_active_duckdb_slots()
                    .saturating_mul((cfg.gear2_max_result_bytes as u64).div_ceil(MIB))
                + (cfg.reader_cache_max_bytes as u64).div_ceil(MIB)
                + (cfg.stripe_filter_cache_bytes as u64).div_ceil(MIB);
            assert!(
                live_combined_total <= max_allowed,
                "{mem_mib} MiB simultaneous 3-lane federated executors ({simultaneous_federated_mib} MiB) + buffers + caches = {live_combined_total} MiB > 60% ({max_allowed} MiB)"
            );
        }
    }

    /// R2-10 (P1): Real DuckDB pushdown of
    /// `* | sort -event_time_ms | stats mode(device.hostname), list(message) by class_uid`
    /// over `m1..m101` MUST return `["m101", "m100", ..., "m2"]` (exact descending input order!),
    /// NOT the reversed `["m1", ..., "m100"]` produced by `arg_min(message, event_time_ms, 100)`.
    /// Also verifies ascending sort, tied timestamps with secondary sort, and empty/NULL filtering.
    #[test]
    fn astra_r3_r2_10_pushdown_list_preserves_descending_order_m101_to_m2() {
        use nano_spool::storage::{MemoryByteReader, SegmentReader, SegmentWriter, WriterConfig};
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion, RbacScope};
        use nanosiem_core::auth::ScopeSet;
        use nanosiem_core::query::{parse_query, Query};

        fn collect_cmds(q: &Query, out: &mut Vec<Command>) {
            if let Query::Piped { source, command } = q {
                collect_cmds(source, out);
                out.push(command.clone());
            }
        }

        let base_ms: i64 = 1_769_200_000_000;
        let mut recs = Vec::with_capacity(101);
        for i in 1..=101i64 {
            let ts = base_ms + i * 1_000;
            let host = if i % 3 == 0 { "edge-a" } else { "edge-b" };
            let payload = json!({
                "class_uid": 4001,
                "time": ts,
                "device": { "hostname": host },
                "message": format!("m{i}"),
            });
            recs.push(OcsfRecord {
                id: mint_uuidv8(ts, 4001, 1, i as u64),
                event_time_ms: ts,
                ingest_time_ms: ts + 5,
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "netflow".to_string(),
                wire_bytes: payload.to_string().len(),
                payload,
                matched_rule_ids: Vec::new(),
            });
        }
        let (seg_bytes, _) = SegmentWriter::write_to_vec(
            recs,
            WriterConfig {
                segment_id: "seg_r2_10_list".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        let seg = Arc::new(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(seg_bytes))).unwrap(),
        );
        let rbac = RbacScope::unrestricted();
        let scope = ScopeSet::unrestricted();

        // 1. Exact Astra repro query: descending sort -> MUST return `["m101", ..., "m2"]`!
        let q_desc =
            "* | sort -event_time_ms | stats mode(device.hostname) as top_host, list(message) as msgs by class_uid";
        let mut cmds_desc = Vec::new();
        collect_cmds(&parse_query(q_desc).unwrap(), &mut cmds_desc);
        let res_desc = execute_duckdb_pushdown(
            &FilterExpr::True,
            &cmds_desc,
            std::slice::from_ref(&seg),
            &[],
            None,
            None,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            base_ms + 200_000,
            None,
            None,
            Some(4001),
            false,
            false,
            50,
        )
        .expect("descending sort + stats mode + list pushdown must succeed");
        assert!(
            res_desc.generated_sql.contains("ROW_NUMBER() OVER ()")
                && res_desc.generated_sql.contains("arg_min("),
            "R2-10: pushdown list() must use ROW_NUMBER() OVER () ordinal with bounded arg_min: {}",
            res_desc.generated_sql
        );
        assert_eq!(res_desc.rows.len(), 1);
        assert_eq!(res_desc.rows[0]["top_host"], json!("edge-b"));
        let expected_desc: Vec<Value> = (2..=101).rev().map(|i| json!(format!("m{i}"))).collect();
        assert_eq!(
            res_desc.rows[0]["msgs"],
            Value::Array(expected_desc),
            "R2-10: descending sort + list(message) MUST return m101..m2 in exact descending order!"
        );

        // 2. Ascending sort -> MUST return `["m1", ..., "m100"]`!
        let q_asc =
            "* | sort +event_time_ms | stats mode(device.hostname) as top_host, list(message) as msgs by class_uid";
        let mut cmds_asc = Vec::new();
        collect_cmds(&parse_query(q_asc).unwrap(), &mut cmds_asc);
        let res_asc = execute_duckdb_pushdown(
            &FilterExpr::True,
            &cmds_asc,
            std::slice::from_ref(&seg),
            &[],
            None,
            None,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            base_ms + 200_000,
            None,
            None,
            Some(4001),
            false,
            false,
            50,
        )
        .expect("ascending sort + stats mode + list pushdown must succeed");
        let expected_asc: Vec<Value> = (1..=100).map(|i| json!(format!("m{i}"))).collect();
        assert_eq!(
            res_asc.rows[0]["msgs"],
            Value::Array(expected_asc),
            "R2-10: ascending sort + list(message) MUST return m1..m100 in exact ascending order!"
        );

        // 3. Tied timestamps + secondary descending sort + missing/empty messages!
        let mut tie_recs = Vec::new();
        for (idx, (rank_num, msg_opt)) in [
            (10i64, Some("first")),
            (20, Some("")),
            (30, None),
            (40, Some("fourth")),
            (50, Some("fifth")),
        ]
        .into_iter()
        .enumerate()
        {
            let mut payload = json!({
                "class_uid": 4001,
                "time": base_ms,
                "status_id": rank_num,
            });
            if let Some(m) = msg_opt {
                payload["message"] = json!(m);
            }
            tie_recs.push(OcsfRecord {
                id: mint_uuidv8(base_ms, 4001, 1, 500 + idx as u64),
                event_time_ms: base_ms,
                ingest_time_ms: base_ms + 5,
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "netflow".to_string(),
                wire_bytes: payload.to_string().len(),
                payload,
                matched_rule_ids: Vec::new(),
            });
        }
        let (tie_bytes, _) = SegmentWriter::write_to_vec(
            tie_recs,
            WriterConfig {
                segment_id: "seg_r2_10_ties".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        let tie_seg = Arc::new(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(tie_bytes))).unwrap(),
        );
        let q_tie = "* | sort -status_id | stats list(message) as msgs by class_uid";
        let mut cmds_tie = Vec::new();
        collect_cmds(&parse_query(q_tie).unwrap(), &mut cmds_tie);
        let res_tie = execute_duckdb_pushdown(
            &FilterExpr::True,
            &cmds_tie,
            std::slice::from_ref(&tie_seg),
            &[],
            None,
            None,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            base_ms + 200_000,
            None,
            None,
            Some(4001),
            false,
            false,
            50,
        )
        .unwrap();
        assert_eq!(
            res_tie.rows[0]["msgs"],
            json!(["fifth", "fourth", "first"]),
            "R2-10: tied event_time_ms + NULL/empty messages must preserve exact secondary sort order"
        );
    }

    /// NEW-P1-07: Exact Astra counterexample!
    /// - Cold File A (`max_ts = t300`): non-matching row at `t300` (`status_id = 0`), tiny match at
    ///   `t100` (`status_id = 1`), wide 200 KiB match at `t50` (`status_id = 1`).
    /// - Cold File B (`max_ts = t200`): tiny match at `t200` (`status_id = 1`).
    /// - Hot: tiny matches at `t150` and `t125` (`status_id = 1`).
    /// - Query: `status_id = 1`, `fetch_k = 2`, 128 KiB byte cap!
    /// File A scans first (because `max_ts = t300 > t200`), returns `t100`, hits the 128 KiB cap on
    /// `t50`, and stops widening before File B (`t200`). Because unscanned File B has `max_ts = t200`
    /// which outranks Hot's top-2 leaders `[t150, t125]`, the federated merge MUST NOT certify
    /// `bytes_truncated = false` — it MUST set `truncated = true`, `bytes_truncated = true`, AND
    /// `ranking_incomplete_byte_cap = true`!
    /// Conversely, when Hot has matches `[t250, t225]` strictly newer than `unscanned_max = t200`,
    /// Hot's top-2 mathematically outrank File B and certify `ranking_incomplete_byte_cap = false`!
    #[test]
    fn astra_r3_new_p1_07_byte_truncated_cold_file_a_does_not_certify_ranking_over_unscanned_file_b() {
        use nano_spool::storage::{
            run_cold_tier_cycle_coordinated, write_segment_atomic_with_sidecar, ColdTierConfig,
            ColdTierOptions, ManifestCoordinator, ManifestSegmentEntry, MemoryByteReader,
            ObjectStore, SegmentReader, SegmentWriter, WriterConfig, TIER_L2,
        };
        use nano_spool::types::{CmpOp, mint_uuidv8, OcsfRecord, OcsfVersion, RbacScope};
        use nanosiem_core::auth::ScopeSet;

        let dir = std::env::temp_dir().join(format!(
            "astra_r3_new_p1_07_{}_{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let data_dir = dir.join("data");
        let obj_dir = dir.join("obj");
        let cache_dir = dir.join("cache");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&obj_dir).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();

        let cold_cfg = ColdTierConfig::local(&obj_dir, 1, 90)
            .with_format(nano_spool::storage::ColdTierFormat::Parquet);
        let store: Arc<dyn ObjectStore> = cold_cfg.build_object_store().unwrap().unwrap();
        let coord = ManifestCoordinator::open(&data_dir).unwrap();
        let rbac = RbacScope::unrestricted();
        let scope = ScopeSet::unrestricted();

        let base_ms: i64 = 1_769_300_000_000;
        let t50 = base_ms + 50_000;
        let t100 = base_ms + 100_000;
        let t125 = base_ms + 125_000;
        let t150 = base_ms + 150_000;
        let t200 = base_ms + 200_000;
        let t225 = base_ms + 225_000;
        let t250 = base_ms + 250_000;
        let t300 = base_ms + 300_000;
        let wide_200k = "B".repeat(200 * 1024);

        let mk_rec = |ts: i64, status_id: i64, msg: &str, rand_id: u64| OcsfRecord {
            id: mint_uuidv8(ts, 4001, 1, rand_id),
            event_time_ms: ts,
            ingest_time_ms: ts + 5,
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "netflow".to_string(),
            wire_bytes: msg.len() + 128,
            payload: json!({
                "class_uid": 4001,
                "time": ts,
                "status_id": status_id,
                "message": msg,
            }),
            matched_rule_ids: Vec::new(),
        };

        // Cold File A (`max_ts = t300`): non-match t300, tiny match t100, wide 200 KiB match t50!
        let (meta_a, _) = write_segment_atomic_with_sidecar(
            data_dir.join("seg_cold_file_a.seg"),
            vec![
                mk_rec(t300, 0, "nonmatch-t300", 1),
                mk_rec(t100, 1, "tiny-match-t100", 2),
                mk_rec(t50, 1, &wide_200k, 3),
            ],
            WriterConfig {
                segment_id: "seg_cold_file_a".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta_a, "seg_cold_file_a.seg".into(), TIER_L2),
                None,
            )
            .unwrap();

        // Cold File B (`max_ts = t200`): tiny match at t200 (outranks Hot t150 & t125)!
        let (meta_b, _) = write_segment_atomic_with_sidecar(
            data_dir.join("seg_cold_file_b.seg"),
            vec![mk_rec(t200, 1, "tiny-match-t200", 4)],
            WriterConfig {
                segment_id: "seg_cold_file_b".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta_b, "seg_cold_file_b.seg".into(), TIER_L2),
                None,
            )
            .unwrap();

        let tier_rep = run_cold_tier_cycle_coordinated(
            &coord,
            &cold_cfg,
            store.as_ref(),
            &ColdTierOptions::from_config(&cold_cfg, 0),
            t300 + 10 * 86_400_000,
        )
        .unwrap();
        assert_eq!(tier_rep.segments_tiered, 2);
        let cold_refs = coord.snapshot().cold_segments.clone();
        assert_eq!(cold_refs.len(), 2);

        let filter = FilterExpr::Compare {
            field: "status_id".to_string(),
            op: CmpOp::Eq,
            value: "1".to_string(),
        };

        // 1. Astra counterexample: Hot has tiny matches at `t150` and `t125` (< File B's `t200`)!
        let (hot_bytes, _) = SegmentWriter::write_to_vec(
            vec![
                mk_rec(t150, 1, "hot-match-t150", 5),
                mk_rec(t125, 1, "hot-match-t125", 6),
            ],
            WriterConfig {
                segment_id: "seg_hot_lower".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        let hot_lower = Arc::new(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(hot_bytes))).unwrap(),
        );

        let res = execute_single_pass_federated_raw_inner(
            &filter,
            std::slice::from_ref(&hot_lower),
            &cold_refs,
            &store,
            &cache_dir,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            None,
            None,
            Some(4001),
            2,
            false,
            60_000,
            None,
            None,
            SearchLane::Interactive,
            None,
            Some(128 * 1024),
        )
        .expect("federated raw search with unscanned File B must surface incomplete ranking flags");

        assert_eq!(
            res.cold_stats.unscanned_cold_max_event_time_ms,
            Some(t200),
            "NEW-P1-07: byte-truncated cold top-K must report max_event_time_ms of unscanned File B"
        );
        assert!(
            res.truncated,
            "NEW-P1-07: merged top-K MUST set truncated=true when unscanned File B can outrank leaders"
        );
        assert!(
            res.bytes_truncated,
            "NEW-P1-07: MUST NOT certify bytes_truncated=false when unscanned File B (t200) outranks Hot [t150, t125]"
        );
        assert!(
            res.ranking_incomplete_byte_cap,
            "NEW-P1-07: MUST set ranking_incomplete_byte_cap=true so caller emits RANKING_INCOMPLETE_BYTE_CAP warning"
        );

        // 2. Positive control: Hot has tiny matches at `t250` and `t225` (BOTH > File B's `t200`
        //    AND > File A's byte-stop cutoff `t100`) -> mathematically provable top-2!
        let (hot_hi_bytes, _) = SegmentWriter::write_to_vec(
            vec![
                mk_rec(t250, 1, "hot-match-t250", 7),
                mk_rec(t225, 1, "hot-match-t225", 8),
            ],
            WriterConfig {
                segment_id: "seg_hot_higher".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        let hot_higher = Arc::new(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(hot_hi_bytes))).unwrap(),
        );

        let res_hi = execute_single_pass_federated_raw_inner(
            &filter,
            std::slice::from_ref(&hot_higher),
            &cold_refs,
            &store,
            &cache_dir,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            None,
            None,
            Some(4001),
            2,
            false,
            60_000,
            None,
            None,
            SearchLane::Interactive,
            None,
            Some(128 * 1024),
        )
        .expect("hot leaders strictly newer than unscanned cold File B must succeed");
        assert!(
            !res_hi.ranking_incomplete_byte_cap && !res_hi.bytes_truncated,
            "positive control: Hot [t250, t225] strictly outranks unscanned File B (t200) and cold cutoff (t100)"
        );
        assert_eq!(res_hi.rows.len(), 2);
        assert_eq!(res_hi.rows[0]["message"], json!("hot-match-t250"));
        assert_eq!(res_hi.rows[1]["message"], json!("hot-match-t225"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// NEW-P1-08: When `select_all_fields` is true, `probe_cold_parquet_schema` MUST inspect ALL
    /// overlapping cold Parquet files (not stop after the first 2 files of the same
    /// `(class_uid, ocsf_version)` signature!) so an authorized unreferenced wide column appearing
    /// ONLY in a 3rd cold file is discovered and preserved during `SELECT *` alignment!
    #[test]
    fn astra_r3_new_p1_08_select_all_cold_schema_probe_discovers_unique_wide_column_in_third_file() {
        use nano_spool::storage::{
            run_cold_tier_cycle_coordinated, write_segment_atomic_with_sidecar, ColdTierConfig,
            ColdTierOptions, ManifestCoordinator, ManifestSegmentEntry, ObjectStore, WriterConfig,
            TIER_L2,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion, RbacScope};
        use nanosiem_core::auth::ScopeSet;
        use nanosiem_core::query::{parse_query, Query};

        let dir = std::env::temp_dir().join(format!(
            "astra_r3_new_p1_08_{}_{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let data_dir = dir.join("data");
        let obj_dir = dir.join("obj");
        let cache_dir = dir.join("cache");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&obj_dir).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();

        let cold_cfg = ColdTierConfig::local(&obj_dir, 1, 90)
            .with_format(nano_spool::storage::ColdTierFormat::Parquet);
        let store: Arc<dyn ObjectStore> = cold_cfg.build_object_store().unwrap().unwrap();
        let coord = ManifestCoordinator::open(&data_dir).unwrap();
        let rbac = RbacScope::unrestricted();
        let scope = ScopeSet::unrestricted();

        let now_ms: i64 = 1_769_400_000_000;
        // File 1 (newest) and File 2 (second newest): narrow schema ONLY (`device.hostname`, `src_endpoint.ip`)
        // File 3 (oldest, 3rd file of same `(4001, V1_10)`): introduces unique promoted `message` +
        // unique unpromoted `unmapped.third_file_wide_field`!
        let file_specs = [
            (
                "seg_p1_08_f1",
                now_ms,
                json!({
                    "class_uid": 4001,
                    "device": { "hostname": "host-1" },
                    "src_endpoint": { "ip": "10.0.0.1" },
                }),
            ),
            (
                "seg_p1_08_f2",
                now_ms - 10_000,
                json!({
                    "class_uid": 4001,
                    "device": { "hostname": "host-2" },
                    "src_endpoint": { "ip": "10.0.0.2" },
                }),
            ),
            (
                "seg_p1_08_f3",
                now_ms - 20_000,
                json!({
                    "class_uid": 4001,
                    "device": { "hostname": "host-3" },
                    "src_endpoint": { "ip": "10.0.0.3" },
                    "message": "only-in-third-cold-file",
                    "unmapped": { "third_file_wide_field": "found-in-file-3" },
                }),
            ),
        ];

        for (idx, (seg_id, ts, payload)) in file_specs.into_iter().enumerate() {
            let rec = OcsfRecord {
                id: mint_uuidv8(ts, 4001, 1, (idx + 1) as u64),
                event_time_ms: ts,
                ingest_time_ms: ts + 5,
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "netflow".to_string(),
                wire_bytes: payload.to_string().len(),
                payload,
                matched_rule_ids: Vec::new(),
            };
            let file_name = format!("{seg_id}.seg");
            let (meta, _) = write_segment_atomic_with_sidecar(
                data_dir.join(&file_name),
                vec![rec],
                WriterConfig {
                    segment_id: seg_id.to_string(),
                    tenant_id: "default".to_string(),
                    ..Default::default()
                },
            )
            .unwrap();
            coord
                .commit_segment(ManifestSegmentEntry::from_meta(&meta, file_name, TIER_L2), None)
                .unwrap();
        }

        let tier_rep = run_cold_tier_cycle_coordinated(
            &coord,
            &cold_cfg,
            store.as_ref(),
            &ColdTierOptions::from_config(&cold_cfg, 0),
            now_ms + 10 * 86_400_000,
        )
        .unwrap();
        assert_eq!(tier_rep.segments_tiered, 3);
        let cold_refs = coord.snapshot().cold_segments.clone();
        assert_eq!(cold_refs.len(), 3);

        // 1. Direct schema probe across all 3 cold files MUST discover BOTH File 3's promoted
        //    `message` AND unpromoted `unmapped.third_file_wide_field`!
        let mut req_cols = BTreeSet::new();
        req_cols.insert("device.hostname".to_string());
        req_cols.insert("src_endpoint.ip".to_string());
        let (probed_types, extra_cols) = probe_cold_parquet_schema(
            &FilterExpr::True,
            &cold_refs,
            &store,
            &cache_dir,
            &rbac,
            &DuckDbConfig::default(),
            SearchLane::Interactive,
            None,
            None,
            Some(4001),
            true,
            false,
            &req_cols,
            None,
        )
        .expect("3-file cold Parquet schema discovery must succeed");
        assert!(
            probed_types.contains_key("message") && extra_cols.contains("message"),
            "NEW-P1-08: 3rd cold file's promoted `message` column must be discovered; extra={extra_cols:?}"
        );
        assert!(
            extra_cols.contains("unmapped.third_file_wide_field"),
            "NEW-P1-08: 3rd cold file's unpromoted `unmapped.third_file_wide_field` must be discovered; extra={extra_cols:?}"
        );

        // 2. Full `SELECT *` `eventstats` pushdown across all 3 cold files preserves BOTH columns
        //    on the File 3 row!
        fn collect_cmds(q: &Query, out: &mut Vec<Command>) {
            if let Query::Piped { source, command } = q {
                collect_cmds(source, out);
                out.push(command.clone());
            }
        }
        let mut stages = Vec::new();
        let parsed =
            parse_query("* | eventstats count as grp_cnt by class_uid | sort +event_time_ms")
                .unwrap();
        collect_cmds(&parsed, &mut stages);

        let res = execute_duckdb_pushdown_inner_paged(
            &FilterExpr::True,
            &stages,
            &[],
            &cold_refs,
            Some(&store),
            Some(&cache_dir),
            &rbac,
            &scope,
            DuckDbConfig::default(),
            now_ms + 60_000,
            None,
            None,
            Some(4001),
            true,
            false,
            50,
            None,
            SearchLane::Interactive,
            None,
            LateMatMode::Auto,
            0,
            Some(2 * 1024 * 1024),
        )
        .expect("3-file cold SELECT * eventstats must succeed");
        assert_eq!(res.rows.len(), 3);
        let row3 = res
            .rows
            .iter()
            .find(|r| r.get("device.hostname") == Some(&json!("host-3")))
            .expect("must find File 3 row");
        assert_eq!(row3.get("message"), Some(&json!("only-in-third-cold-file")));
        assert_eq!(
            row3.get("unmapped.third_file_wide_field"),
            Some(&json!("found-in-file-3"))
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn duckdb_pushdown_rename_absent_source_marks_target_derived_not_unmapped() {
        fn extract_cmds(q: &nanosiem_core::query::Query) -> Vec<Command> {
            match q {
                nanosiem_core::query::Query::Search(_) => Vec::new(),
                nanosiem_core::query::Query::Piped { source, command } => {
                    let mut cmds = extract_cmds(source);
                    cmds.push(command.clone());
                    cmds
                }
            }
        }
        let q = nanosiem_core::query::parse_query(
            r#"* | rename absent_src_field as custom_renamed | where custom_renamed="needle" | table custom_renamed"#,
        )
        .unwrap();
        let cmds = extract_cmds(&q);
        let initial_cols = vec![
            "event_time_ms".to_string(),
            "device.hostname".to_string(),
            "unmapped.custom_renamed".to_string(),
        ];
        let mut initial_types = HashMap::new();
        initial_types.insert("event_time_ms".to_string(), DataType::Int64);
        initial_types.insert("device.hostname".to_string(), DataType::Utf8);
        initial_types.insert("unmapped.custom_renamed".to_string(), DataType::Utf8);

        let compiled = compile_duckdb_pipeline_with_opts(
            "base_rel",
            &initial_cols,
            &initial_types,
            &HashSet::new(),
            &cmds,
            1_765_000_000_000,
            None,
            None,
            None,
            None,
            false,
        )
        .expect("compile_duckdb_pipeline_with_opts must succeed");
        let after_rename = compiled
            .sql
            .split_once("\"_p1\"")
            .map(|(_, rest)| rest)
            .expect("compiled SQL must contain downstream CTE _p1");
        assert!(
            !after_rename.contains("\"unmapped.custom_renamed\""),
            "downstream stages after rename must treat renamed target as derived (not unmapped.custom_renamed): {}",
            compiled.sql
        );
        assert!(
            after_rename.contains("AS \"custom_renamed\""),
            "downstream table stage must project derived custom_renamed: {}",
            compiled.sql
        );
    }

    #[test]
    fn regression_duckdb_pushdown_unmapped_prim_array_eval_alias_mv_and_cold_json_batch() {
        fn extract_cmds(q: &nanosiem_core::query::Query) -> Vec<Command> {
            match q {
                nanosiem_core::query::Query::Search(_) => Vec::new(),
                nanosiem_core::query::Query::Piped { source, command } => {
                    let mut cmds = extract_cmds(source);
                    cmds.push(command.clone());
                    cmds
                }
            }
        }
        let initial_cols = vec![
            "event_time_ms".to_string(),
            "unmapped.user_groups".to_string(),
            "unmapped".to_string(),
        ];
        let mut initial_types = HashMap::new();
        initial_types.insert("event_time_ms".to_string(), DataType::Int64);
        initial_types.insert("unmapped.user_groups".to_string(), DataType::Utf8);
        initial_types.insert("unmapped".to_string(), DataType::Utf8);

        // 1. `| eval x=1 | where unmapped.user_groups="system:masters"` and `| eval g=unmapped.user_groups | where g="system:masters"`
        //    AND `mvcount(unmapped.user_groups)` / `mvindex` / `mvjoin` / `mvfind` MUST decode JSON-array VARCHAR!
        for npl in [
            r#"* | eval x=1 | where unmapped.user_groups="system:masters""#,
            r#"* | eval g=unmapped.user_groups | where g="system:masters""#,
            r#"* | eval ok = if(unmapped.user_groups = "system:masters", 1, 0), cnt = mvcount(unmapped.user_groups), first = mvindex(unmapped.user_groups, 0), joined = mvjoin(unmapped.user_groups, "|"), idx = mvfind(unmapped.user_groups, "masters") | where ok = 1"#,
        ] {
            let q = nanosiem_core::query::parse_query(npl).unwrap();
            let cmds = extract_cmds(&q);
            let compiled = compile_duckdb_pipeline_with_opts(
                "base_rel",
                &initial_cols,
                &initial_types,
                &HashSet::new(),
                &cmds,
                1_765_000_000_000,
                None,
                None,
                None,
                None,
                false,
            )
            .unwrap_or_else(|e| panic!("failed to compile `{npl}`: {e}"));
            assert!(
                compiled.sql.contains("from_json(") && compiled.sql.contains("json_type("),
                "DuckDB SQL for `{npl}` must dynamically decode JSON-array VARCHAR columns, got:\n{}",
                compiled.sql
            );
        }

        // 2. `build_cold_json_record_batch` falls back to `extract_json_values_owned` when
        //    `json_get_path` returns None (e.g. JSON-encoded string inside `unmapped.authorization_info`).
        let specs = vec![
            ScanColSpec {
                name: "authorization_info.permission".to_string(),
                duckdb_name: "authorization_info.permission".to_string(),
                dtype: DataType::Utf8,
                nullable: true,
                is_array_leaf: false,
            },
            ScanColSpec {
                name: "unmapped.req.user".to_string(),
                duckdb_name: "unmapped.req.user".to_string(),
                dtype: DataType::Utf8,
                nullable: true,
                is_array_leaf: false,
            },
        ];
        let rows = vec![(
            serde_json::json!({
                "unmapped": {
                    "authorization_info": "[{\"granted\":true,\"permission\":\"compute.firewalls.delete\"}]",
                    "req": "{\"user\":\"bob\"}"
                }
            }),
            "id-1".to_string(),
            1_765_000_000_000i64,
            6003u32,
            "gcp_audit".to_string(),
        )];
        let batch = build_cold_json_record_batch(&rows, &specs, false).unwrap();
        let perm_col = batch
            .column(0)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        let user_col = batch
            .column(1)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        assert_eq!(perm_col.value(0), "compute.firewalls.delete");
        assert_eq!(user_col.value(0), "bob");
    }

    #[tokio::test]
    async fn rc3_ws2_e2e_rc1_rc4_rc5_rc6_rc10_and_duckdb_pushdown_parity() {
        use crate::nano_ocsf::NanoOcsfBackend;
        use chrono::{DateTime, Duration, Utc};
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_core::auth::ScopeSet;
        use nanosiem_core::search::{SearchRequest, TimeRangeInput};
        use serde_json::json;

        let dir = std::env::temp_dir().join(format!(
            "nano_rc3_ws2_e2e_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let coord = ManifestCoordinator::open(&dir).unwrap();
        let now = Utc::now();
        let base_ms = (now - Duration::minutes(10)).timestamp_millis();
        let ts_iso = DateTime::<Utc>::from_timestamp_millis(base_ms)
            .unwrap()
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);

        let id_cloud = mint_uuidv8(base_ms, 6003, 1, 1);
        let id_cloud_str = uuid::Uuid::from_bytes(id_cloud).to_string();
        let id_fw = mint_uuidv8(base_ms + 1_000, 4001, 2, 2);
        let id_edr = mint_uuidv8(base_ms + 2_000, 2004, 3, 3);
        let id_proc = mint_uuidv8(base_ms + 3_000, 1007, 4, 4);

        let recs_6003 = vec![OcsfRecord {
            id: id_cloud,
            event_time_ms: base_ms,
            ingest_time_ms: base_ms,
            class_uid: 6003,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "aws_cloudtrail".into(),
            wire_bytes: 1024,
            payload: json!({
                "class_uid": 6003,
                "metadata": { "uid": "ct-vendor-evt-98765" },
                "device": { "hostname": "ws-fin-011.corp.local" },
                "src_endpoint": { "ip": "10.1.2.3", "hostname": "ws-fin-011.corp.local" },
                "unmapped": {
                    "big_id": 9_007_199_254_740_993i64,
                    "count": 42,
                    "MixedCaseKey": "ExactCaseVal"
                },
                "message": "line1\nsecret_multiline_token\nline3"
            }),
            matched_rule_ids: Vec::new(),
        }];

        let recs_4001 = vec![OcsfRecord {
            id: id_fw,
            event_time_ms: base_ms + 1_000,
            ingest_time_ms: base_ms + 1_000,
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 2,
            source_type: "palo_alto".into(),
            wire_bytes: 1024,
            payload: json!({
                "class_uid": 4001,
                "action": "Denied",
                "activity_name": "Traffic",
                "src_endpoint": { "ip": "10.2.3.4" },
                "url": { "url_string": "https://evil.example/dropper" },
                "unmapped": {
                    "big_id": 9_007_199_254_740_992i64,
                    "count": 42
                },
                "process": { "cmd_line": "*" }
            }),
            matched_rule_ids: Vec::new(),
        }];

        let recs_2004 = vec![OcsfRecord {
            id: id_edr,
            event_time_ms: base_ms + 2_000,
            ingest_time_ms: base_ms + 2_000,
            class_uid: 2004,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 3,
            source_type: "crowdstrike_fdr".into(),
            wire_bytes: 1024,
            payload: json!({
                "class_uid": 2004,
                "evidences": [
                    {
                        "file": {
                            "hashes": [
                                { "algorithm_id": 3, "value": "rc6_nested_sha256_deadbeef" }
                            ]
                        }
                    }
                ],
                "actor": {
                    "process": {
                        "name": "winword.exe",
                        "cmd_line": r"C:\Windows\System32\svc_worker.exe",
                        "pid": 4242
                    }
                }
            }),
            matched_rule_ids: Vec::new(),
        }];

        let recs_1007 = vec![OcsfRecord {
            id: id_proc,
            event_time_ms: base_ms + 3_000,
            ingest_time_ms: base_ms + 3_000,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 4,
            source_type: "windows_sysmon".into(),
            wire_bytes: 1024,
            payload: json!({
                "class_uid": 1007,
                "activity_name": "process_create",
                "process": {
                    "name": "PowerShell_ISE.exe",
                    "cmd_line": r"C:\Windows\System32\svcxworker.exe",
                    "parent_process": { "name": "explorer.exe" }
                }
            }),
            matched_rule_ids: Vec::new(),
        }];

        for (seg_name, recs) in [
            ("seg_6003", recs_6003),
            ("seg_4001", recs_4001),
            ("seg_2004", recs_2004),
            ("seg_1007", recs_1007),
        ] {
            let fname = format!("{seg_name}.seg");
            let (meta, _) = write_segment_atomic_with_sidecar(
                dir.join(&fname),
                recs,
                WriterConfig {
                    segment_id: seg_name.into(),
                    tenant_id: "default".into(),
                    ..WriterConfig::default()
                },
            )
            .unwrap();
            coord
                .commit_segment(ManifestSegmentEntry::from_meta(&meta, fname, "l0"), None)
                .unwrap();
        }

        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let tr = TimeRangeInput::new(now - Duration::hours(1), now + Duration::minutes(5));
        let scope = ScopeSet::unrestricted();
        let run = |q: String| {
            let backend = Arc::clone(&backend);
            let tr = tr.clone();
            let scope = scope.clone();
            async move {
                backend
                    .execute_search(
                        &SearchRequest {
                            query: q.clone(),
                            time_range: tr,
                            limit: Some(50),
                            offset: Some(0),
                            include_sql: Some(true),
                            skip_histogram: true,
                            skip_field_stats: true,
                            use_cache: false,
                            table_view: true,
                            request_id: None,
                            async_mode: false,
                            priority: None,
                            dataset: None,
                            deep_scan: None,
                        },
                        &scope,
                    )
                    .await
                    .unwrap_or_else(|e| panic!("query `{q}` failed: {e}"))
            }
        };

        // 1. Empirical RC-1: `id` matches BOTH displayed UUIDv8 `_id` AND vendor `metadata.uid`,
        //    plus bare UUID keyword matches `_id`!
        assert_eq!(run(format!(r#"id="{id_cloud_str}""#)).await.results.len(), 1);
        assert_eq!(run(r#"id="ct-vendor-evt-98765""#.into()).await.results.len(), 1);
        assert_eq!(run(format!(r#""{id_cloud_str}""#)).await.results.len(), 1);

        // 2. Empirical RC-4: native OCSF `action="Denied"` & `action="Den*"` & `stats by action`
        //    work alongside legacy `activity_name="process_create"`.
        assert_eq!(run(r#"action="Denied""#.into()).await.results.len(), 1);
        assert_eq!(run(r#"action="Den*""#.into()).await.results.len(), 1);
        assert_eq!(run(r#"action="process_create""#.into()).await.results.len(), 1);
        let r_act_stats = run(r#"action="Denied" OR action="process_create" | stats count by action"#.into()).await;
        assert_eq!(r_act_stats.results.len(), 2, "stats by action must preserve both native action and legacy activity_name: {:?}", r_act_stats.results);

        // 3. Empirical RC-5a: exact 64-bit `HUGEINT` comparison distinguishes 2^53+1 vs 2^53 in Gear-2 DuckDB!
        let r_big = run(
            r#"* | eval tag="g2" | where unmapped.big_id == 9007199254740993 AND typeof(tag) == "VARCHAR""#
                .into(),
        )
        .await;
        assert_eq!(
            r_big.results.len(),
            1,
            "Gear-2 DuckDB HUGEINT must distinguish 9007199254740993 from 9007199254740992 (sql={:?})",
            r_big.generated_sql
        );

        // 4. Empirical RC-5b: ISO-8601 string comparison against `timestamp` in Gear-2 DuckDB `| where`!
        let r_ts = run(format!(
            r#"* | eval tag="g2" | where timestamp == "{ts_iso}" AND typeof(tag) == "VARCHAR""#
        ))
        .await;
        assert_eq!(
            r_ts.results.len(),
            1,
            "Gear-2 DuckDB `| where timestamp == <ISO-8601>` must match exact row (sql={:?})",
            r_ts.generated_sql
        );

        // 5. Empirical RC-6 & RC-5c: `*` UI row has ZERO `[]` keys, and `evidences.file.hashes.value`
        //    matches in Gear-1, Gear-2 DuckDB `| where`, and Gear-2 DuckDB `| stats by`!
        let r_all_2004 = run("class_uid=2004".into()).await;
        assert_eq!(r_all_2004.results.len(), 1);
        assert!(
            !r_all_2004.results[0]
                .as_object()
                .unwrap()
                .keys()
                .any(|k| k.contains("[]")),
            "UI row must not leak literal [] keys: {:?}",
            r_all_2004.results[0]
        );
        assert_eq!(
            run(r#"evidences.file.hashes.value="rc6_nested_sha256_deadbeef""#.into())
                .await
                .results
                .len(),
            1
        );
        let r_rc5c_where = run(
            r#"class_uid=2004 | eval tag="g2" | where evidences.file.hashes.value == "rc6_nested_sha256_deadbeef" AND typeof(tag) == "VARCHAR""#
                .into(),
        )
        .await;
        assert_eq!(
            r_rc5c_where.results.len(),
            1,
            "Gear-2 DuckDB `| where evidences.file.hashes.value` must match (sql={:?})",
            r_rc5c_where.generated_sql
        );
        let r_rc5c_stats = run(
            r#"class_uid=2004 | eval tag="g2" | where typeof(tag) == "VARCHAR" | stats count by evidences.file.hashes.value"#
                .into(),
        )
        .await;
        assert_eq!(
            r_rc5c_stats.results.len(),
            1,
            "Gear-2 DuckDB `| stats by evidences.file.hashes.value` must group cleanly"
        );

        // 6. Empirical RC-10: `stats count by unmapped.count` & `stats count by count` (Gear-1 & Gear-2).
        let r_cnt_by_cnt = run(
            r#"unmapped.count=42 | eval count = unmapped.count | stats count by count"#.into(),
        )
        .await;
        assert_eq!(r_cnt_by_cnt.results.len(), 1);
        assert_eq!(r_cnt_by_cnt.results[0]["count"], json!("42"));
        assert_eq!(r_cnt_by_cnt.results[0]["count()"], json!(2));

        // 7. Parent process / class-split aliases, case-insensitive OCSF, P0-4 IN exact literal,
        //    P0-3 multiline glob, P0-6 DuckDB LIKE ESCAPE '\', short-hostname, bare interior wildcard,
        //    and case-insensitive `match()` in Gear-2 DuckDB!
        assert_eq!(run(r#"parent_process_name="winword.exe""#.into()).await.results.len(), 1);
        assert_eq!(run(r#"process_name="winword.exe""#.into()).await.results.len(), 1);
        assert_eq!(run(r#"url="https://evil.example/dropper""#.into()).await.results.len(), 1);
        assert_eq!(run(r#"SRC_IP="10.1.2.3""#.into()).await.results.len(), 1);
        assert_eq!(run(r#"unmapped.MixedCaseKey="ExactCaseVal""#.into()).await.results.len(), 1);
        assert_eq!(run(r#"process.cmd_line IN ("*")"#.into()).await.results.len(), 1);
        assert_eq!(run(r#"message="*secret_multiline_token*""#.into()).await.results.len(), 1);
        assert_eq!(run(r#"device.hostname="ws-fin-011""#.into()).await.results.len(), 1);
        assert_eq!(run(r#"powershell*.exe"#.into()).await.results.len(), 1);
        let r_g2_like_match_ci = run(
            r#"* | eval tag="g2" | where like(actor.process.cmd_line, "C:\Windows\System32\svc\_%") AND match(actor.process.name, "(?i)WINWORD\\.EXE") AND typeof(tag) == "VARCHAR""#
                .into(),
        )
        .await;
        assert_eq!(
            r_g2_like_match_ci.results.len(),
            1,
            "Gear-2 DuckDB LIKE ESCAPE '\\' + match(?i) must match exactly 1 row (sql={:?})",
            r_g2_like_match_ci.generated_sql
        );
        // `match()` without `(?i)` is case-sensitive (matching ClickHouse & docs).
        let r_g2_match_cs = run(
            r#"* | eval tag="g2" | where match(actor.process.name, "WINWORD\\.EXE") AND typeof(tag) == "VARCHAR""#
                .into(),
        )
        .await;
        assert_eq!(
            r_g2_match_cs.results.len(),
            0,
            "Gear-2 DuckDB match() must be case-sensitive unless (?i) is specified"
        );

        // 8. Fable P1-1 regression: Gear-2 glob keyword MUST NOT match across unrelated fields
        //    on the same row (`device.hostname="ws-fin-011.corp.local"` + `metadata.uid="ct-vendor-evt-98765"`),
        //    and `NOT <cross-field glob>` must retain all 4 events (0% FN)!
        let r_cross_glob = run(
            r#"* | eval tag="g2" | where typeof(tag) == "VARCHAR" AND ws-fin-011*98765"#.into(),
        )
        .await;
        assert_eq!(
            r_cross_glob.results.len(),
            0,
            "Gear-2 DuckDB glob keyword must NOT span across unrelated fields (sql={:?})",
            r_cross_glob.generated_sql
        );
        let r_not_cross_glob = run(
            r#"* | eval tag="g2" | where typeof(tag) == "VARCHAR" AND NOT ws-fin-011*98765"#.into(),
        )
        .await;
        assert_eq!(
            r_not_cross_glob.results.len(),
            4,
            "Gear-2 DuckDB NOT <cross-field glob> must not drop real rows (sql={:?})",
            r_not_cross_glob.generated_sql
        );

        // 9. Fable P1-2 regression: Gear-2 DuckDB coalesces `action` with `activity_name` in
        //    `stats by action`, `table action`, `eval a=action`, and `where action=...` after `eval`,
        //    while respecting explicit user `eval action=...` overrides!
        let r_g2_act_stats = run(
            r#"* | eval tag="g2" | where typeof(tag) == "VARCHAR" | stats count by action"#.into(),
        )
        .await;
        let g2_act_buckets: Vec<String> = r_g2_act_stats
            .results
            .iter()
            .filter_map(|r| r.get("action").and_then(|v| v.as_str()).map(str::to_string))
            .collect();
        assert!(
            g2_act_buckets.iter().any(|a| a == "Denied")
                && g2_act_buckets.iter().any(|a| a == "process_create"),
            "Gear-2 DuckDB `stats by action` must keep both native action and legacy activity_name: {:?}",
            r_g2_act_stats.results
        );
        let r_g2_act_where = run(
            r#"* | eval tag="g2" | where action == "process_create" AND typeof(tag) == "VARCHAR""#
                .into(),
        )
        .await;
        assert_eq!(
            r_g2_act_where.results.len(),
            1,
            "Gear-2 DuckDB `where action == \"process_create\"` after eval must coalesce activity_name (sql={:?})",
            r_g2_act_where.generated_sql
        );
        let r_g2_act_eval = run(
            r#"* | eval a=action, tag="g2" | where a == "process_create" AND typeof(tag) == "VARCHAR" | table action, a"#
                .into(),
        )
        .await;
        assert_eq!(r_g2_act_eval.results.len(), 1);
        assert_eq!(r_g2_act_eval.results[0]["action"], json!("process_create"));
        assert_eq!(r_g2_act_eval.results[0]["a"], json!("process_create"));
        let r_g2_act_override = run(
            r#"* | eval action="user_override", tag="g2" | where typeof(tag) == "VARCHAR" | stats count by action"#
                .into(),
        )
        .await;
        assert_eq!(r_g2_act_override.results.len(), 1);
        assert_eq!(r_g2_act_override.results[0]["action"], json!("user_override"));

        // 10. Fable P2-1 regression: dynamic/computed `like()` pattern with Windows backslashes
        //     and trailing backslash works via `nano_like` without runtime error!
        let r_g2_dyn_like = run(
            r#"* | eval p="C:\Windows\System32\svc\_%", tag="g2" | where like(actor.process.cmd_line, p) AND typeof(tag) == "VARCHAR""#
                .into(),
        )
        .await;
        assert_eq!(
            r_g2_dyn_like.results.len(),
            1,
            "Gear-2 DuckDB computed like() pattern with Windows backslashes must match (sql={:?})",
            r_g2_dyn_like.generated_sql
        );
        let r_g2_trailing_bs_like = run(
            r#"* | eval p="C:\Windows\", tag="g2" | where like(actor.process.cmd_line, p) AND typeof(tag) == "VARCHAR""#
                .into(),
        )
        .await;
        assert_eq!(
            r_g2_trailing_bs_like.results.len(),
            0,
            "Gear-2 DuckDB computed like() with trailing backslash must not crash"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rc3_ws2_cold_parquet_all_text_leaves_preserves_raw_json_strings_and_isolates_arrays() {
        use crate::nano_ocsf::adapter::compile_core_query;
        use nano_spool::query::gear2_duckdb::export_records_to_parquet_bytes;
        use nano_spool::storage::object_store::{ColdTierProvider, InMemoryObjectStore, ObjectStore};
        use sha2::{Digest, Sha256};

        let tmp_dir = std::env::temp_dir().join(format!(
            "rc3_ws2_cold_leaves_{}",
            uuid::Uuid::now_v7()
        ));
        let scratch = tmp_dir.join("scratch");
        let cache_dir = tmp_dir.join("cold_cache");
        std::fs::create_dir_all(&scratch).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();
        let base_ms: i64 = 1_760_200_000_000;
        let test_tenant = format!("rc3-cold-leaves-{}", uuid::Uuid::now_v7());
        let recs = vec![nano_spool::types::OcsfRecord {
            id: nano_spool::types::mint_uuidv8(base_ms, 2004, 7, 1),
            event_time_ms: base_ms,
            ingest_time_ms: base_ms,
            class_uid: 2004,
            ocsf_version: OcsfVersion::V1_9,
            source_type_id: 7,
            source_type: "aws_cloudtrail".to_string(),
            payload: serde_json::json!({
                "class_uid": 2004,
                "message": r#"{"eventName":"ConsoleLogin","who":"bob"}"#,
                "evidences": [
                    { "file": { "name": "notes.exe" } },
                    { "file": { "name": "stub.dll" } }
                ]
            }),
            wire_bytes: 256,
            matched_rule_ids: Vec::new(),
        }];
        let pq = export_records_to_parquet_bytes(
            &recs,
            &test_tenant,
            &["message".into()],
            &scratch,
        )
        .unwrap();
        let store = Arc::new(InMemoryObjectStore::new());
        let store_dyn: Arc<dyn ObjectStore> = store.clone();
        store.put("cold/leaves.parquet", &pq).unwrap();
        let cold_ref = ColdSegmentRef {
            segment_id: "c-leaves".into(),
            object_key: "cold/leaves.parquet".into(),
            object_uri: "s3://bucket/cold/leaves.parquet".into(),
            provider: ColdTierProvider::S3,
            class_uid: 2004,
            ocsf_version: OcsfVersion::V1_9,
            min_event_time_ms: base_ms,
            max_event_time_ms: base_ms,
            row_count: 1,
            raw_wire_bytes: pq.len() as u64,
            bytes: pq.len() as u64,
            source_type_ids: vec![7],
            source_type_names: BTreeMap::from([(7, "aws_cloudtrail".into())]),
            source_type_counts: BTreeMap::from([(7, 1)]),
            tenant_ids: vec![test_tenant.clone()],
            sha256: Sha256::digest(&pq)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
            tiered_at_ms: base_ms + 5_000,
            trailer_sha256: None,
        };

        let now_ms = base_ms + 60_000;
        let mut rbac = RbacScope::unrestricted();
        rbac.tenant_id = Some(test_tenant);
        let scope = ScopeSet::unrestricted();

        fn extract_cmds(q: &nanosiem_core::query::Query) -> Vec<Command> {
            match q {
                nanosiem_core::query::Query::Search(_) => Vec::new(),
                nanosiem_core::query::Query::Piped { source, command } => {
                    let mut cmds = extract_cmds(source);
                    cmds.push(command.clone());
                    cmds
                }
            }
        }

        let run_cold = |q: &str| -> Vec<serde_json::Value> {
            let comp = compile_core_query(q, None, now_ms).unwrap();
            let stages = if !comp.duckdb_stages.is_empty() {
                comp.duckdb_stages.clone()
            } else {
                extract_cmds(&nanosiem_core::query::parse_query(q).unwrap())
            };
            assert!(!stages.is_empty(), "expected DuckDB pushdown stages for {q}");
            let out = execute_duckdb_pushdown_with_telemetry(
                &comp.plan.scan_filter,
                &stages,
                &[],
                std::slice::from_ref(&cold_ref),
                Some(&store_dyn),
                Some(cache_dir.as_path()),
                &rbac,
                &scope,
                DuckDbConfig::default(),
                now_ms,
                None,
                None,
                comp.class_uid_hint,
                false,
                false,
                100,
                None,
                SearchLane::Interactive,
                None,
            )
            .unwrap_or_else(|e| panic!("cold pushdown failed for {q}: {e}"));
            out.rows
        };

        // 1. select_all_fields == true (`* | eval x=1 | search ...`):
        // Raw JSON string in `message` MUST remain intact (keys + punctuation searchable!).
        assert_eq!(run_cold(r#"* | eval x=1 | search ConsoleLogin"#).len(), 1);
        assert_eq!(run_cold(r#"* | eval x=1 | search eventName"#).len(), 1);
        assert_eq!(
            run_cold(r#"* | eval x=1 | search '"eventName":"ConsoleLogin"'"#).len(),
            1
        );
        assert_eq!(run_cold(r#"* | eval x=1 | search eventName*bob"#).len(), 1);
        assert_eq!(run_cold(r#"* | eval x=1 | search NOT eventName"#).len(), 0);
        assert_eq!(run_cold(r#"* | eval x=1 | search aws_cloudtrail"#).len(), 1);

        // Real array-of-objects (`evidences`) MUST match per-leaf WITHOUT JSON key leakage or
        // cross-element sibling bleed!
        assert_eq!(run_cold(r#"* | eval x=1 | search notes.exe"#).len(), 1);
        assert_eq!(run_cold(r#"* | eval x=1 | search notes*stub"#).len(), 0);
        assert_eq!(run_cold(r#"* | eval x=1 | search evidences"#).len(), 0);

        // 2. select_all_fields == false (`* | eval x=1 | search ... | stats count`):
        // Narrow projection path MUST also preserve `_all_text_leaves` from original JSON payload!
        let stats_hit = run_cold(r#"* | eval x=1 | search '"eventName":"ConsoleLogin"' | stats count"#);
        assert_eq!(stats_hit.len(), 1);
        assert_eq!(stats_hit[0]["count"], serde_json::json!(1));

        let stats_bleed = run_cold(r#"* | eval x=1 | search notes*stub | stats count"#);
        assert!(
            stats_bleed.is_empty() || stats_bleed[0]["count"] == serde_json::json!(0),
            "narrow cold projection must not bleed across array siblings: {stats_bleed:?}"
        );

        let stats_key = run_cold(r#"* | eval x=1 | search evidences | stats count"#);
        assert!(
            stats_key.is_empty() || stats_key[0]["count"] == serde_json::json!(0),
            "narrow cold projection must not leak JSON object keys: {stats_key:?}"
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn pushdown_handles_case_colliding_auditd_unmapped_columns() {
        use crate::nano_ocsf::adapter::compile_core_query;
        use nano_spool::storage::{SegmentWriter, WriterConfig};
        use nano_spool::types::{OcsfRecord, OcsfVersion};

        let base_ms: i64 = 1_765_000_000_000;
        let tmp_dir = std::env::temp_dir().join(format!(
            "nano_pushdown_auditd_ci_cols_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let seg_path = tmp_dir.join("auditd_ci.seg");
        let mut id1 = [0u8; 16];
        id1[15] = 1;
        let mut id2 = [0u8; 16];
        id2[15] = 2;
        // Write >= 2 rows so `SegmentWriter` shreds BOTH `unmapped.auid` and `unmapped.AUID`
        // (plus `unmapped.uid` and `unmapped.UID`) into promoted `scalar_columns()`.
        let (seg_bytes, _) = SegmentWriter::write_to_vec(
            vec![
                OcsfRecord {
                    id: id1,
                    event_time_ms: base_ms + 1_000,
                    ingest_time_ms: base_ms + 1_000,
                    class_uid: 1007,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: 1,
                    source_type: "linux_auditd".to_string(),
                    payload: serde_json::json!({
                        "class_uid": 1007,
                        "activity_id": 1,
                        "device": { "hostname": "prod-linux-01" },
                        "process": { "name": "sudo", "pid": 4242 },
                        "unmapped": {
                            "auid": "1000",
                            "AUID": "opsadmin",
                            "uid": "0",
                            "UID": "root",
                            "extra_01": "v01",
                            "extra_02": "v02",
                            "extra_03": "v03",
                            "extra_04": "v04",
                            "extra_05": "v05",
                            "extra_06": "v06",
                            "extra_07": "v07",
                            "extra_08": "v08",
                            "extra_09": "v09",
                            "extra_10": "v10",
                            "extra_11": "v11",
                            "extra_12": "v12",
                            "extra_13": "v13",
                            "extra_14": "v14",
                            "extra_15": "v15",
                            "extra_16": "v16"
                        }
                    }),
                    wire_bytes: 256,
                    matched_rule_ids: Vec::new(),
                },
                OcsfRecord {
                    id: id2,
                    event_time_ms: base_ms + 2_000,
                    ingest_time_ms: base_ms + 2_000,
                    class_uid: 1007,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: 1,
                    source_type: "linux_auditd".to_string(),
                    payload: serde_json::json!({
                        "class_uid": 1007,
                        "activity_id": 1,
                        "device": { "hostname": "prod-linux-02" },
                        "process": { "name": "bash", "pid": 4243 },
                        "unmapped": {
                            "auid": "1001",
                            "AUID": "deploy",
                            "uid": "1001",
                            "UID": "deploy",
                            "extra_01": "w01",
                            "extra_02": "w02",
                            "extra_03": "w03",
                            "extra_04": "w04",
                            "extra_05": "w05",
                            "extra_06": "w06",
                            "extra_07": "w07",
                            "extra_08": "w08",
                            "extra_09": "w09",
                            "extra_10": "w10",
                            "extra_11": "w11",
                            "extra_12": "w12",
                            "extra_13": "w13",
                            "extra_14": "w14",
                            "extra_15": "w15",
                            "extra_16": "w16"
                        }
                    }),
                    wire_bytes: 256,
                    matched_rule_ids: Vec::new(),
                },
            ],
            WriterConfig {
                segment_id: "auditd_ci".into(),
                ..WriterConfig::default()
            },
        )
        .unwrap();
        std::fs::write(&seg_path, seg_bytes).unwrap();
        let reader = Arc::new(SegmentReader::open_local(&seg_path).unwrap());
        assert!(
            reader.scalar_columns().iter().any(|c| c == "unmapped.auid")
                && reader.scalar_columns().iter().any(|c| c == "unmapped.AUID"),
            "segment must shred BOTH unmapped.auid and unmapped.AUID into scalar_columns: {:?}",
            reader.scalar_columns()
        );

        let rbac = RbacScope::default();
        let scope = ScopeSet::unrestricted();
        let now_ms = base_ms + 60_000;

        fn extract_cmds(q: &nanosiem_core::query::Query) -> Vec<Command> {
            match q {
                nanosiem_core::query::Query::Search(_) => Vec::new(),
                nanosiem_core::query::Query::Piped { source, command } => {
                    let mut cmds = extract_cmds(source);
                    cmds.push(command.clone());
                    cmds
                }
            }
        }
        let parse_stages = |q: &str| -> (FilterExpr, Vec<Command>) {
            let comp = compile_core_query(q, None, now_ms).unwrap();
            let stages = if !comp.duckdb_stages.is_empty() {
                comp.duckdb_stages
            } else {
                extract_cmds(&nanosiem_core::query::parse_query(q).unwrap())
            };
            assert!(!stages.is_empty(), "expected DuckDB stages for {q}");
            (comp.plan.scan_filter, stages)
        };

        // 1. Wide select-all pushdown (`LateMatMode::ForceWide` forces every column through `ocsf_stream_arrow`)
        let (flt_eval, stg_eval) = parse_stages(r#"class_uid=1007 | eval tag="checked""#);
        let res_eval = execute_duckdb_pushdown_inner(
            &flt_eval,
            &stg_eval,
            std::slice::from_ref(&reader),
            &[],
            None,
            None,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            Some(1007),
            true,
            false,
            100,
            None,
            SearchLane::Interactive,
            None,
            LateMatMode::ForceWide,
        )
        .expect("wide pushdown with colliding unmapped.auid/AUID must succeed");
        assert_eq!(res_eval.rows.len(), 2);
        let r_ops = res_eval
            .rows
            .iter()
            .find(|r| r["device.hostname"] == "prod-linux-01")
            .expect("prod-linux-01 row");
        assert_eq!(r_ops["unmapped.auid"], serde_json::json!("1000"));
        assert_eq!(r_ops["unmapped.AUID"], serde_json::json!("opsadmin"));
        assert_eq!(r_ops["unmapped.uid"], serde_json::json!("0"));
        assert_eq!(r_ops["unmapped.UID"], serde_json::json!("root"));
        assert_eq!(r_ops["tag"], serde_json::json!("checked"));

        // 2. Filtering on the uppercase colliding column (`unmapped.AUID`) resolves accurately
        let (flt_where, stg_where) =
            parse_stages(r#"class_uid=1007 | eval tag="ok" | where unmapped.AUID="opsadmin""#);
        let res_where = execute_duckdb_pushdown_inner(
            &flt_where,
            &stg_where,
            std::slice::from_ref(&reader),
            &[],
            None,
            None,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            Some(1007),
            true,
            false,
            100,
            None,
            SearchLane::Interactive,
            None,
            LateMatMode::ForceWide,
        )
        .expect("where on uppercase unmapped.AUID must succeed");
        assert_eq!(res_where.rows.len(), 1);
        assert_eq!(res_where.rows[0]["unmapped.auid"], serde_json::json!("1000"));
        assert_eq!(res_where.rows[0]["unmapped.AUID"], serde_json::json!("opsadmin"));

        // 3. Explicit `table` projecting BOTH case-colliding columns side-by-side
        let (flt_tbl, stg_tbl) = parse_stages(
            r#"class_uid=1007 | table unmapped.auid, unmapped.AUID, unmapped.uid, unmapped.UID"#,
        );
        let res_tbl = execute_duckdb_pushdown_inner(
            &flt_tbl,
            &stg_tbl,
            std::slice::from_ref(&reader),
            &[],
            None,
            None,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            Some(1007),
            false,
            false,
            100,
            None,
            SearchLane::Interactive,
            None,
            LateMatMode::ForceWide,
        )
        .expect("table with both unmapped.auid and unmapped.AUID must succeed");
        assert_eq!(res_tbl.rows.len(), 2);
        let t_ops = res_tbl
            .rows
            .iter()
            .find(|r| r["unmapped.auid"] == "1000")
            .expect("auid=1000 row");
        assert_eq!(t_ops["unmapped.AUID"], serde_json::json!("opsadmin"));
        assert_eq!(t_ops["unmapped.uid"], serde_json::json!("0"));
        assert_eq!(t_ops["unmapped.UID"], serde_json::json!("root"));

        // 4. `stats count by unmapped.AUID` restores logical grouping column name
        let (flt_stats, stg_stats) =
            parse_stages(r#"class_uid=1007 | stats count by unmapped.AUID"#);
        let res_stats = execute_duckdb_pushdown_inner(
            &flt_stats,
            &stg_stats,
            std::slice::from_ref(&reader),
            &[],
            None,
            None,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            Some(1007),
            false,
            false,
            100,
            None,
            SearchLane::Interactive,
            None,
            LateMatMode::ForceWide,
        )
        .expect("stats by unmapped.AUID must succeed");
        assert_eq!(res_stats.rows.len(), 2);
        let s_ops = res_stats
            .rows
            .iter()
            .find(|r| r["unmapped.AUID"] == "opsadmin")
            .expect("opsadmin stats group");
        assert_eq!(s_ops["count"], serde_json::json!(1));

        // 5. `rename device.hostname AS unmapped.AUID` overwrites the disambiguated column cleanly
        let (flt_ren, stg_ren) =
            parse_stages(r#"class_uid=1007 | rename device.hostname AS unmapped.AUID"#);
        let res_ren = execute_duckdb_pushdown_inner(
            &flt_ren,
            &stg_ren,
            std::slice::from_ref(&reader),
            &[],
            None,
            None,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            Some(1007),
            true,
            false,
            100,
            None,
            SearchLane::Interactive,
            None,
            LateMatMode::ForceWide,
        )
        .expect("rename targeting case-colliding unmapped.AUID must succeed");
        assert_eq!(res_ren.rows.len(), 2);
        let r_ren = res_ren
            .rows
            .iter()
            .find(|r| r["unmapped.auid"] == "1000")
            .expect("auid=1000 renamed row");
        assert_eq!(r_ren["unmapped.AUID"], serde_json::json!("prod-linux-01"));

        // 6. P1-3: Two-Pass late materialization (`LateMatMode::Auto` over > 20 wide columns)
        //    MUST map Pass-1 disambiguated overlay columns back to logical names so `eval` /
        //    `rename` on `unmapped.AUID` (when Pass-1 narrow_cols also includes `unmapped.auid`)
        //    are NEVER dropped or overwritten with stale raw segment values!
        let (flt_2p_eval, stg_2p_eval) = parse_stages(
            r#"class_uid=1007 | eval unmapped.AUID = concat(unmapped.auid, "_overridden") | sort -event_time_ms | head 10"#,
        );
        let res_2p_eval = execute_duckdb_pushdown_inner(
            &flt_2p_eval,
            &stg_2p_eval,
            std::slice::from_ref(&reader),
            &[],
            None,
            None,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            Some(1007),
            true,
            false,
            10,
            None,
            SearchLane::Interactive,
            None,
            LateMatMode::Auto,
        )
        .expect("Two-Pass late materialization with eval on disambiguated unmapped.AUID must succeed");
        assert!(res_2p_eval.late_materialized, "must exercise Two-Pass hydration");
        assert_eq!(res_2p_eval.rows.len(), 2);
        let r_2p_eval_1000 = res_2p_eval
            .rows
            .iter()
            .find(|r| r["unmapped.auid"] == "1000")
            .expect("auid=1000 row in Two-Pass eval");
        assert_eq!(
            r_2p_eval_1000["unmapped.AUID"],
            serde_json::json!("1000_overridden"),
            "Pass-1 eval overlay on disambiguated unmapped.AUID must survive Pass-2 hydration"
        );
        assert_eq!(
            r_2p_eval_1000["unmapped.extra_01"],
            serde_json::json!("v01"),
            "Pass-2 wide hydration must still populate untouched wide fields"
        );

        let (flt_2p_ren, stg_2p_ren) = parse_stages(
            r#"class_uid=1007 | eval auid_copy = unmapped.auid | rename device.hostname AS unmapped.AUID | sort -event_time_ms | head 10"#,
        );
        let res_2p_ren = execute_duckdb_pushdown_inner(
            &flt_2p_ren,
            &stg_2p_ren,
            std::slice::from_ref(&reader),
            &[],
            None,
            None,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            Some(1007),
            true,
            false,
            10,
            None,
            SearchLane::Interactive,
            None,
            LateMatMode::Auto,
        )
        .expect("Two-Pass late materialization with rename onto disambiguated unmapped.AUID must succeed");
        assert!(res_2p_ren.late_materialized);
        let r_2p_ren = res_2p_ren
            .rows
            .iter()
            .find(|r| r["unmapped.auid"] == "1000")
            .expect("auid=1000 row in Two-Pass rename");
        assert_eq!(
            r_2p_ren["unmapped.AUID"],
            serde_json::json!("prod-linux-01"),
            "Pass-1 rename overlay onto disambiguated unmapped.AUID must survive Pass-2 hydration"
        );

        // 7. P2-2: Case-insensitive output alias collision tracking in `stats`, `timechart`,
        //    `eventstats`, `top`, and `bin`!
        let (flt_sa, stg_sa) = parse_stages(r#"class_uid=1007 | stats count as AUID by unmapped.auid | rename unmapped.auid as auid | stats sum(AUID) as AUID by auid"#);
        let res_sa = execute_duckdb_pushdown_inner(
            &flt_sa,
            &stg_sa,
            std::slice::from_ref(&reader),
            &[],
            None,
            None,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            Some(1007),
            false,
            false,
            100,
            None,
            SearchLane::Interactive,
            None,
            LateMatMode::ForceWide,
        )
        .expect("stats count/sum as AUID by auid must succeed without DuckDB duplicate column error");
        assert_eq!(res_sa.rows.len(), 2);
        let sa_1000 = res_sa
            .rows
            .iter()
            .find(|r| r["auid"] == "1000")
            .expect("auid=1000 stats group");
        assert_eq!(sa_1000["AUID"].as_f64(), Some(1.0));

        // Direct `| eval auid = unmapped.auid | stats count as AUID by auid`
        let (flt_sa2, stg_sa2) =
            parse_stages(r#"class_uid=1007 | eval auid = unmapped.auid | stats count as AUID by auid"#);
        let res_sa2 = execute_duckdb_pushdown_inner(
            &flt_sa2,
            &stg_sa2,
            std::slice::from_ref(&reader),
            &[],
            None,
            None,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            Some(1007),
            false,
            false,
            100,
            None,
            SearchLane::Interactive,
            None,
            LateMatMode::ForceWide,
        )
        .expect("stats count as AUID by auid must succeed");
        let sa2_1000 = res_sa2
            .rows
            .iter()
            .find(|r| r["auid"] == "1000")
            .expect("auid=1000 stats group");
        assert_eq!(sa2_1000["AUID"], serde_json::json!(1));

        // `| eval COUNT = device.hostname | top COUNT` (field named COUNT collides with `count` output)
        let (flt_top, stg_top) =
            parse_stages(r#"class_uid=1007 | eval COUNT = device.hostname | top COUNT"#);
        let res_top = execute_duckdb_pushdown_inner(
            &flt_top,
            &stg_top,
            std::slice::from_ref(&reader),
            &[],
            None,
            None,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            Some(1007),
            false,
            false,
            100,
            None,
            SearchLane::Interactive,
            None,
            LateMatMode::ForceWide,
        )
        .expect("top COUNT must disambiguate count column cleanly");
        assert_eq!(res_top.rows.len(), 2);
        let top_row = res_top
            .rows
            .iter()
            .find(|r| r["COUNT"] == "prod-linux-01")
            .expect("top COUNT row for prod-linux-01");
        assert_eq!(top_row["count"], serde_json::json!(1));

        // `| eval auid = unmapped.auid | eventstats count as AUID by auid` & `| eval TIME_BUCKET = "x" | bin span=5m`
        let (flt_ev, stg_ev) = parse_stages(
            r#"class_uid=1007 | eval auid = unmapped.auid, TIME_BUCKET = "orig" | eventstats count as AUID by auid | bin span=5m"#,
        );
        let res_ev = execute_duckdb_pushdown_inner(
            &flt_ev,
            &stg_ev,
            std::slice::from_ref(&reader),
            &[],
            None,
            None,
            &rbac,
            &scope,
            DuckDbConfig::default(),
            now_ms,
            None,
            None,
            Some(1007),
            false,
            false,
            100,
            None,
            SearchLane::Interactive,
            None,
            LateMatMode::ForceWide,
        )
        .expect("eventstats as AUID + bin time_bucket against TIME_BUCKET must succeed");
        assert_eq!(res_ev.rows.len(), 2);
        for row in &res_ev.rows {
            assert_eq!(row["AUID"], serde_json::json!(1));
            assert_eq!(row["TIME_BUCKET"], serde_json::json!("orig"));
            assert!(row.get("time_bucket").is_some());
        }

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn timestamp_epoch_ms_normalizes_to_seconds_against_now_in_eval_and_where() {
        use super::super::adapter::compile_core_query;
        use nano_spool::storage::{MemoryByteReader, SegmentWriter, WriterConfig};
        use nano_spool::types::{mint_uuidv8, OcsfRecord};
        use serde_json::json;

        let now_ms = 1_770_000_000_000i64;
        let ts_48h_ago = now_ms - 48 * 3_600 * 1_000;
        let ts_1h_ago = now_ms - 3_600 * 1_000;
        let mk = |seq: u64, ts: i64, host: &str| {
            let payload = json!({
                "class_uid": 1007,
                "time": ts,
                "device": { "hostname": host },
                "process": { "name": "powershell.exe" },
                "risk_score": 50,
            });
            OcsfRecord {
                id: mint_uuidv8(ts, 1007, 1, seq),
                event_time_ms: ts,
                ingest_time_ms: ts + 2_500,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "windows_sysmon".into(),
                wire_bytes: payload.to_string().len(),
                payload,
                matched_rule_ids: Vec::new(),
            }
        };
        let recs = vec![
            mk(1, ts_48h_ago, "old-host"),
            mk(2, ts_1h_ago, "fresh-host"),
        ];
        let (seg_bytes, _) = SegmentWriter::write_to_vec(recs, WriterConfig::default()).unwrap();
        let seg = Arc::new(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(seg_bytes))).unwrap(),
        );
        let rbac = RbacScope::unrestricted();
        let scope = ScopeSet::unrestricted();
        fn extract_cmds(q: &nanosiem_core::query::Query) -> Vec<nanosiem_core::query::Command> {
            match q {
                nanosiem_core::query::Query::Search(_) => Vec::new(),
                nanosiem_core::query::Query::Piped { source, command } => {
                    let mut cmds = extract_cmds(source);
                    cmds.push(command.clone());
                    cmds
                }
            }
        }
        let run = |q: &str, is_raw: bool| {
            let comp = compile_core_query(q, None, now_ms).unwrap();
            let cmds = extract_cmds(&nanosiem_core::query::parse_query(q).unwrap());
            execute_duckdb_pushdown(
                &comp.plan.scan_filter,
                &cmds,
                std::slice::from_ref(&seg),
                &[],
                None,
                None,
                &rbac,
                &scope,
                DuckDbConfig::default(),
                now_ms,
                None,
                None,
                comp.class_uid_hint,
                is_raw,
                false,
                100,
            )
            .unwrap()
        };

        // 1. Core hunt idiom: `eval recent=if(timestamp>=now() - 86400, 1, 0)` marks 48h-old row 0
        //    and 1h-old row 1 (was always 1 before ms-vs-s normalization).
        let res_flag = run(
            "class_uid=1007 | eval recent=if(timestamp>=now() - 86400, 1, 0), age_s=now() - timestamp | sort device.hostname",
            true,
        );
        assert_eq!(res_flag.rows.len(), 2);
        let fresh = res_flag
            .rows
            .iter()
            .find(|r| r["device.hostname"] == "fresh-host")
            .expect("fresh-host row");
        let old = res_flag
            .rows
            .iter()
            .find(|r| r["device.hostname"] == "old-host")
            .expect("old-host row");
        assert_eq!(fresh["recent"].as_f64(), Some(1.0), "{fresh}");
        assert_eq!(old["recent"].as_f64(), Some(0.0), "{old}");
        assert_eq!(fresh["age_s"].as_f64(), Some(3600.0), "{fresh}");
        assert_eq!(old["age_s"].as_f64(), Some(48.0 * 3600.0), "{old}");

        // 2. Filtering `| where recent=1` returns ONLY the 1h-old row.
        let res_filtered = run(
            "class_uid=1007 | eval recent=if(timestamp>=now() - 86400, 1, 0) | where recent=1",
            true,
        );
        assert_eq!(res_filtered.rows.len(), 1, "{:?}", res_filtered.rows);
        assert_eq!(res_filtered.rows[0]["device.hostname"], "fresh-host");

        // 3. Direct `| where timestamp >= now() - 86400` (`FieldFunctionFilter`) also keeps only
        //    the 1h-old row.
        let res_where = run("class_uid=1007 | where timestamp >= now() - 86400", true);
        assert_eq!(res_where.rows.len(), 1, "{:?}", res_where.rows);
        assert_eq!(res_where.rows[0]["device.hostname"], "fresh-host");

        // 4. Multi-stage `eval cutoff = timestamp - 3600 | where timestamp >= cutoff` never
        //    double-divides `cutoff`.
        let res_no_double_div = run(
            "class_uid=1007 | eval cutoff=timestamp - 3600 | where timestamp >= cutoff",
            true,
        );
        assert_eq!(res_no_double_div.rows.len(), 2, "{:?}", res_no_double_div.rows);

        // 5. `stats sum(eval(if(timestamp>=now() - 86400, ...)))` + `earliest`/`latest` still
        //    formats RFC3339 timestamps cleanly AND computes accurate 24h sum!
        let res_stats = run(
            "class_uid=1007 | stats sum(eval(if(timestamp>=now() - 86400, 1, 0))) AS recent_24h, earliest(timestamp) AS first_seen, latest(timestamp) AS last_seen",
            false,
        );
        assert_eq!(res_stats.rows.len(), 1);
        assert_eq!(
            res_stats.rows[0]["recent_24h"].as_f64(),
            Some(1.0),
            "{}",
            res_stats.rows[0]
        );
        assert!(
            res_stats.rows[0]["first_seen"]
                .as_str()
                .is_some_and(|s| s.ends_with('Z') && s.contains('T')),
            "earliest(timestamp) must stay RFC3339: {}",
            res_stats.rows[0]
        );
        assert!(
            res_stats.rows[0]["last_seen"]
                .as_str()
                .is_some_and(|s| s.ends_with('Z') && s.contains('T')),
            "latest(timestamp) must stay RFC3339: {}",
            res_stats.rows[0]
        );

        // 6. `eventstats min(timestamp) as first_ts | eval gap_s = timestamp - first_ts` keeps both
        //    sides in seconds!
        let res_ev = run(
            "class_uid=1007 | eventstats min(timestamp) AS first_ts | eval gap_s=timestamp - first_ts | sort device.hostname",
            true,
        );
        assert_eq!(res_ev.rows.len(), 2);
        let fresh_ev = res_ev
            .rows
            .iter()
            .find(|r| r["device.hostname"] == "fresh-host")
            .unwrap();
        let old_ev = res_ev
            .rows
            .iter()
            .find(|r| r["device.hostname"] == "old-host")
            .unwrap();
        assert_eq!(old_ev["gap_s"].as_f64(), Some(0.0), "{old_ev}");
        assert_eq!(fresh_ev["gap_s"].as_f64(), Some(47.0 * 3600.0), "{fresh_ev}");

        // 7. Explicit `*_ms` storage column arithmetic (`ingest_time_ms - event_time_ms`, used by
        //    Evidence Pack ingest-lag metrics) preserves millisecond units!
        let res_ms = run(
            "class_uid=1007 | eval lag_ms=ingest_time_ms - event_time_ms | sort device.hostname",
            true,
        );
        assert_eq!(res_ms.rows.len(), 2);
        for row in &res_ms.rows {
            assert_eq!(row["lag_ms"].as_f64(), Some(2500.0), "{row}");
        }
    }

    #[test]
    fn nan6432_duckdb_pushdown_or_zero_conversions_and_to_char_parity() {
        use super::super::adapter::compile_core_query;
        use nano_spool::storage::{MemoryByteReader, SegmentWriter, WriterConfig};
        use nano_spool::types::{mint_uuidv8, OcsfRecord};
        use serde_json::json;

        let ts_ms = 1_700_003_661_000i64;
        let ev = json!({
            "class_uid": 1007,
            "activity_id": 1,
            "time": ts_ms,
            "metadata": { "log_source": "edr", "version": "1.10.0" },
            "process": { "name": "curl" },
            "unmapped": {
                "good_i": "42",
                "big_i": "9999999999",
                "bad_i": "oops",
                "good_f": "3.25",
                "nan_s": "NaN",
                "inf_s": "inf"
            }
        });
        let rec = OcsfRecord {
            id: mint_uuidv8(ts_ms, 1007, 1, 1),
            event_time_ms: ts_ms,
            ingest_time_ms: ts_ms,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "edr".to_string(),
            wire_bytes: serde_json::to_vec(&ev).unwrap().len(),
            payload: ev,
            matched_rule_ids: Vec::new(),
        };
        let (seg_bytes, _) =
            SegmentWriter::write_to_vec(vec![rec], WriterConfig::default()).unwrap();
        let seg = Arc::new(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(seg_bytes))).unwrap(),
        );
        fn extract_cmds(q: &nanosiem_core::query::Query) -> Vec<nanosiem_core::query::Command> {
            match q {
                nanosiem_core::query::Query::Search(_) => Vec::new(),
                nanosiem_core::query::Query::Piped { source, command } => {
                    let mut cmds = extract_cmds(source);
                    cmds.push(command.clone());
                    cmds
                }
            }
        }
        let q = r#"class_uid=1007 | eval i1=toIntOrZero(unmapped.good_i), i2=toInt64OrZero(unmapped.big_i), i3=toInt32OrZero(unmapped.big_i), i4=to_int_or_zero(unmapped.bad_i), i5=toIntOrZero(unmapped.missing), f1=toFloatOrZero(unmapped.good_f), f2=toFloat64OrZero(unmapped.nan_s), f3=to_float_or_zero(unmapped.inf_s), f4=to_float(unmapped.missing), tc=to_char(event_time_ms, "%Y-%m-%d %H:%M:%S")"#;
        let comp = compile_core_query(q, None, ts_ms).unwrap();
        let cmds = extract_cmds(&nanosiem_core::query::parse_query(q).unwrap());
        let res = execute_duckdb_pushdown(
            &comp.plan.scan_filter,
            &cmds,
            std::slice::from_ref(&seg),
            &[],
            None,
            None,
            &RbacScope::unrestricted(),
            &ScopeSet::unrestricted(),
            DuckDbConfig::default(),
            ts_ms,
            None,
            None,
            comp.class_uid_hint,
            true,
            false,
            100,
        )
        .unwrap();
        assert_eq!(res.rows.len(), 1);
        let row = &res.rows[0];
        assert_eq!(row["i1"], json!(42), "{row}");
        assert_eq!(row["i2"], json!(9_999_999_999i64), "{row}");
        assert_eq!(row["i3"], json!(0), "toInt32OrZero must return 0 on i32 overflow: {row}");
        assert_eq!(row["i4"], json!(0), "{row}");
        assert_eq!(row["i5"], json!(0), "{row}");
        assert_eq!(row["f1"].as_f64(), Some(3.25), "{row}");
        assert_eq!(row["f2"].as_f64(), Some(0.0), "{row}");
        assert_eq!(row["f3"].as_f64(), Some(0.0), "{row}");
        assert_eq!(row["f4"].as_f64(), Some(0.0), "{row}");
        assert_eq!(row["tc"], json!("2023-11-14 23:14:21"), "{row}");
    }
}
