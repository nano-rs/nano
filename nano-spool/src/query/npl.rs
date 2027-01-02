// SPDX-License-Identifier: AGPL-3.0-or-later

//! Native-nPL Parser & Logical Optimizer.
//!
//! Parses piped nPL strings into a structured `NplPlan`:
//! - Search filter (`field="val"`, `field!="val"`, `field=/regex/i`, `NOT`, `AND`/`OR`, bare keywords,
//!   `elem(enrichments, name="ioc" AND provider="misp")`)
//! - Pipe stages: `| where`, `| rename`, `| eval`, `| stats`, `| timechart`, `| eventstats`,
//!   `| sort`, `| head`, `| table`, `| join`, `| asof_join`
//!
//! Logical Optimizer:
//! - Predicate pushdown through `rename` and group-by keys of `stats`/`timechart`
//! - Backward column pruning (e.g. `H4` reads ONLY `process.cmd_line`, `device.hostname`, `actor.user.name`)
//! - Automatic Gear-1 (pure Rust) vs Gear-2 (Embedded MIT DuckDB) dispatch

use crate::query::compat::{
    extract_array_elems_owned, extract_json_leaf_strings, find_json_string_parent_col,
    json_value_to_canonical_string, try_parse_json_container_str,
    try_parse_json_primitive_array_str, CompatAdapter,
};
use crate::query::filter_eval::{
    numeric_eq, parse_numeric_lit, split_array_bracket_path, CompiledFilter, CompiledFilterNode,
    CompiledInSet, CompiledOp, InMemoryStripeView, NumericLit, PruningPlan, StripeColumnView,
    MAX_PRUNABLE_IN_SET_LEN,
};
use crate::types::{CmpOp, FilterExpr, OcsfVersion};
use aho_corasick::AhoCorasick;
use anyhow::{anyhow, bail, Result};
use chrono::{DateTime, Datelike, NaiveDate, NaiveDateTime, TimeZone, Timelike, Utc};
use serde_json::Value;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

const EVAL_REGEX_CACHE_MAX_ENTRIES: usize = 256;
const EVAL_REGEX_SIZE_LIMIT: usize = 1024 * 1024;
/// Maximum number of matches retained by `rex` unnamed / multi-match extraction.
pub(crate) const GEAR1_REX_MAX_MATCHES: usize = 64;

thread_local! {
    static EVAL_REGEX_CACHE: RefCell<HashMap<String, Option<Arc<regex::Regex>>>> =
        RefCell::new(HashMap::new());
}

pub(crate) fn get_or_compile_cached_regex(pat: &str) -> Option<Arc<regex::Regex>> {
    EVAL_REGEX_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        if let Some(entry) = cache.get(pat) {
            return entry.clone();
        }
        let compiled = regex::RegexBuilder::new(pat)
            .size_limit(EVAL_REGEX_SIZE_LIMIT)
            .dfa_size_limit(EVAL_REGEX_SIZE_LIMIT)
            .build()
            .ok()
            .map(Arc::new);
        if cache.len() >= EVAL_REGEX_CACHE_MAX_ENTRIES {
            cache.clear();
        }
        cache.insert(pat.to_string(), compiled.clone());
        compiled
    })
}

fn eval_cached_regex_match(hay: &str, pat: &str) -> bool {
    get_or_compile_cached_regex(pat).is_some_and(|re| re.is_match(hay))
}

fn eval_cached_regex_extract(hay: &str, pat: &str, group_idx: usize) -> String {
    let Some(re) = get_or_compile_cached_regex(pat) else {
        return String::new();
    };
    re.captures(hay)
        .and_then(|caps| caps.get(group_idx))
        .map(|m| m.as_str().to_string())
        .unwrap_or_default()
}

/// Compile a `rex` regex with strict 1 MiB NFA/DFA limits and thread-local caching.
pub fn compile_cached_rex_regex(pat: &str) -> Result<Arc<regex::Regex>> {
    if let Some(re) = get_or_compile_cached_regex(pat) {
        return Ok(re);
    }
    // Re-run once to return the exact error reason (invalid syntax or size limit exceeded).
    let re = regex::RegexBuilder::new(pat)
        .size_limit(EVAL_REGEX_SIZE_LIMIT)
        .dfa_size_limit(EVAL_REGEX_SIZE_LIMIT)
        .build()
        .map_err(|e| anyhow!("invalid rex regex `{pat}`: {e}"))?;
    Ok(Arc::new(re))
}

/// Extract named capture group names from a `rex` pattern (supports `(?<name>...)` and `(?P<name>...)`).
pub fn extract_rex_capture_names(pat: &str) -> Vec<String> {
    get_or_compile_cached_regex(pat)
        .map(|re| re.capture_names().flatten().map(str::to_string).collect())
        .unwrap_or_default()
}

/// Expand `$0`, `$1`, `${name}`, `$name`, `$$` (and `\1`..`\9` sed backrefs) with a strict
/// pre-allocation byte ceiling matching CF1 empty-match / amplification safety.
fn bounded_rex_expand(
    caps: &regex::Captures<'_>,
    replacement: &str,
    out: &mut String,
    max_bytes: usize,
) -> bool {
    let push_slice = |out: &mut String, s: &str| -> bool {
        if out.len().saturating_add(s.len()) > max_bytes {
            return false;
        }
        out.push_str(s);
        true
    };
    let bytes = replacement.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let ch = bytes[i];
        if ch == b'\\' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() {
            let idx = (bytes[i + 1] - b'0') as usize;
            i += 2;
            if let Some(m) = caps.get(idx) {
                if !push_slice(out, m.as_str()) {
                    return false;
                }
            }
            continue;
        }
        if ch != b'$' {
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i] != b'$' && bytes[i] != b'\\' {
                i += 1;
            }
            if !push_slice(out, &replacement[start..i]) {
                return false;
            }
            continue;
        }
        i += 1;
        if i >= bytes.len() {
            if !push_slice(out, "$") {
                return false;
            }
            break;
        }
        match bytes[i] {
            b'$' => {
                if !push_slice(out, "$") {
                    return false;
                }
                i += 1;
            }
            b'{' => {
                if let Some(rel_end) = replacement[i + 1..].find('}') {
                    let name = &replacement[i + 1..i + 1 + rel_end];
                    i += rel_end + 2;
                    let matched = name
                        .parse::<usize>()
                        .ok()
                        .and_then(|idx| caps.get(idx))
                        .or_else(|| caps.name(name));
                    if let Some(m) = matched {
                        if !push_slice(out, m.as_str()) {
                            return false;
                        }
                    }
                } else if !push_slice(out, "$") {
                    return false;
                }
            }
            b if b.is_ascii_alphanumeric() || b == b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let name = &replacement[start..i];
                let matched = name
                    .parse::<usize>()
                    .ok()
                    .and_then(|idx| caps.get(idx))
                    .or_else(|| caps.name(name));
                if let Some(m) = matched {
                    if !push_slice(out, m.as_str()) {
                        return false;
                    }
                }
            }
            _ => {
                if !push_slice(out, "$") {
                    return false;
                }
            }
        }
    }
    true
}

/// Apply `rex mode=sed` replacement with CF1 empty-match safety and strict [`EvalStringBudget`]
/// enforcement: fails closed (returns `None`) before allocating past `haystack.len() + budget`.
pub(crate) fn bounded_rex_sed_replace(
    re: &regex::Regex,
    haystack: &str,
    replacement: &str,
    budget: &mut EvalStringBudget,
) -> Option<String> {
    let allowed_growth = budget.remaining().min(MAX_EVAL_STRING_GROWTH_BYTES);
    let max_bytes = haystack.len().saturating_add(allowed_growth);
    let mut out = String::with_capacity(haystack.len().min(max_bytes));
    let mut last_end = 0usize;
    let mut match_steps = 0usize;
    // Cap zero-width / total match iterations to guard against degenerate empty-match patterns.
    let max_steps = haystack.len().saturating_add(2).min(65_536);
    for caps in re.captures_iter(haystack) {
        match_steps += 1;
        if match_steps > max_steps {
            budget.remaining = 0;
            return None;
        }
        let m = caps.get(0)?;
        if m.start() > last_end {
            let gap = &haystack[last_end..m.start()];
            if out.len().saturating_add(gap.len()) > max_bytes {
                budget.remaining = 0;
                return None;
            }
            out.push_str(gap);
        }
        if !bounded_rex_expand(&caps, replacement, &mut out, max_bytes) {
            budget.remaining = 0;
            return None;
        }
        last_end = m.end();
    }
    if last_end < haystack.len() {
        let tail = &haystack[last_end..];
        if out.len().saturating_add(tail.len()) > max_bytes {
            budget.remaining = 0;
            return None;
        }
        out.push_str(tail);
    }
    let net_growth = out.len().saturating_sub(haystack.len());
    budget.remaining = budget.remaining.saturating_sub(net_growth);
    Some(out)
}

/// Floor for distinct groups processed in Gear-1 Pure Rust before transparent escalation to Gear-2
/// DuckDB (ensures high-NDV queries spill cleanly to NVMe `temp_directory`!).
pub const GEAR1_MAX_GROUPS: usize = 65_536;

/// Upper bound for explicit `NANO_GEAR1_MAX_GROUPS` overrides (`4,000,000` groups).
pub const GEAR1_MAX_GROUPS_CEILING: usize = 4_000_000;

#[cfg(test)]
thread_local! {
    static GEAR1_MAX_GROUPS_TEST_OVERRIDE: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) fn with_gear1_max_groups_for_test<T>(limit: usize, f: impl FnOnce() -> T) -> T {
    struct Reset(Option<usize>);
    impl Drop for Reset {
        fn drop(&mut self) {
            GEAR1_MAX_GROUPS_TEST_OVERRIDE.with(|c| c.set(self.0));
        }
    }
    let prev = GEAR1_MAX_GROUPS_TEST_OVERRIDE.with(|c| c.replace(Some(limit)));
    let _guard = Reset(prev);
    f()
}

pub(crate) fn parse_gear1_max_groups(raw: Option<&str>, budget_default: usize) -> usize {
    raw.filter(|s| !nano_budget::is_auto_or_empty(s))
        .and_then(|s| s.trim().parse::<usize>().ok())
        .map(|v| v.clamp(GEAR1_MAX_GROUPS, GEAR1_MAX_GROUPS_CEILING))
        .unwrap_or_else(|| budget_default.clamp(GEAR1_MAX_GROUPS, GEAR1_MAX_GROUPS_CEILING))
}

/// Resolve the active Gear-1 group cap from `NANO_GEAR1_MAX_GROUPS` (explicit non-`"auto"`
/// override clamped to `65_536..=4_000_000`) or
/// [`nano_budget::RuntimeResourceBudget::gear1_max_groups`] when unset / `"auto"`.
pub fn configured_gear1_max_groups() -> usize {
    #[cfg(test)]
    if let Some(override_val) = GEAR1_MAX_GROUPS_TEST_OVERRIDE.with(std::cell::Cell::get) {
        return override_val.clamp(GEAR1_MAX_GROUPS, GEAR1_MAX_GROUPS_CEILING);
    }
    parse_gear1_max_groups(
        std::env::var("NANO_GEAR1_MAX_GROUPS").ok().as_deref(),
        nano_budget::RuntimeResourceBudget::detect().gear1_max_groups(),
    )
}

/// Maximum `head N` bound eligible for Gear-1 Pure Rust top-K `sort | head N` on arbitrary columns.
pub const GEAR1_MAX_TOPK_HEAD: usize = 10_000;

/// Maximum explicit `head N` bound eligible for Gear-1 Pure Rust top-K `sort | head N` when
/// sorting by a single primary timestamp key (`event_time_ms`, `time`, `_event_time_ms`).
///
/// Single-key timestamp sorts order stripes by exact footer time bounds and stop early once the
/// top-K cutoff is established, allowing `SIGNALS_RISK_SCAN_CAP + 1` (`50_001`) to finish in
/// Gear-1 Pure Rust over only the newest stripes instead of spilling millions of older rows in
/// Gear-2 DuckDB.
pub const GEAR1_MAX_TIME_TOPK_HEAD: usize = 65_536;

/// Returns true when `keys` is a primary event timestamp sort (`event_time_ms`, `time`, or
/// `_event_time_ms`) — either alone or with a secondary `_id` tie-breaker (`SortKey("_id", _)`),
/// which aligns with exact stripe footer time bounds (every cutoff check uses strict `<`/`>` so
/// equal-millisecond ties across stripes are preserved and ordered by `_id`).
#[inline]
pub fn is_single_key_time_sort(keys: &[SortKey]) -> bool {
    let primary_is_time = matches!(
        keys.first().map(|k| k.field.as_str()),
        Some("event_time_ms" | "time" | "_event_time_ms")
    );
    if !primary_is_time {
        return false;
    }
    match keys.len() {
        1 => true,
        2 => keys[1].field == "_id",
        _ => false,
    }
}

/// Execution engine chosen automatically by the logical optimizer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionGear {
    /// Pure Rust streaming scan & fast-path aggregator over `OCSF-Seg v1` (header-only stats,
    /// filter/rename/eval/table/head, single-stage stats/timechart/top/rare/dedup, bounded sort+head).
    Gear1PureRust,
    /// Zero-copy Arrow -> Embedded MIT DuckDB (high-NDV spilling stats, `eventstats`, unbounded `sort`,
    /// `join`, `asof_join`, multi-stage post-agg pipes).
    Gear2DuckDb,
}

/// Target aggregation operator for [`AggFunc::EvalArg`] (`sum(eval(...))`, `dc(eval(...))`, etc.).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvalAggKind {
    CountField,
    Sum,
    Avg,
    Min,
    Max,
    DistinctCount,
    EstDistinctCount,
    Earliest,
    Latest,
    First,
    Last,
    Stdev,
    Var,
    Range,
    Values,
    List,
    Median,
    /// Percentile in basis points `0..=10_000` (e.g. `9500` for `perc95`).
    Percentile(u16),
}

impl EvalAggKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CountField => "count",
            Self::Sum => "sum",
            Self::Avg => "avg",
            Self::Min => "min",
            Self::Max => "max",
            Self::DistinctCount => "dc",
            Self::EstDistinctCount => "estdc",
            Self::Earliest => "earliest",
            Self::Latest => "latest",
            Self::First => "first",
            Self::Last => "last",
            Self::Stdev => "stdev",
            Self::Var => "var",
            Self::Range => "range",
            Self::Values => "values",
            Self::List => "list",
            Self::Median => "median",
            Self::Percentile(_) => "percentile",
        }
    }
}

/// Aggregate functions supported by `stats`, `timechart`, and `eventstats`.
#[derive(Debug, Clone, PartialEq)]
pub enum AggFunc {
    Count,
    CountField(String),
    /// Conditional count (`count(eval(<filter>))`), evaluated natively in Gear-1 Pure Rust
    /// with dictionary-LUT acceleration and exact column pruning (zero `select_all`!).
    CountEval(Box<FilterExpr>),
    /// General expression-based conditional count (`count(eval(<eval_expr>))`) when the condition
    /// uses dynamic eval expressions beyond `FilterExpr` (e.g., field-to-field comparisons).
    CountEvalExpr(Box<EvalExpr>),
    Sum(String),
    Avg(String),
    Min(String),
    Max(String),
    DistinctCount(String),
    /// Approximate distinct count (`estdc(field)`) backed by a 1 KiB HyperLogLog++ (`p=10`)
    /// sketch in Gear-1 Pure Rust and `approx_count_distinct(...)` in Gear-2 DuckDB (`T2.5`).
    EstDistinctCount(String),
    /// Earliest non-empty field value ordered by `event_time_ms` (`arg_min(col, event_time_ms)`).
    Earliest(String),
    /// Latest non-empty field value ordered by `event_time_ms` (`arg_max(col, event_time_ms)`).
    Latest(String),
    /// First non-empty field value in deterministic scan order.
    First(String),
    /// Last non-empty field value in deterministic scan order.
    Last(String),
    /// Population standard deviation (`stddev_pop`, Welford + Chan parallel merge).
    Stdev(String),
    /// Population variance (`var_pop`, Welford + Chan parallel merge).
    Var(String),
    /// Numeric range (`max - min`).
    Range(String),
    /// Bounded sorted deduplicated string list (`<= 100` items, `<= 16 KiB`/cell, interned).
    Values(String),
    /// Bounded insertion-order string list (`<= 100` items, `<= 16 KiB`/cell, interned).
    List(String),
    /// Median (`50th` percentile, exact `<= 32` / bounded DDSketch `<= 512 B/group`).
    Median(String),
    /// Percentile (`p_x100` in `0..=10_000`, e.g., `9500` for `perc95`, `9900` for `perc99`).
    Percentile(String, u16),
    /// Aggregation guarded by an arbitrary boolean `FilterExpr` (`agg(field) FILTER (WHERE ...)`).
    Filtered {
        inner: Box<AggFunc>,
        filter: Box<FilterExpr>,
    },
    /// Aggregation over a computed [`EvalExpr`] (`sum(eval(if(...)))`, `sum(a + b)`, `dc(eval(...))`).
    EvalArg {
        kind: EvalAggKind,
        expr: Box<EvalExpr>,
    },
}

impl AggFunc {
    /// Validate that every nested [`EvalExpr`] inside this aggregation uses only native functions.
    pub fn validate_eval_functions(&self) -> Result<()> {
        match self {
            Self::CountEvalExpr(expr) | Self::EvalArg { expr, .. } => {
                expr.validate_native_functions()
            }
            Self::Filtered { inner, .. } => inner.validate_eval_functions(),
            _ => Ok(()),
        }
    }

    /// True if this aggregation is a count-like metric (used by detection alert enrichment).
    pub fn is_count_like(&self) -> bool {
        match self {
            Self::Count
            | Self::CountField(_)
            | Self::CountEval(_)
            | Self::CountEvalExpr(_)
            | Self::DistinctCount(_)
            | Self::EstDistinctCount(_) => true,
            Self::Filtered { inner, .. } => inner.is_count_like(),
            Self::EvalArg { kind, .. } => matches!(
                kind,
                EvalAggKind::CountField
                    | EvalAggKind::DistinctCount
                    | EvalAggKind::EstDistinctCount
            ),
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct AggSpec {
    pub func: AggFunc,
    pub alias: String,
}

impl AggSpec {
    pub fn default_alias(func: &AggFunc) -> String {
        match func {
            AggFunc::Count => "count".to_string(),
            AggFunc::CountField(f) => format!("count({f})"),
            AggFunc::CountEval(_) | AggFunc::CountEvalExpr(_) => "count_eval".to_string(),
            AggFunc::Sum(f) => format!("sum({f})"),
            AggFunc::Avg(f) => format!("avg({f})"),
            AggFunc::Min(f) => format!("min({f})"),
            AggFunc::Max(f) => format!("max({f})"),
            AggFunc::DistinctCount(f) => format!("dc({f})"),
            AggFunc::EstDistinctCount(f) => format!("estdc({f})"),
            AggFunc::Earliest(f) => format!("earliest({f})"),
            AggFunc::Latest(f) => format!("latest({f})"),
            AggFunc::First(f) => format!("first({f})"),
            AggFunc::Last(f) => format!("last({f})"),
            AggFunc::Stdev(f) => format!("stdev({f})"),
            AggFunc::Var(f) => format!("var({f})"),
            AggFunc::Range(f) => format!("range({f})"),
            AggFunc::Values(f) => format!("values({f})"),
            AggFunc::List(f) => format!("list({f})"),
            AggFunc::Median(f) => format!("median({f})"),
            AggFunc::Percentile(f, p_x100) => {
                if *p_x100 % 100 == 0 {
                    format!("perc{}({f})", *p_x100 / 100)
                } else {
                    format!("perc{:.2}({f})", (*p_x100 as f64) / 100.0)
                }
            }
            AggFunc::Filtered { inner, .. } => Self::default_alias(inner),
            AggFunc::EvalArg { kind, .. } => format!("{}_eval", kind.as_str()),
        }
    }

    pub fn input_field(&self) -> Option<&str> {
        fn inner_field(f: &AggFunc) -> Option<&str> {
            match f {
                AggFunc::Count | AggFunc::CountEval(_) | AggFunc::CountEvalExpr(_) => None,
                AggFunc::CountField(c)
                | AggFunc::Sum(c)
                | AggFunc::Avg(c)
                | AggFunc::Min(c)
                | AggFunc::Max(c)
                | AggFunc::DistinctCount(c)
                | AggFunc::EstDistinctCount(c)
                | AggFunc::Earliest(c)
                | AggFunc::Latest(c)
                | AggFunc::First(c)
                | AggFunc::Last(c)
                | AggFunc::Stdev(c)
                | AggFunc::Var(c)
                | AggFunc::Range(c)
                | AggFunc::Values(c)
                | AggFunc::List(c)
                | AggFunc::Median(c)
                | AggFunc::Percentile(c, _) => Some(c.as_str()),
                AggFunc::Filtered { inner, .. } => inner_field(inner),
                AggFunc::EvalArg { .. } => None,
            }
        }
        inner_field(&self.func)
    }

    /// Collect all scalar and array columns required to evaluate this aggregation (including
    /// any fields referenced inside [`AggFunc::CountEval`], [`AggFunc::Filtered`],
    /// [`AggFunc::EvalArg`], and `event_time_ms` for `Earliest`/`Latest`).
    pub fn collect_required_fields(
        &self,
        needed: &mut BTreeSet<String>,
        arrays: &mut BTreeSet<String>,
    ) {
        fn collect_func(
            func: &AggFunc,
            needed: &mut BTreeSet<String>,
            arrays: &mut BTreeSet<String>,
        ) {
            match func {
                AggFunc::Count => {}
                AggFunc::CountEval(expr) => {
                    collect_scalar_and_array_fields(expr, needed, arrays);
                }
                AggFunc::CountEvalExpr(expr) => {
                    expr.referenced_fields(needed);
                }
                AggFunc::Earliest(f) | AggFunc::Latest(f) | AggFunc::List(f) => {
                    needed.insert("event_time_ms".to_string());
                    needed.insert(f.clone());
                }
                AggFunc::CountField(f)
                | AggFunc::Sum(f)
                | AggFunc::Avg(f)
                | AggFunc::Min(f)
                | AggFunc::Max(f)
                | AggFunc::DistinctCount(f)
                | AggFunc::EstDistinctCount(f)
                | AggFunc::First(f)
                | AggFunc::Last(f)
                | AggFunc::Stdev(f)
                | AggFunc::Var(f)
                | AggFunc::Range(f)
                | AggFunc::Values(f)
                | AggFunc::Median(f)
                | AggFunc::Percentile(f, _) => {
                    needed.insert(f.clone());
                }
                AggFunc::Filtered { inner, filter } => {
                    collect_func(inner, needed, arrays);
                    collect_scalar_and_array_fields(filter, needed, arrays);
                }
                AggFunc::EvalArg { kind, expr } => {
                    expr.referenced_fields(needed);
                    if matches!(
                        kind,
                        EvalAggKind::Earliest | EvalAggKind::Latest | EvalAggKind::List
                    ) {
                        needed.insert("event_time_ms".to_string());
                    }
                }
            }
        }
        collect_func(&self.func, needed, arrays);
    }
}

/// Scalar expression tree for `| eval dst = <expr>`.
#[derive(Debug, Clone, PartialEq)]
pub enum EvalExpr {
    Field(String),
    StrLit(String),
    NumLit(f64),
    BoolLit(bool),
    FuncCall {
        name: String,
        args: Vec<EvalExpr>,
    },
    Unary {
        op: UnaryOp,
        expr: Box<EvalExpr>,
    },
    Binary {
        op: BinOp,
        left: Box<EvalExpr>,
        right: Box<EvalExpr>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOp {
    Not,
    Neg,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Concat,
    Eq,
    Neq,
    Lt,
    Lte,
    Gt,
    Gte,
    And,
    Or,
    Contains,
    Like,
}

/// How many bytes longer than its longest input a string built by a single `eval` expression
/// may grow cumulatively across all nested operators (f020).
///
/// Field values and literals are already in memory and are never cut. Operators that build a
/// new string (`.`, `concat`, `replace`, `upper`, `base64_encode`, `urlencode`, `defang`,
/// `strftime`) charge their net byte growth (`out_len.saturating_sub(largest_input)`) against
/// a cumulative per-expression budget (and, across chained `PipeStage::Eval` stages on a row,
/// against [`MAX_EVAL_ROW_GROWTH_BYTES`]), checked before the large allocation where the size is
/// knowable up front. Without cumulative accounting, `s . <64KB> . <64KB> ...` or chained
/// `eval` stages could staircase growth linearly per operator/stage.
/// A result over the limit is `null`, the same as any other eval that cannot produce a value.
pub const MAX_EVAL_STRING_GROWTH_BYTES: usize = 64 * 1024;

/// Maximum cumulative string growth across all `PipeStage::Eval` stages evaluated for one row (f020).
pub const MAX_EVAL_ROW_GROWTH_BYTES: usize = 256 * 1024;

/// Cumulative string-growth budget tracked across one or more `EvalExpr` evaluations on a row (f020).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvalStringBudget {
    remaining: usize,
}

impl EvalStringBudget {
    /// Default budget for a single standalone `eval` expression (`64 KiB`).
    pub const fn per_expr() -> Self {
        Self {
            remaining: MAX_EVAL_STRING_GROWTH_BYTES,
        }
    }

    /// Default cumulative budget across all `PipeStage::Eval` stages on a single row (`256 KiB`).
    pub const fn per_row() -> Self {
        Self {
            remaining: MAX_EVAL_ROW_GROWTH_BYTES,
        }
    }

    /// Construct a custom growth budget capped at `limit` bytes.
    pub const fn with_limit(limit: usize) -> Self {
        Self { remaining: limit }
    }

    /// Remaining string-growth bytes available in this budget.
    pub const fn remaining(&self) -> usize {
        self.remaining
    }
}

thread_local! {
    static EVAL_STRING_GROWTH_REMAINING: std::cell::Cell<usize> =
        const { std::cell::Cell::new(MAX_EVAL_STRING_GROWTH_BYTES) };
    static EVAL_STRING_BUDGET_EXCEEDED: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// Panic-safe RAII scope installing an expression-level growth cap and debiting the parent row budget.
struct EvalGrowthScope<'a> {
    prev_remaining: usize,
    prev_exceeded: bool,
    expr_cap: usize,
    parent: Option<&'a mut EvalStringBudget>,
}

impl<'a> EvalGrowthScope<'a> {
    fn enter(parent: Option<&'a mut EvalStringBudget>) -> Self {
        let expr_cap = match parent.as_deref() {
            Some(b) => b.remaining.min(MAX_EVAL_STRING_GROWTH_BYTES),
            None => MAX_EVAL_STRING_GROWTH_BYTES,
        };
        let prev_remaining = EVAL_STRING_GROWTH_REMAINING.with(|cell| cell.replace(expr_cap));
        let prev_exceeded = EVAL_STRING_BUDGET_EXCEEDED.with(|cell| cell.replace(false));
        Self {
            prev_remaining,
            prev_exceeded,
            expr_cap,
            parent,
        }
    }
}

impl Drop for EvalGrowthScope<'_> {
    fn drop(&mut self) {
        let after = EVAL_STRING_GROWTH_REMAINING.with(|cell| cell.replace(self.prev_remaining));
        EVAL_STRING_BUDGET_EXCEEDED.with(|cell| cell.set(self.prev_exceeded));
        if let Some(parent) = self.parent.as_deref_mut() {
            let spent = self.expr_cap.saturating_sub(after);
            parent.remaining = parent.remaining.saturating_sub(spent);
        }
    }
}

#[inline]
fn eval_growth_budget_exceeded() -> bool {
    EVAL_STRING_BUDGET_EXCEEDED.with(std::cell::Cell::get)
}

/// Charge `delta` bytes of net string growth against the active per-expression / per-row budget (f020).
/// Once exceeded within an expression, the scope stays poisoned so outer operators cannot recover
/// from an inner `Null` via `Null.into_string() -> ""`. Zero-growth operations (`delta == 0`) still
/// succeed on an unpoisoned expression even when `remaining == 0` so raw field lookups pass untouched.
fn charge_eval_growth_delta(delta: usize) -> bool {
    if eval_growth_budget_exceeded() {
        return false;
    }
    if delta == 0 {
        return true;
    }
    EVAL_STRING_GROWTH_REMAINING.with(|cell| {
        let rem = cell.get();
        if delta > rem {
            cell.set(0);
            EVAL_STRING_BUDGET_EXCEEDED.with(|flag| flag.set(true));
            false
        } else {
            cell.set(rem - delta);
            true
        }
    })
}

/// Charge net growth `out_len - largest_input` against the active cumulative growth budget (f020).
fn charge_eval_growth(out_len: usize, largest_input: usize) -> bool {
    charge_eval_growth_delta(out_len.saturating_sub(largest_input))
}

/// `Str(out)` when `out`'s net growth fits the active cumulative budget, else `Null` (f020).
fn bounded_eval_str(out: String, largest_input: usize) -> EvalVal {
    if !charge_eval_growth(out.len(), largest_input) {
        EvalVal::Null
    } else {
        EvalVal::Str(out)
    }
}

#[derive(Debug, Clone)]
enum EvalVal {
    Str(String),
    Num(f64),
    Bool(bool),
    List(Vec<String>),
    Null,
}

impl EvalVal {
    fn is_null_or_empty(&self) -> bool {
        match self {
            Self::Null => true,
            Self::Str(s) => s.is_empty(),
            Self::List(v) => v.is_empty(),
            Self::Num(_) | Self::Bool(_) => false,
        }
    }

    fn as_bool(&self) -> bool {
        match self {
            Self::Bool(b) => *b,
            Self::Num(n) => *n != 0.0 && !n.is_nan(),
            Self::Str(s) => {
                let t = s.trim();
                !t.is_empty() && !t.eq_ignore_ascii_case("false") && t != "0"
            }
            Self::List(v) => !v.is_empty(),
            Self::Null => false,
        }
    }

    fn as_num(&self) -> f64 {
        match self {
            Self::Num(n) => {
                if n.is_finite() {
                    *n
                } else {
                    0.0
                }
            }
            Self::Bool(b) => {
                if *b {
                    1.0
                } else {
                    0.0
                }
            }
            Self::Str(s) => parse_eval_num(s),
            Self::List(_) | Self::Null => 0.0,
        }
    }

    fn try_as_num(&self) -> Option<f64> {
        match self {
            Self::Num(n) => n.is_finite().then_some(*n),
            Self::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
            Self::Str(s) => {
                let t = s.trim();
                if t.is_empty() {
                    return None;
                }
                t.parse::<f64>().ok().filter(|v| v.is_finite())
            }
            Self::List(_) | Self::Null => None,
        }
    }

    fn into_string(self) -> String {
        match self {
            Self::Str(s) => s,
            Self::Num(n) => format_eval_num(n),
            Self::Bool(b) => {
                if b {
                    "true".to_string()
                } else {
                    "false".to_string()
                }
            }
            Self::List(v) => serde_json::to_string(&v).unwrap_or_default(),
            Self::Null => String::new(),
        }
    }

    /// Extract a multivalue list: `EvalVal::List` directly, OR a JSON-encoded array string
    /// (preserving `eval parts=split(ip, ".") | eval p0=mvindex(parts, 0)` across stages!),
    /// OR a scalar (`None` indicates scalar so `mvcount`/`mvjoin`/`mvfind` keep exact scalar semantics).
    fn into_list_or_scalar(self) -> std::result::Result<Vec<String>, String> {
        match self {
            Self::List(v) => Ok(v),
            Self::Str(s) => {
                let trimmed = s.trim();
                if trimmed.starts_with('[') && trimmed.ends_with(']') {
                    if let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(trimmed) {
                        let out: Vec<String> = arr
                            .iter()
                            .map(json_value_to_canonical_string)
                            .collect();
                        return Ok(out);
                    }
                }
                Err(s)
            }
            Self::Null => Err(String::new()),
            other => Err(other.into_string()),
        }
    }

    fn into_json_value(self) -> serde_json::Value {
        match self {
            Self::Str(s) => serde_json::Value::String(s),
            Self::Bool(b) => serde_json::Value::Bool(b),
            Self::List(v) => {
                serde_json::Value::Array(v.into_iter().map(serde_json::Value::String).collect())
            }
            Self::Null => serde_json::Value::Null,
            Self::Num(n) => {
                if !n.is_finite() {
                    return serde_json::Value::from(0);
                }
                let clean = if n == 0.0 { 0.0 } else { n };
                if clean.fract() == 0.0
                    && clean >= i64::MIN as f64
                    && clean <= i64::MAX as f64
                {
                    serde_json::Value::from(clean as i64)
                } else {
                    serde_json::Number::from_f64(clean)
                        .map(serde_json::Value::Number)
                        .unwrap_or_else(|| serde_json::Value::from(0))
                }
            }
        }
    }
}

#[inline]
pub(crate) fn parse_eval_num(s: &str) -> f64 {
    let t = s.trim();
    if t.eq_ignore_ascii_case("true") {
        1.0
    } else if t.eq_ignore_ascii_case("false") {
        0.0
    } else {
        t.parse::<f64>().ok().filter(|v| v.is_finite()).unwrap_or(0.0)
    }
}

/// `+ - * / %` on eval numbers: dividing by zero and overflow give 0.
#[inline]
fn eval_arithmetic_op(op: BinOp, l: f64, r: f64) -> f64 {
    let res = match op {
        BinOp::Add => l + r,
        BinOp::Sub => l - r,
        BinOp::Mul => l * r,
        BinOp::Div if r != 0.0 => l / r,
        BinOp::Mod if r != 0.0 => l % r,
        _ => 0.0,
    };
    if res.is_finite() {
        res
    } else {
        0.0
    }
}

#[inline]
fn format_eval_num(n: f64) -> String {
    if !n.is_finite() {
        return "0".to_string();
    }
    let clean = if n == 0.0 { 0.0 } else { n };
    if clean.fract() == 0.0 && clean >= i64::MIN as f64 && clean <= i64::MAX as f64 {
        format!("{}", clean as i64)
    } else {
        clean.to_string()
    }
}

/// Case-insensitive string equality (fast ASCII zero-alloc path + full Unicode fallback).
#[inline]
pub fn str_eq_ci(a: &str, b: &str) -> bool {
    if a.is_ascii() && b.is_ascii() {
        a.eq_ignore_ascii_case(b)
    } else {
        a.to_lowercase() == b.to_lowercase()
    }
}

/// Returns `true` if `field` is an OCSF IP address field eligible for implicit CIDR containment
/// (e.g. `src_endpoint.ip="10.0.0.0/8"`, `dst_endpoint.ip="2001:db8::/32"`).
pub fn is_ip_field(field: &str) -> bool {
    let clean = field.replace("[]", "");
    let lower = clean.to_ascii_lowercase();
    lower == "ip"
        || lower == "src_ip"
        || lower == "dst_ip"
        || lower == "dest_ip"
        || lower == "client_ip"
        || lower == "server_ip"
        || lower == "nat_ip"
        || lower.ends_with(".ip")
        || lower.ends_with(".ips")
        || lower.ends_with(".ip_address")
        || lower.ends_with("_ip")
        || lower.ends_with("_ips")
}

/// Parsed IPv4 or IPv6 CIDR prefix for O(1) bitmask containment checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParsedCidr {
    V4 { net: u32, mask: u32, prefix: u8 },
    V6 { net: u128, mask: u128, prefix: u8 },
}

/// Parse an IPv4 or IPv6 address, folding IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to IPv4.
#[inline]
pub fn parse_ip_addr_normalized(s: &str) -> Option<IpAddr> {
    let ip: IpAddr = s.trim().parse().ok()?;
    Some(match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    })
}

/// Parse an IPv4 or IPv6 CIDR literal (`10.0.0.0/8`, `2001:db8::/32`, `::ffff:10.0.0.0/104`).
pub fn parse_ip_cidr(cidr: &str) -> Option<ParsedCidr> {
    let (net_str, prefix_str) = cidr.trim().split_once('/')?;
    let raw_ip: IpAddr = net_str.trim().parse().ok()?;
    let prefix: u8 = prefix_str.trim().parse().ok()?;
    match raw_ip {
        IpAddr::V4(v4) => {
            if prefix > 32 {
                return None;
            }
            let mask = if prefix == 0 {
                0u32
            } else {
                !0u32 << (32 - prefix)
            };
            Some(ParsedCidr::V4 {
                net: u32::from(v4) & mask,
                mask,
                prefix,
            })
        }
        IpAddr::V6(v6) => {
            if prefix > 128 {
                return None;
            }
            // Fold IPv4-mapped IPv6 CIDRs (`::ffff:10.0.0.0/104` -> `10.0.0.0/8`) whenever
            // the prefix length is `/96..=128`, matching `parse_ip_addr_normalized`.
            if let Some(v4) = v6.to_ipv4_mapped() {
                if prefix >= 96 {
                    let v4_prefix = prefix - 96;
                    let mask = if v4_prefix == 0 {
                        0u32
                    } else {
                        !0u32 << (32 - v4_prefix)
                    };
                    return Some(ParsedCidr::V4 {
                        net: u32::from(v4) & mask,
                        mask,
                        prefix: v4_prefix,
                    });
                }
            }
            let mask = if prefix == 0 {
                0u128
            } else {
                !0u128 << (128 - prefix)
            };
            Some(ParsedCidr::V6 {
                net: u128::from(v6) & mask,
                mask,
                prefix,
            })
        }
    }
}

/// Evaluate whether `ip_str` falls inside `cidr`.
#[inline]
pub fn ip_str_in_cidr(ip_str: &str, cidr: ParsedCidr) -> bool {
    let Some(ip) = parse_ip_addr_normalized(ip_str) else {
        return false;
    };
    match (ip, cidr) {
        (IpAddr::V4(v4), ParsedCidr::V4 { net, mask, .. }) => (u32::from(v4) & mask) == net,
        (IpAddr::V6(v6), ParsedCidr::V6 { net, mask, .. }) => (u128::from(v6) & mask) == net,
        _ => false,
    }
}

/// Check whether `ip_str` belongs to RFC 1918 / loopback IPv4 ranges
/// (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8`) or private/local IPv6 ranges
/// (`::1/128`, `fc00::/7` ULA, `fe80::/10` link-local).
#[inline]
pub fn is_rfc1918_ip(ip_str: &str) -> bool {
    match parse_ip_addr_normalized(ip_str) {
        Some(IpAddr::V4(v4)) => is_rfc1918_u32(u32::from(v4)),
        Some(IpAddr::V6(v6)) => is_private_ipv6(v6),
        None => false,
    }
}

/// Private / local IPv6 check: loopback (`::1/128`), ULA (`fc00::/7`), link-local (`fe80::/10`).
#[inline]
pub const fn is_private_ipv6(v6: std::net::Ipv6Addr) -> bool {
    let seg0 = v6.segments()[0];
    v6.is_loopback() || (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
}

/// Fast 2ns bitwise RFC-1918 + loopback test on a big-endian IPv4 `u32`.
#[inline]
pub const fn is_rfc1918_u32(bits: u32) -> bool {
    (bits & 0xFF00_0000) == 0x0A00_0000 // 10.0.0.0/8
        || (bits & 0xFFF0_0000) == 0xAC10_0000 // 172.16.0.0/12
        || (bits & 0xFFFF_0000) == 0xC0A8_0000 // 192.168.0.0/16
        || (bits & 0xFF00_0000) == 0x7F00_0000 // 127.0.0.0/8
}

/// Fast 2ns bitwise non-public IPv4 test (`10/8`, `172.16/12`, `192.168/16`, `127/8`,
/// plus optional link-local `169.254/16` and `0/8`) on a big-endian IPv4 `u32`.
#[inline]
pub const fn is_non_public_ipv4_u32(bits: u32, include_link_local: bool, include_zero: bool) -> bool {
    is_rfc1918_u32(bits)
        || (include_link_local && (bits & 0xFFFF_0000) == 0xA9FE_0000) // 169.254.0.0/16
        || (include_zero && (bits & 0xFF00_0000) == 0x0000_0000) // 0.0.0.0/8
}

/// Check whether `ip_str` is a valid public IPv4 or IPv6 address (excluding RFC1918, loopback,
/// link-local, unspecified, ULA `fc00::/7`, multicast `ff00::/8`, RFC 3849 documentation
/// `2001:db8::/32`, and `0.0.0.0/8`).
#[inline]
pub fn is_public_ip_str(ip_str: &str) -> bool {
    match parse_ip_addr_normalized(ip_str) {
        Some(IpAddr::V4(v4)) => !is_non_public_ipv4_u32(u32::from(v4), true, true),
        Some(IpAddr::V6(v6)) => {
            let segs = v6.segments();
            let is_doc_v6 = segs[0] == 0x2001 && segs[1] == 0x0db8;
            !is_private_ipv6(v6) && !v6.is_unspecified() && !v6.is_multicast() && !is_doc_v6
        }
        None => false,
    }
}

/// Check whether `ip_str` is a loopback address (`127.0.0.0/8` or `::1`).
#[inline]
pub fn is_loopback_ip_str(ip_str: &str) -> bool {
    parse_ip_addr_normalized(ip_str).is_some_and(|ip| ip.is_loopback())
}

/// Maximum string length bound lowered directly into `FilterExpr` (`^(?s).{min,max}$`) so both
/// Gear-1 (`CiOp::ByteLenRange`) and fallback Gear-2 DuckDB RE2 compile cleanly without blowing
/// RE2's repetition limit.
pub const MAX_NATIVE_BYTE_LEN_FILTER: usize = 4_096;

/// Lower a character-length range predicate (`min <= len(field) <= max`) into a sound `FilterExpr`
/// that executes in 2ns via `CiOp::ByteLenRange` in Gear-1 (including O(|dict|) `DictLut`) AND
/// maintains 100% identical semantics if escalated to Gear-2 DuckDB (`regexp_matches`)!
pub fn byte_len_range_to_filter(
    field: &str,
    min: usize,
    max: Option<usize>,
) -> Option<FilterExpr> {
    if let Some(m) = max {
        if min > m {
            return Some(FilterExpr::Not(Box::new(FilterExpr::True)));
        }
        if m > MAX_NATIVE_BYTE_LEN_FILTER {
            return None;
        }
        if min == 0 && m == 0 {
            return Some(FilterExpr::Compare {
                field: field.to_string(),
                op: CmpOp::Eq,
                value: String::new(),
            });
        }
    } else {
        if min == 0 {
            return Some(FilterExpr::True);
        }
        if min == 1 {
            return Some(FilterExpr::Compare {
                field: field.to_string(),
                op: CmpOp::Neq,
                value: String::new(),
            });
        }
        if min > MAX_NATIVE_BYTE_LEN_FILTER {
            return None;
        }
    }

    // Chunk quantifiers at <= 500 so RE2 (max single quantifier 1000) and regex-automata always
    // accept the fallback regex if a query escalates to Gear-2 DuckDB.
    const CHUNK: usize = 500;
    let mut pat = String::from("^(?s)");
    match max {
        None => {
            let mut rem = min;
            while rem > CHUNK {
                pat.push_str(".{500}");
                rem -= CHUNK;
            }
            pat.push_str(&format!(".{{{rem},}}$"));
        }
        Some(m) if m == min => {
            let mut rem = min;
            while rem > CHUNK {
                pat.push_str(".{500}");
                rem -= CHUNK;
            }
            pat.push_str(&format!(".{{{rem}}}$"));
        }
        Some(m) => {
            // min <= m: emit `min` mandatory chars (chunked) + `(m - min)` optional chars (chunked).
            let mut rem_min = min;
            while rem_min > CHUNK {
                pat.push_str(".{500}");
                rem_min -= CHUNK;
            }
            if rem_min > 0 {
                pat.push_str(&format!(".{{{rem_min}}}"));
            }
            let mut rem_opt = m - min;
            while rem_opt > CHUNK {
                pat.push_str(".{0,500}");
                rem_opt -= CHUNK;
            }
            if rem_opt > 0 {
                pat.push_str(&format!(".{{0,{rem_opt}}}"));
            }
            pat.push('$');
        }
    }
    Some(FilterExpr::Compare {
        field: field.to_string(),
        op: CmpOp::Regex,
        value: pat,
    })
}

/// Return IP version (`4` for IPv4, `6` for IPv6, `0` otherwise).
#[inline]
pub fn ip_version_num(ip_str: &str) -> u8 {
    match ip_str.trim().parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => 4,
        Ok(IpAddr::V6(_)) => 6,
        Err(_) => 0,
    }
}

/// Compute Shannon entropy (bits per character) of `s`. Empty strings return `0.0`.
pub fn compute_shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts: HashMap<char, usize> = HashMap::new();
    let mut total = 0usize;
    for ch in s.chars() {
        *counts.entry(ch).or_insert(0) += 1;
        total += 1;
    }
    if total == 0 {
        return 0.0;
    }
    let total_f = total as f64;
    let mut h = 0.0f64;
    for &cnt in counts.values() {
        let p = (cnt as f64) / total_f;
        h -= p * p.log2();
    }
    if h == 0.0 { 0.0 } else { h }
}

/// Pure-Rust RFC 4648 standard Base64 encoder (with `=` padding).
pub fn base64_encode_std(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Pure-Rust RFC 4648 Base64 decoder (standard `+/` and URL-safe `-_`, optional padding).
/// Returns `""` on malformed input or invalid UTF-8 (matching DuckDB `COALESCE(TRY(decode(from_base64(s))), '')`).
pub fn base64_decode_utf8(input: &str) -> String {
    let mut vals: Vec<u8> = Vec::with_capacity(input.len());
    let mut saw_pad = false;
    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            saw_pad = true;
            continue;
        }
        if saw_pad {
            return String::new();
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return String::new(),
        };
        vals.push(v);
    }
    if vals.len() % 4 == 1 {
        return String::new();
    }
    let mut bytes = Vec::with_capacity((vals.len() * 3) / 4);
    for chunk in vals.chunks(4) {
        let a = chunk[0];
        let b = chunk[1];
        bytes.push((a << 2) | (b >> 4));
        if chunk.len() >= 3 {
            let c = chunk[2];
            bytes.push((b << 4) | (c >> 2));
            if chunk.len() == 4 {
                let d = chunk[3];
                bytes.push((c << 6) | d);
            }
        }
    }
    String::from_utf8(bytes).unwrap_or_default()
}

/// Pure-Rust hex decoder (strips optional `0x`/`0X`). Returns `""` on invalid hex or UTF-8.
pub fn hex_decode_utf8(input: &str) -> String {
    let trimmed = input.trim();
    let hex_str = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let raw = hex_str.as_bytes();
    if raw.len() % 2 != 0 {
        return String::new();
    }
    let mut bytes = Vec::with_capacity(raw.len() / 2);
    for pair in raw.chunks_exact(2) {
        let hi = match pair[0] {
            b'0'..=b'9' => pair[0] - b'0',
            b'a'..=b'f' => pair[0] - b'a' + 10,
            b'A'..=b'F' => pair[0] - b'A' + 10,
            _ => return String::new(),
        };
        let lo = match pair[1] {
            b'0'..=b'9' => pair[1] - b'0',
            b'a'..=b'f' => pair[1] - b'a' + 10,
            b'A'..=b'F' => pair[1] - b'A' + 10,
            _ => return String::new(),
        };
        bytes.push((hi << 4) | lo);
    }
    String::from_utf8(bytes).unwrap_or_default()
}

/// Extract lowercased hostname/domain from a URL or bare host string.
pub fn extract_domain_str(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return String::new();
    }
    let rest = if let Some(idx) = lower.find("://") {
        let scheme = &lower[..idx];
        if !scheme.is_empty()
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            &lower[idx + 3..]
        } else {
            lower.as_str()
        }
    } else {
        lower.as_str()
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = host_port.split(':').next().unwrap_or(host_port);
    host.to_string()
}

/// Extract lowercased TLD (final label after `.`) from a URL or domain string.
pub fn extract_tld_str(raw: &str) -> String {
    let host = extract_domain_str(raw);
    let trimmed = host.trim_end_matches('.');
    match trimmed.rsplit_once('.') {
        Some((_, tld)) => tld.to_string(),
        None => String::new(),
    }
}

/// Defang a URL/domain/IP (`http` -> `hxxp`, `.` -> `[.]`).
pub fn defang_str(raw: &str) -> String {
    raw.replace("http", "hxxp").replace('.', "[.]")
}

/// Refang a defanged URL/domain/IP (`hxxp` -> `http`, `[.]` -> `.`, `[://]` -> `://`).
pub fn refang_str(raw: &str) -> String {
    raw.replace("hxxp", "http")
        .replace("[.]", ".")
        .replace("[://]", "://")
}

/// RFC 3986 percent-encoder (`A-Za-z0-9_.~-` unescaped, all other UTF-8 bytes `%XX`).
pub fn url_encode_str(raw: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

/// Percent-decoder (`%XX` and `+` -> space).
pub fn url_decode_str(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let h = |b: u8| match b {
                b'0'..=b'9' => Some(b - b'0'),
                b'a'..=b'f' => Some(b - b'a' + 10),
                b'A'..=b'F' => Some(b - b'A' + 10),
                _ => None,
            };
            if let (Some(hi), Some(lo)) = (h(bytes[i + 1]), h(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| raw.to_string())
}

/// Parse an eval timestamp (epoch seconds, epoch milliseconds >= 1e11, or RFC3339/ISO string) to UTC.
fn parse_eval_timestamp_utc(val: &EvalVal) -> Option<DateTime<Utc>> {
    let from_num = |n: f64| -> Option<DateTime<Utc>> {
        if !n.is_finite() {
            return None;
        }
        let ms = if n.abs() >= 100_000_000_000.0 {
            n.trunc() as i64
        } else {
            (n * 1000.0).round() as i64
        };
        Utc.timestamp_millis_opt(ms).single()
    };
    match val {
        EvalVal::Num(n) => from_num(*n),
        EvalVal::Str(s) => {
            let t = s.trim();
            if t.is_empty() {
                return None;
            }
            if let Ok(n) = t.parse::<f64>() {
                return from_num(n);
            }
            if let Ok(dt) = DateTime::parse_from_rfc3339(t) {
                return Some(dt.with_timezone(&Utc));
            }
            for fmt in [
                "%Y-%m-%d %H:%M:%S%.f",
                "%Y-%m-%dT%H:%M:%S%.f",
                "%Y-%m-%d %H:%M:%S",
                "%Y-%m-%dT%H:%M:%S",
            ] {
                if let Ok(ndt) = NaiveDateTime::parse_from_str(t, fmt) {
                    return Some(ndt.and_utc());
                }
            }
            if let Ok(nd) = NaiveDate::parse_from_str(t, "%Y-%m-%d") {
                return nd.and_hms_opt(0, 0, 0).map(|ndt| ndt.and_utc());
            }
            None
        }
        _ => None,
    }
}

fn eval_date_trunc_utc(unit: &str, dt: DateTime<Utc>) -> Option<String> {
    let trunc = match unit.trim().to_ascii_lowercase().as_str() {
        "second" => dt.date_naive().and_hms_opt(dt.hour(), dt.minute(), dt.second())?,
        "minute" => dt.date_naive().and_hms_opt(dt.hour(), dt.minute(), 0)?,
        "hour" => dt.date_naive().and_hms_opt(dt.hour(), 0, 0)?,
        "day" => dt.date_naive().and_hms_opt(0, 0, 0)?,
        "week" => {
            let days_from_mon = dt.weekday().num_days_from_monday() as i64;
            let mon = dt
                .date_naive()
                .checked_sub_signed(chrono::Duration::days(days_from_mon))?;
            mon.and_hms_opt(0, 0, 0)?
        }
        "month" => NaiveDate::from_ymd_opt(dt.year(), dt.month(), 1)?.and_hms_opt(0, 0, 0)?,
        "quarter" => {
            let q_month = ((dt.month() - 1) / 3) * 3 + 1;
            NaiveDate::from_ymd_opt(dt.year(), q_month, 1)?.and_hms_opt(0, 0, 0)?
        }
        "year" => NaiveDate::from_ymd_opt(dt.year(), 1, 1)?.and_hms_opt(0, 0, 0)?,
        _ => return None,
    };
    Some(trunc.and_utc().format("%Y-%m-%dT%H:%M:%SZ").to_string())
}

fn eval_date_part_utc(part: &str, dt: DateTime<Utc>) -> Option<f64> {
    Some(match part.trim().to_ascii_lowercase().as_str() {
        "year" => dt.year() as f64,
        "quarter" => (((dt.month() - 1) / 3) + 1) as f64,
        "month" => dt.month() as f64,
        "week" => dt.iso_week().week() as f64,
        "day" => dt.day() as f64,
        "hour" => dt.hour() as f64,
        "minute" => dt.minute() as f64,
        "second" => dt.second() as f64,
        "dayofweek" | "dow" | "isodow" => dt.weekday().number_from_monday() as f64,
        "dayofyear" | "doy" => dt.ordinal() as f64,
        "epoch" => (dt.timestamp_millis() as f64) / 1000.0,
        _ => return None,
    })
}

fn eval_strptime_utc(input: &str, fmt: &str) -> Option<f64> {
    let s = input.trim();
    if s.is_empty() || fmt.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_str(s, fmt) {
        return Some((dt.timestamp_millis() as f64) / 1000.0);
    }
    if let Ok(ndt) = NaiveDateTime::parse_from_str(s, fmt) {
        return Some((ndt.and_utc().timestamp_millis() as f64) / 1000.0);
    }
    if let Ok(nd) = NaiveDate::parse_from_str(s, fmt) {
        if let Some(ndt) = nd.and_hms_opt(0, 0, 0) {
            return Some((ndt.and_utc().timestamp_millis() as f64) / 1000.0);
        }
    }
    None
}

/// Case-insensitive + implicit IPv4/IPv6 CIDR compiled operator wrapping [`CompiledOp`].
#[derive(Debug, Clone)]
pub enum CiOp {
    EqCi {
        rhs_lower: String,
        is_ascii: bool,
        /// Round 3 #8: numeric literal, compared numerically against numeric values.
        rhs_num: Option<NumericLit>,
    },
    NeqCi {
        rhs_lower: String,
        is_ascii: bool,
        rhs_num: Option<NumericLit>,
    },
    IpCidr {
        cidr: ParsedCidr,
        raw_lower: String,
    },
    NotIpCidr {
        cidr: ParsedCidr,
        raw_lower: String,
    },
    InSetCi {
        /// Shared `O(1)` case-insensitive + numeric-aware set (`Arc::clone` from `CompiledOp::InSet`,
        /// avoiding duplicate `HashSet<String>` copies across columns; Opus 5.5 H1/H2/M2).
        set: Arc<CompiledInSet>,
        cidrs: Vec<ParsedCidr>,
        /// Pre-computed ONCE at query compile time so `CiStripePreparedEval::prepare`
        /// reuses packed `u32` IPv4 / `i128` sets in `O(1)` (`Arc::clone`) instead of
        /// re-parsing 150k IOC strings on every stripe!
        ipv4_prepared: Option<PreparedIpv4Op>,
        int_prepared: Option<PreparedIntOp>,
    },
    /// Native 5ns case-insensitive prefix check lowered from `RegexIgnoreCase("^<lit>.*$")`
    /// or `RegexIgnoreCase("^<lit>")` (zero NFA/DFA overhead!).
    PrefixCi {
        prefix_lower: String,
        is_ascii: bool,
        /// When lowered from `^<lit>.*$` (without `(?s)`), match regex `.` semantics by
        /// rejecting embedded `\n` after the prefix.
        reject_newline: bool,
    },
    /// Native 5ns case-insensitive suffix check lowered from `RegexIgnoreCase("^.*<lit>$")`,
    /// `RegexIgnoreCase(".*<lit>$")`, or `RegexIgnoreCase("<lit>$")` (zero NFA/DFA overhead!).
    SuffixCi {
        suffix_lower: String,
        is_ascii: bool,
        /// When lowered from `^.*<lit>$` (without `(?s)`), reject embedded `\n` before the suffix.
        reject_newline: bool,
    },
    /// Native 2ns string character-length range predicate lowered from `len(field) >= N` /
    /// `<= N` / `= N` (`^(?s).{min,max}$`), evaluated in O(1) directly inside `DictLut` or on
    /// borrowed strings with zero allocations!
    ByteLenRange {
        min: usize,
        max: Option<usize>,
    },
    /// Delegates all remaining operators (`Contains`, `ContainsIgnoreCase`, `Regex`,
    /// `Gt`, `Gte`, `Lt`, `Lte`) directly to `CompiledOp`.
    Inner(CompiledOp),
    /// Regex with a pre-extracted mandatory literal for zero-alloc SIMD pre-filtering
    /// (`memchr::memmem` for case-sensitive literals; Teddy `AhoCorasick` for ASCII case-insensitive
    /// literals) before invoking `MetaRegex` on contiguous [`ByteViewColumn`] FSST slices (`T2.2`).
    RegexPre {
        re: crate::query::filter_eval::CompiledRegex,
        /// Exact case-sensitive mandatory literal bytes (checked via `memchr::memmem`).
        cs_literal: Option<Arc<[u8]>>,
        /// ASCII case-insensitive mandatory literal automaton (checked when haystack is ASCII).
        ci_ascii_ac: Option<Arc<AhoCorasick>>,
    },
}

/// Extract a sound mandatory literal from `re` for whole-buffer / per-row SIMD pre-filtering
/// (`0%` false negatives).
fn extract_regex_simd_prefilter(
    re: &crate::query::filter_eval::CompiledRegex,
) -> (Option<Arc<[u8]>>, Option<Arc<AhoCorasick>>) {
    use regex_syntax::hir::{literal, Hir, HirKind};

    fn longest_concat_literal(hir: &Hir) -> Option<Vec<u8>> {
        match hir.kind() {
            HirKind::Literal(lit) if !lit.0.is_empty() => Some(lit.0.to_vec()),
            HirKind::Capture(c) => longest_concat_literal(&c.sub),
            HirKind::Concat(subs) => {
                let mut best: Option<Vec<u8>> = None;
                for sub in subs {
                    if let Some(cand) = longest_concat_literal(sub) {
                        if best.as_ref().is_none_or(|b| cand.len() > b.len()) {
                            best = Some(cand);
                        }
                    }
                }
                best
            }
            _ => None,
        }
    }

    // 1. Exact case-sensitive `memchr::memmem` literal when pattern has no inline flag toggles.
    if !re.case_insensitive && !re.pattern.contains("(?") {
        if let Ok(hir) = regex_syntax::ParserBuilder::new()
            .case_insensitive(false)
            .build()
            .parse(&re.pattern)
        {
            let mut best: Option<Vec<u8>> = None;
            for kind in [literal::ExtractKind::Prefix, literal::ExtractKind::Suffix] {
                let mut ext = literal::Extractor::new();
                ext.kind(kind);
                let seq = ext.extract(&hir);
                if let Some(lits) = seq.literals() {
                    if lits.len() == 1 && !lits[0].is_empty() {
                        let b = lits[0].as_bytes().to_vec();
                        if best.as_ref().is_none_or(|cur| b.len() > cur.len()) {
                            best = Some(b);
                        }
                    }
                }
            }
            if let Some(inner) = longest_concat_literal(&hir) {
                if best.as_ref().is_none_or(|cur| inner.len() > cur.len()) {
                    best = Some(inner);
                }
            }
            if let Some(lit) = best {
                return (Some(Arc::from(lit.into_boxed_slice())), None);
            }
        }
    }

    fn longest_ci_ascii_concat_literal(hir: &Hir) -> Option<String> {
        use regex_syntax::hir::Class;
        fn single_ci_ascii_char(h: &Hir) -> Option<u8> {
            match h.kind() {
                HirKind::Class(Class::Unicode(cls)) => {
                    let mut ranges = cls.iter();
                    let r1 = ranges.next()?;
                    if let Some(r2) = ranges.next() {
                        if ranges.next().is_some() {
                            return None;
                        }
                        if r1.start() == r1.end() && r2.start() == r2.end() {
                            let c1 = r1.start();
                            let c2 = r2.start();
                            if c1.is_ascii_alphabetic()
                                && c2.is_ascii_alphabetic()
                                && c1.eq_ignore_ascii_case(&c2)
                            {
                                return Some(c1.to_ascii_lowercase() as u8);
                            }
                        }
                        None
                    } else if r1.start() == r1.end() && r1.start().is_ascii() {
                        Some((r1.start() as u8).to_ascii_lowercase())
                    } else {
                        None
                    }
                }
                HirKind::Class(Class::Bytes(cls)) => {
                    let mut ranges = cls.iter();
                    let r1 = ranges.next()?;
                    if let Some(r2) = ranges.next() {
                        if ranges.next().is_some() {
                            return None;
                        }
                        if r1.start() == r1.end() && r2.start() == r2.end() {
                            let b1 = r1.start();
                            let b2 = r2.start();
                            if b1.is_ascii_alphabetic()
                                && b2.is_ascii_alphabetic()
                                && b1.eq_ignore_ascii_case(&b2)
                            {
                                return Some(b1.to_ascii_lowercase());
                            }
                        }
                        None
                    } else if r1.start() == r1.end() && r1.start().is_ascii() {
                        Some(r1.start().to_ascii_lowercase())
                    } else {
                        None
                    }
                }
                _ => None,
            }
        }

        match hir.kind() {
            HirKind::Literal(lit) if !lit.0.is_empty() && lit.0.is_ascii() => {
                std::str::from_utf8(&lit.0).ok().map(|s| s.to_ascii_lowercase())
            }
            HirKind::Capture(c) => longest_ci_ascii_concat_literal(&c.sub),
            HirKind::Concat(subs) => {
                let mut best = String::new();
                let mut cur = String::new();
                let flush = |cur: &mut String, best: &mut String| {
                    if cur.len() > best.len() {
                        best.clear();
                        best.push_str(cur);
                    }
                    cur.clear();
                };
                for sub in subs {
                    match sub.kind() {
                        HirKind::Literal(lit) if lit.0.is_ascii() => {
                            if let Ok(s) = std::str::from_utf8(&lit.0) {
                                cur.push_str(&s.to_ascii_lowercase());
                            } else {
                                flush(&mut cur, &mut best);
                            }
                        }
                        HirKind::Capture(c) => {
                            if let Some(b) = single_ci_ascii_char(&c.sub) {
                                cur.push(b as char);
                            } else {
                                flush(&mut cur, &mut best);
                                if let Some(inner) = longest_ci_ascii_concat_literal(&c.sub) {
                                    if inner.len() > best.len() {
                                        best = inner;
                                    }
                                }
                            }
                        }
                        _ => {
                            if let Some(b) = single_ci_ascii_char(sub) {
                                cur.push(b as char);
                            } else {
                                flush(&mut cur, &mut best);
                            }
                        }
                    }
                }
                flush(&mut cur, &mut best);
                if best.is_empty() { None } else { Some(best) }
            }
            _ => None,
        }
    }

    // 2. ASCII case-insensitive mandatory literal (safe whenever haystack is ASCII, even with inline `(?i)`).
    if let Ok(hir) = regex_syntax::ParserBuilder::new()
        .case_insensitive(true)
        .build()
        .parse(&re.pattern)
    {
        let mut best: Option<String> = None;
        for kind in [literal::ExtractKind::Prefix, literal::ExtractKind::Suffix] {
            let mut ext = literal::Extractor::new();
            ext.kind(kind);
            let seq = ext.extract(&hir);
            if let Some(lits) = seq.literals() {
                if !lits.is_empty() && lits.len() <= 16 && lits.iter().all(|l| !l.is_empty()) {
                    let ascii_lits: Option<Vec<&str>> = lits
                        .iter()
                        .map(|l| std::str::from_utf8(l.as_bytes()).ok().filter(|s| s.is_ascii()))
                        .collect();
                    if let Some(strs) = ascii_lits {
                        if strs.len() == 1 {
                            let s = strs[0].to_ascii_lowercase();
                            if best.as_ref().is_none_or(|cur| s.len() > cur.len()) {
                                best = Some(s);
                            }
                        } else if best.is_none() {
                            if let Ok(ac) = crate::query::filter_eval::build_literal_matcher(true, &strs)
                            {
                                return (None, Some(Arc::new(ac)));
                            }
                        }
                    }
                }
            }
        }
        if let Some(inner) = longest_ci_ascii_concat_literal(&hir) {
            if best.as_ref().is_none_or(|cur| inner.len() > cur.len()) {
                best = Some(inner);
            }
        }
        if let Some(lit) = best {
            if let Ok(ac) = crate::query::filter_eval::build_literal_matcher(true, &[lit.as_str()])
            {
                return (None, Some(Arc::new(ac)));
            }
        }
    }

    (None, None)
}

/// Extract a pure literal string from a regex fragment containing ONLY ordinary characters or
/// backslash-escaped punctuation/metacharacters (`\.`, `\/`, `\-`, `\\`, etc. — NEVER `\d`, `\w`,
/// `\s`, `\b`, `\n`, `\x`, or unescaped regex metacharacters). Returns `None` for empty or
/// non-literal patterns.
fn extract_plain_regex_literal(s: &str) -> Option<String> {
    if s.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let next = chars.next()?;
            // Only unescape escaped non-alphanumeric punctuation/metachars so regex character
            // classes / escapes (`\d`, `\w`, `\s`, `\b`, `\n`, `\t`, `\r`, `\x`, `\u`, `\p`, `\1`)
            // stay on the full regex engine.
            if next.is_ascii_alphanumeric() {
                return None;
            }
            out.push(next);
        } else if matches!(
            ch,
            '.' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '^' | '$' | '|'
        ) {
            return None;
        } else {
            out.push(ch);
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Parse a regex pattern generated by [`byte_len_range_to_filter`] (e.g. `^(?s).{30,}$`,
/// `^(?s).{0,50}$`, `^(?s).{32}$`, or chunked `^(?s).{500}.{200,}$`) into `(min, max)` char bounds.
fn parse_byte_len_range_regex(pat: &str) -> Option<(usize, Option<usize>)> {
    let rest = pat.strip_prefix("^(?s)")?.strip_suffix('$')?;
    if rest.is_empty() {
        return None;
    }
    let mut total_min: usize = 0;
    let mut total_max: Option<usize> = Some(0);
    let mut cur = rest;
    let mut saw_chunk = false;
    while !cur.is_empty() {
        let after_dot = cur.strip_prefix(".{")?;
        let close = after_dot.find('}')?;
        let spec = &after_dot[..close];
        cur = &after_dot[close + 1..];
        saw_chunk = true;
        if let Some((lo_s, hi_s)) = spec.split_once(',') {
            let lo = lo_s.parse::<usize>().ok()?;
            total_min = total_min.checked_add(lo)?;
            if hi_s.is_empty() {
                total_max = None;
            } else {
                let hi = hi_s.parse::<usize>().ok()?;
                if hi < lo {
                    return None;
                }
                total_max = match total_max {
                    Some(prev) => Some(prev.checked_add(hi)?),
                    None => None,
                };
            }
        } else {
            let exact = spec.parse::<usize>().ok()?;
            total_min = total_min.checked_add(exact)?;
            total_max = match total_max {
                Some(prev) => Some(prev.checked_add(exact)?),
                None => None,
            };
        }
    }
    if !saw_chunk {
        return None;
    }
    Some((total_min, total_max))
}

/// Lower simple anchored `RegexIgnoreCase` patterns (`^<lit>.*$`, `^<lit>`, `^.*<lit>$`,
/// `.*<lit>$`, `<lit>$`) and length-range patterns (`^(?s).{min,max}$`) into zero-NFA native ops.
fn try_lower_regex_to_fast_ci_op(re: &crate::query::filter_eval::CompiledRegex) -> Option<CiOp> {
    if let Some((min, max)) = parse_byte_len_range_regex(&re.pattern) {
        return Some(CiOp::ByteLenRange { min, max });
    }
    if !re.case_insensitive {
        return None;
    }
    let (pat, dotall) = if let Some(rest) = re.pattern.strip_prefix("(?s)") {
        (rest, true)
    } else if let Some(rest) = re.pattern.strip_prefix("(?is)") {
        (rest, true)
    } else if let Some(rest) = re.pattern.strip_prefix("(?si)") {
        (rest, true)
    } else if let Some(rest) = re.pattern.strip_prefix("(?i)") {
        (rest, false)
    } else {
        (re.pattern.as_str(), false)
    };
    // Prefix: `^<lit>.*$` (from glob `foo*`) or `^<lit>` (from `startswith`).
    if let Some(after_caret) = pat.strip_prefix('^') {
        if let Some(body) = after_caret.strip_suffix(".*$") {
            if let Some(lit) = extract_plain_regex_literal(body) {
                let prefix_lower = lit.to_lowercase();
                let is_ascii = lit.is_ascii() && prefix_lower.is_ascii();
                return Some(CiOp::PrefixCi {
                    prefix_lower,
                    is_ascii,
                    reject_newline: !dotall,
                });
            }
        }
        if let Some(body) = after_caret.strip_prefix(".*").and_then(|s| s.strip_suffix('$')) {
            if let Some(lit) = extract_plain_regex_literal(body) {
                let suffix_lower = lit.to_lowercase();
                let is_ascii = lit.is_ascii() && suffix_lower.is_ascii();
                return Some(CiOp::SuffixCi {
                    suffix_lower,
                    is_ascii,
                    reject_newline: !dotall,
                });
            }
        }
        if let Some(lit) = extract_plain_regex_literal(after_caret) {
            let prefix_lower = lit.to_lowercase();
            let is_ascii = lit.is_ascii() && prefix_lower.is_ascii();
            return Some(CiOp::PrefixCi {
                prefix_lower,
                is_ascii,
                reject_newline: false,
            });
        }
    }
    // Suffix: `.*<lit>$` or `<lit>$` (from `endswith`).
    if let Some(before_dollar) = pat.strip_suffix('$') {
        let body = before_dollar.strip_prefix(".*").unwrap_or(before_dollar);
        if let Some(lit) = extract_plain_regex_literal(body) {
            let suffix_lower = lit.to_lowercase();
            let is_ascii = lit.is_ascii() && suffix_lower.is_ascii();
            return Some(CiOp::SuffixCi {
                suffix_lower,
                is_ascii,
                reject_newline: false,
            });
        }
    }
    None
}

/// True for a pattern that only asks if the lowercased value starts or ends with ASCII text
/// (`STARTSWITH`, `ENDSWITH`, `foo*`): every value it matches holds that text once lowercased.
pub(crate) fn is_ascii_prefix_or_suffix(re: &crate::query::filter_eval::CompiledRegex) -> bool {
    re.pattern.is_ascii()
        && matches!(
            try_lower_regex_to_fast_ci_op(re),
            Some(CiOp::PrefixCi { .. } | CiOp::SuffixCi { .. })
        )
}

/// Borrowed typed scalar/array cell reference for zero-allocation post-agg `Where` evaluation.
#[derive(Debug, Clone, Copy)]
pub enum TypedCellRef<'a> {
    Null,
    Str(&'a str),
    StrList(&'a [String]),
    JsonArray(&'a str),
    I64(i64),
    U64(u64),
    F64(f64),
    Bool(bool),
}

impl CiOp {
    pub fn from_compiled(field: &str, op: &CompiledOp) -> Self {
        let ip_col = is_ip_field(field);
        match op {
            CompiledOp::Eq(rhs) => {
                if ip_col {
                    if let Some(cidr) = parse_ip_cidr(rhs) {
                        return Self::IpCidr {
                            cidr,
                            raw_lower: rhs.to_lowercase(),
                        };
                    }
                }
                Self::EqCi {
                    rhs_lower: rhs.to_lowercase(),
                    is_ascii: rhs.is_ascii(),
                    rhs_num: parse_numeric_lit(rhs),
                }
            }
            CompiledOp::Neq(rhs) => {
                if ip_col {
                    if let Some(cidr) = parse_ip_cidr(rhs) {
                        return Self::NotIpCidr {
                            cidr,
                            raw_lower: rhs.to_lowercase(),
                        };
                    }
                }
                Self::NeqCi {
                    rhs_lower: rhs.to_lowercase(),
                    is_ascii: rhs.is_ascii(),
                    rhs_num: parse_numeric_lit(rhs),
                }
            }
            CompiledOp::InSet(set) => {
                let mut cidrs = Vec::new();
                let mut v4_cidrs = Vec::new();
                if ip_col && !set.slash_members.is_empty() {
                    for s in &set.slash_members {
                        if let Some(cidr) = parse_ip_cidr(s) {
                            if let ParsedCidr::V4 { net, mask, .. } = cidr {
                                v4_cidrs.push((net, mask));
                            }
                            cidrs.push(cidr);
                        }
                    }
                }
                let ipv4_prepared = if ip_col {
                    let mut v4_exact = HashSet::with_capacity(set.len().min(65_536));
                    for v in &set.lower {
                        if let Ok(addr) = v.parse::<std::net::Ipv4Addr>() {
                            v4_exact.insert(u32::from(addr));
                        }
                    }
                    Some(if v4_exact.is_empty() && v4_cidrs.is_empty() {
                        PreparedIpv4Op::AlwaysFalse
                    } else if v4_exact.len() == 1 && v4_cidrs.is_empty() {
                        PreparedIpv4Op::Eq(*v4_exact.iter().next().unwrap())
                    } else if v4_exact.is_empty() && v4_cidrs.len() == 1 {
                        let (net, mask) = v4_cidrs[0];
                        PreparedIpv4Op::Cidr { net, mask }
                    } else if v4_exact.is_empty() {
                        if let Some((include_link_local, include_zero)) =
                            classify_rfc1918_cidrs(&v4_cidrs)
                        {
                            PreparedIpv4Op::Rfc1918Mask {
                                include_link_local,
                                include_zero,
                                negated: false,
                            }
                        } else {
                            PreparedIpv4Op::InSet {
                                exact: Arc::new(v4_exact),
                                cidrs: Arc::new(v4_cidrs),
                            }
                        }
                    } else {
                        PreparedIpv4Op::InSet {
                            exact: Arc::new(v4_exact),
                            cidrs: Arc::new(v4_cidrs),
                        }
                    })
                } else {
                    None
                };
                let int_prepared = if cidrs.is_empty() {
                    build_prepared_int_set(&set.nums)
                } else {
                    None
                };
                Self::InSetCi {
                    set: Arc::clone(set),
                    cidrs,
                    ipv4_prepared,
                    int_prepared,
                }
            }
            CompiledOp::Regex(re) => {
                if let Some(fast) = try_lower_regex_to_fast_ci_op(re) {
                    fast
                } else {
                    let (cs_literal, ci_ascii_ac) = extract_regex_simd_prefilter(re);
                    if cs_literal.is_some() || ci_ascii_ac.is_some() {
                        Self::RegexPre {
                            re: re.clone(),
                            cs_literal,
                            ci_ascii_ac,
                        }
                    } else {
                        Self::Inner(op.clone())
                    }
                }
            }
            other => Self::Inner(other.clone()),
        }
    }

    #[inline]
    pub fn is_negated_neq(&self) -> bool {
        matches!(self, Self::NeqCi { .. } | Self::NotIpCidr { .. })
    }

    /// Returns `Some(true)` for `field != ""`, `Some(false)` for `field = ""`, and `None` for
    /// all other comparisons (used to accelerate parent-struct presence checks via union
    /// `PresenceBitmap`s instead of reconstructing 8,192 JSON records!).
    #[inline]
    pub fn empty_presence_match_when_present(&self) -> Option<bool> {
        match self {
            Self::EqCi { rhs_lower, .. } if rhs_lower.is_empty() => Some(false),
            Self::NeqCi { rhs_lower, .. } if rhs_lower.is_empty() => Some(true),
            _ => None,
        }
    }

    #[inline]
    pub fn eval_str(&self, val: &str) -> bool {
        match self {
            Self::EqCi {
                rhs_lower,
                is_ascii,
                rhs_num,
            } => {
                if let Some(eq) = rhs_num.and_then(|n| numeric_eq(val, n)) {
                    return eq;
                }
                if *is_ascii && val.is_ascii() {
                    val.eq_ignore_ascii_case(rhs_lower)
                } else {
                    val.to_lowercase() == *rhs_lower
                }
            }
            Self::NeqCi {
                rhs_lower,
                is_ascii,
                rhs_num,
            } => {
                if let Some(eq) = rhs_num.and_then(|n| numeric_eq(val, n)) {
                    return !eq;
                }
                if *is_ascii && val.is_ascii() {
                    !val.eq_ignore_ascii_case(rhs_lower)
                } else {
                    val.to_lowercase() != *rhs_lower
                }
            }
            Self::IpCidr { cidr, raw_lower } => {
                ip_str_in_cidr(val, *cidr) || val.eq_ignore_ascii_case(raw_lower)
            }
            Self::NotIpCidr { cidr, raw_lower } => {
                !(ip_str_in_cidr(val, *cidr) || val.eq_ignore_ascii_case(raw_lower))
            }
            Self::InSetCi { set, cidrs, .. } => {
                set.contains_ci(val)
                    || (!cidrs.is_empty() && cidrs.iter().any(|&c| ip_str_in_cidr(val, c)))
            }
            Self::PrefixCi {
                prefix_lower,
                is_ascii,
                reject_newline,
            } => {
                let plen = prefix_lower.len();
                if *is_ascii && val.is_ascii() {
                    let vb = val.as_bytes();
                    if vb.len() < plen || !vb[..plen].eq_ignore_ascii_case(prefix_lower.as_bytes())
                    {
                        return false;
                    }
                    !*reject_newline || memchr::memchr(b'\n', &vb[plen..]).is_none()
                } else {
                    let v_lower = val.to_lowercase();
                    if let Some(tail) = v_lower.strip_prefix(prefix_lower.as_str()) {
                        !*reject_newline || !tail.contains('\n')
                    } else {
                        false
                    }
                }
            }
            Self::SuffixCi {
                suffix_lower,
                is_ascii,
                reject_newline,
            } => {
                let slen = suffix_lower.len();
                if *is_ascii && val.is_ascii() {
                    let vb = val.as_bytes();
                    if vb.len() < slen
                        || !vb[vb.len() - slen..].eq_ignore_ascii_case(suffix_lower.as_bytes())
                    {
                        return false;
                    }
                    !*reject_newline || memchr::memchr(b'\n', &vb[..vb.len() - slen]).is_none()
                } else {
                    let v_lower = val.to_lowercase();
                    if let Some(head) = v_lower.strip_suffix(suffix_lower.as_str()) {
                        !*reject_newline || !head.contains('\n')
                    } else {
                        false
                    }
                }
            }
            Self::ByteLenRange { min, max } => {
                let n = if val.is_ascii() {
                    val.len()
                } else {
                    val.chars().count()
                };
                n >= *min && max.is_none_or(|m| n <= m)
            }
            Self::RegexPre {
                re,
                cs_literal,
                ci_ascii_ac,
            } => {
                if let Some(lit) = cs_literal {
                    if memchr::memmem::find(val.as_bytes(), lit).is_none() {
                        return false;
                    }
                } else if let Some(ac) = ci_ascii_ac {
                    if val.is_ascii() && !ac.is_match(val) {
                        return false;
                    }
                }
                re.is_match(val)
            }
            Self::Inner(op) => op.eval_str(val),
        }
    }

    /// Zero-allocation evaluation against a borrowed [`TypedCellRef`] (used by Gear-1 post-agg
    /// `PipeStage::Where` without cloning rows into temporary `serde_json::Map`s).
    #[inline]
    pub fn eval_typed_cell(&self, cell: TypedCellRef<'_>) -> bool {
        match cell {
            TypedCellRef::Null => self.eval_str(""),
            TypedCellRef::Str(s) => self.eval_str(s),
            TypedCellRef::Bool(b) => self.eval_str(if b { "true" } else { "false" }),
            TypedCellRef::I64(v) => {
                if let Some(iop) = PreparedIntOp::from_ci_op(self) {
                    return iop.eval_i128(v as i128);
                }
                let s = v.to_string();
                self.eval_str(&s)
            }
            TypedCellRef::U64(v) => {
                if let Some(iop) = PreparedIntOp::from_ci_op(self) {
                    return iop.eval_i128(v as i128);
                }
                let s = v.to_string();
                self.eval_str(&s)
            }
            TypedCellRef::F64(v) => {
                let fv = if v.is_finite() { v } else { 0.0 };
                if let Some(fop) = PreparedFloatOp::from_ci_op(self) {
                    return fop.eval_f64(fv);
                }
                let val = serde_json::json!(fv);
                let s = json_value_to_canonical_string(&val);
                self.eval_str(&s)
            }
            TypedCellRef::StrList(list) => {
                let val = Value::Array(list.iter().cloned().map(Value::String).collect());
                let s = json_value_to_canonical_string(&val);
                self.eval_str(&s)
            }
            TypedCellRef::JsonArray(raw) => {
                let val = serde_json::from_str::<Value>(raw)
                    .unwrap_or_else(|_| Value::String(raw.to_string()));
                let s = json_value_to_canonical_string(&val);
                self.eval_str(&s)
            }
        }
    }
}

/// Evaluate a [`CompiledOp`] with case-insensitive `=`/`!=`/`InSet` and implicit IP CIDR containment.
#[inline]
pub fn eval_compiled_op_ci_cidr(field: &str, op: &CompiledOp, val: &str) -> bool {
    let ip_col = is_ip_field(field);
    match op {
        CompiledOp::Eq(rhs) => {
            if ip_col {
                if let Some(cidr) = parse_ip_cidr(rhs) {
                    return ip_str_in_cidr(val, cidr) || val.eq_ignore_ascii_case(rhs);
                }
            }
            crate::query::filter_eval::semantic_eq(val, rhs, parse_numeric_lit(rhs))
        }
        CompiledOp::Neq(rhs) => {
            if ip_col {
                if let Some(cidr) = parse_ip_cidr(rhs) {
                    return !(ip_str_in_cidr(val, cidr) || val.eq_ignore_ascii_case(rhs));
                }
            }
            !crate::query::filter_eval::semantic_eq(val, rhs, parse_numeric_lit(rhs))
        }
        CompiledOp::InSet(set) => {
            if set.contains_ci(val) {
                return true;
            }
            if ip_col && !val.is_empty() && !set.slash_members.is_empty() {
                return set
                    .slash_members
                    .iter()
                    .any(|rhs| parse_ip_cidr(rhs).is_some_and(|cidr| ip_str_in_cidr(val, cidr)));
            }
            false
        }
        other => other.eval_str(val),
    }
}

/// Case-insensitive + implicit CIDR compiled filter tree mirroring [`CompiledFilterNode`].
#[derive(Debug, Clone)]
pub enum CiFilterNode {
    Compare {
        field: String,
        op: CiOp,
    },
    ArrayElemMatch {
        array_path: String,
        predicates: Vec<(String, CiOp)>,
    },
    Keyword {
        needle_lower: String,
        ac: Option<AhoCorasick>,
        glob_re: Option<Arc<regex::Regex>>,
    },
    And(Vec<CiFilterNode>),
    Or(Vec<CiFilterNode>),
    Not(Box<CiFilterNode>),
    True,
}

impl CiFilterNode {
    fn from_compiled(node: &CompiledFilterNode) -> Self {
        match node {
            CompiledFilterNode::True => Self::True,
            CompiledFilterNode::Compare { field, op } => Self::Compare {
                field: field.clone(),
                op: CiOp::from_compiled(field, op),
            },
            CompiledFilterNode::ArrayElemMatch {
                array_path,
                predicates,
            } => Self::ArrayElemMatch {
                array_path: array_path.clone(),
                predicates: predicates
                    .iter()
                    .map(|(sub, op)| {
                        let eff_field = if sub.is_empty() {
                            array_path.as_str()
                        } else {
                            sub.as_str()
                        };
                        (sub.clone(), CiOp::from_compiled(eff_field, op))
                    })
                    .collect(),
            },
            CompiledFilterNode::Keyword {
                needle_lower,
                ac,
                glob_re,
            } => Self::Keyword {
                needle_lower: needle_lower.clone(),
                ac: ac.clone(),
                glob_re: glob_re.clone(),
            },
            CompiledFilterNode::And(cs) => {
                Self::And(cs.iter().map(Self::from_compiled).collect())
            }
            CompiledFilterNode::Or(cs) => {
                Self::Or(cs.iter().map(Self::from_compiled).collect())
            }
            CompiledFilterNode::Not(inner) => Self::Not(Box::new(Self::from_compiled(inner))),
        }
    }
}

/// Extension trait over [`StripeColumnView`] enabling O(1) case-insensitive + CIDR evaluation
/// on Dremel array-leaf columns (`file.hashes.value`, `device.ips`, etc.), zero-alloc contiguous
/// FSST [`ByteViewColumn`] evaluation (`T2.2`), and parent-struct union `PresenceBitmap` checks.
pub trait CiStripeColumnView: StripeColumnView {
    fn eval_array_leaf_ci_op(
        &self,
        _field: &str,
        _row_idx: usize,
        _op: &CiOp,
    ) -> Option<bool> {
        None
    }

    /// Borrow a contiguous 2-allocation FSST [`ByteViewColumn`] + presence bitmap when loaded
    /// directly via `SegmentReader::read_stripe_byte_view` (`T2.2`).
    fn byte_view_column(
        &self,
        _field: &str,
    ) -> Option<(
        &crate::storage::writer::ByteViewColumn,
        &crate::storage::PresenceBitmap,
    )> {
        None
    }

    /// Borrow a precomputed union `PresenceBitmap` across all child scalar columns of a parent
    /// struct (`process.*`), avoiding full-stripe JSON reconstruction on `process != ""` / `= ""`.
    fn parent_struct_presence(&self, _field: &str) -> Option<&crate::storage::PresenceBitmap> {
        None
    }
}

impl CiStripeColumnView for InMemoryStripeView {}

fn expr_needs_pruning_widening(expr: &FilterExpr) -> bool {
    match expr {
        FilterExpr::Compare {
            field,
            op: CmpOp::Eq,
            value,
        } => !value.is_ascii() || (is_ip_field(field) && parse_ip_cidr(value).is_some()),
        FilterExpr::InSet { field, values } => {
            // Large sets (> MAX_PRUNABLE_IN_SET_LEN) already compile to `PruningPlan::AlwaysScan`
            // directly — never scan 150k values or trigger a second full `CompiledFilter::compile`!
            if values.is_empty() || values.len() > MAX_PRUNABLE_IN_SET_LEN {
                return false;
            }
            let ip_col = is_ip_field(field);
            values
                .iter()
                .any(|v| !v.is_ascii() || (ip_col && parse_ip_cidr(v).is_some()))
        }
        FilterExpr::ArrayElemMatch { predicates, .. } => predicates.iter().any(|(sub, op, val)| {
            matches!(op, CmpOp::Eq)
                && (!val.is_ascii() || (is_ip_field(sub) && parse_ip_cidr(val).is_some()))
        }),
        FilterExpr::And(cs) | FilterExpr::Or(cs) => cs.iter().any(expr_needs_pruning_widening),
        FilterExpr::Not(inner) => expr_needs_pruning_widening(inner),
        _ => false,
    }
}

fn widen_expr_for_sound_pruning(expr: &FilterExpr) -> FilterExpr {
    match expr {
        FilterExpr::Compare {
            field,
            op: CmpOp::Eq,
            value,
        } if !value.is_ascii() || (is_ip_field(field) && parse_ip_cidr(value).is_some()) => {
            FilterExpr::True
        }
        FilterExpr::InSet { field, values } => {
            if values.is_empty() || values.len() > MAX_PRUNABLE_IN_SET_LEN {
                return FilterExpr::True;
            }
            let ip_col = is_ip_field(field);
            if values
                .iter()
                .any(|v| !v.is_ascii() || (ip_col && parse_ip_cidr(v).is_some()))
            {
                FilterExpr::True
            } else {
                FilterExpr::InSet {
                    field: field.clone(),
                    values: Arc::clone(values),
                }
            }
        }
        FilterExpr::ArrayElemMatch {
            array_path,
            predicates,
        } => {
            let kept: Vec<_> = predicates
                .iter()
                .filter(|(sub, op, val)| {
                    !(matches!(op, CmpOp::Eq)
                        && (!val.is_ascii() || (is_ip_field(sub) && parse_ip_cidr(val).is_some())))
                })
                .cloned()
                .collect();
            if kept.is_empty() {
                FilterExpr::True
            } else {
                FilterExpr::ArrayElemMatch {
                    array_path: array_path.clone(),
                    predicates: kept,
                }
            }
        }
        FilterExpr::And(cs) => {
            FilterExpr::And(cs.iter().map(widen_expr_for_sound_pruning).collect())
        }
        FilterExpr::Or(cs) => {
            FilterExpr::Or(cs.iter().map(widen_expr_for_sound_pruning).collect())
        }
        FilterExpr::Not(inner) => FilterExpr::Not(Box::new(widen_expr_for_sound_pruning(inner))),
        other => other.clone(),
    }
}

/// Zero-alloc prepared integer comparison operator for `Int64` / `UInt64` columns (`CP-5`).
#[derive(Debug, Clone)]
pub enum PreparedIntOp {
    Eq(i128),
    Neq(i128),
    Gt(i128),
    Gte(i128),
    Lt(i128),
    Lte(i128),
    InSet(Arc<HashSet<i128>>),
    AlwaysTrue,
    AlwaysFalse,
}

fn build_prepared_int_set(nums: &[NumericLit]) -> Option<PreparedIntOp> {
    let mut set = HashSet::with_capacity(nums.len());
    for n in nums {
        match *n {
            NumericLit::Int(i) => {
                set.insert(i);
            }
            NumericLit::Float(f)
                if f.is_finite()
                    && f.fract() == 0.0
                    && f.abs() < ((1u64 << 53) as f64) =>
            {
                set.insert(f as i128);
            }
            NumericLit::Float(f) if f.is_finite() && f.fract() != 0.0 => {}
            _ => return None,
        }
    }
    if set.is_empty() {
        Some(PreparedIntOp::AlwaysFalse)
    } else {
        Some(PreparedIntOp::InSet(Arc::new(set)))
    }
}

impl PreparedIntOp {
    fn from_ci_op(op: &CiOp) -> Option<Self> {
        match op {
            CiOp::EqCi { rhs_num, .. } => match rhs_num {
                Some(NumericLit::Int(n)) => Some(Self::Eq(*n)),
                Some(NumericLit::Float(f))
                    if f.is_finite()
                        && f.fract() == 0.0
                        && f.abs() < ((1u64 << 53) as f64) =>
                {
                    Some(Self::Eq(*f as i128))
                }
                Some(NumericLit::Float(f)) if f.is_finite() && f.fract() != 0.0 => {
                    Some(Self::AlwaysFalse)
                }
                None => Some(Self::AlwaysFalse),
                _ => None,
            },
            CiOp::NeqCi { rhs_num, .. } => match rhs_num {
                Some(NumericLit::Int(n)) => Some(Self::Neq(*n)),
                Some(NumericLit::Float(f))
                    if f.is_finite()
                        && f.fract() == 0.0
                        && f.abs() < ((1u64 << 53) as f64) =>
                {
                    Some(Self::Neq(*f as i128))
                }
                Some(NumericLit::Float(f)) if f.is_finite() && f.fract() != 0.0 => {
                    Some(Self::AlwaysTrue)
                }
                None => Some(Self::AlwaysTrue),
                _ => None,
            },
            CiOp::InSetCi {
                int_prepared: Some(pre),
                ..
            } => Some(pre.clone()),
            CiOp::InSetCi { set, cidrs, .. } if cidrs.is_empty() => {
                build_prepared_int_set(&set.nums)
            }
            CiOp::Inner(CompiledOp::Gt {
                num: Some(NumericLit::Int(n)),
                ..
            }) => Some(Self::Gt(*n)),
            CiOp::Inner(CompiledOp::Gte {
                num: Some(NumericLit::Int(n)),
                ..
            }) => Some(Self::Gte(*n)),
            CiOp::Inner(CompiledOp::Lt {
                num: Some(NumericLit::Int(n)),
                ..
            }) => Some(Self::Lt(*n)),
            CiOp::Inner(CompiledOp::Lte {
                num: Some(NumericLit::Int(n)),
                ..
            }) => Some(Self::Lte(*n)),
            _ => None,
        }
    }

    #[inline]
    fn eval_i128(&self, v: i128) -> bool {
        match self {
            Self::Eq(t) => v == *t,
            Self::Neq(t) => v != *t,
            Self::Gt(t) => v > *t,
            Self::Gte(t) => v >= *t,
            Self::Lt(t) => v < *t,
            Self::Lte(t) => v <= *t,
            Self::InSet(s) => s.contains(&v),
            Self::AlwaysTrue => true,
            Self::AlwaysFalse => false,
        }
    }
}

/// Zero-alloc prepared floating-point comparison operator for `Float64` columns (`CP-5`).
pub enum PreparedFloatOp {
    Eq(f64),
    Neq(f64),
    Gt(f64),
    Gte(f64),
    Lt(f64),
    Lte(f64),
}

impl PreparedFloatOp {
    fn lit_to_f64(lit: NumericLit) -> Option<f64> {
        match lit {
            NumericLit::Float(f) if f.is_finite() => Some(f),
            NumericLit::Int(n) if n.abs() <= (1i128 << 53) => Some(n as f64),
            _ => None,
        }
    }

    fn from_ci_op(op: &CiOp) -> Option<Self> {
        match op {
            CiOp::EqCi {
                rhs_num: Some(lit), ..
            } => Some(Self::Eq(Self::lit_to_f64(*lit)?)),
            CiOp::NeqCi {
                rhs_num: Some(lit), ..
            } => Some(Self::Neq(Self::lit_to_f64(*lit)?)),
            CiOp::Inner(CompiledOp::Gt { num: Some(lit), .. }) => {
                Some(Self::Gt(Self::lit_to_f64(*lit)?))
            }
            CiOp::Inner(CompiledOp::Gte { num: Some(lit), .. }) => {
                Some(Self::Gte(Self::lit_to_f64(*lit)?))
            }
            CiOp::Inner(CompiledOp::Lt { num: Some(lit), .. }) => {
                Some(Self::Lt(Self::lit_to_f64(*lit)?))
            }
            CiOp::Inner(CompiledOp::Lte { num: Some(lit), .. }) => {
                Some(Self::Lte(Self::lit_to_f64(*lit)?))
            }
            _ => None,
        }
    }

    #[inline]
    fn eval_f64(&self, v: f64) -> bool {
        if !v.is_finite() {
            return matches!(self, Self::Neq(_));
        }
        match self {
            Self::Eq(t) => v == *t,
            Self::Neq(t) => v != *t,
            Self::Gt(t) => v > *t,
            Self::Gte(t) => v >= *t,
            Self::Lt(t) => v < *t,
            Self::Lte(t) => v <= *t,
        }
    }
}

/// Zero-alloc prepared IPv4 comparison operator for native `ColumnValues::Ipv4(Vec<u32>)` (`CP-4`).
/// Every present row in `ColumnValues::Ipv4` is guaranteed to be a canonical dotted-quad IPv4
/// address (`a.b.c.d`, never `""`, never IPv6), so `Eq`, `Neq`, `InSet`, and IPv4 `Cidr` evaluate
/// directly on packed big-endian `u32` values in 1–2 CPU instructions with ZERO string formatting!
#[derive(Debug, Clone)]
pub enum PreparedIpv4Op {
    Eq(u32),
    Neq(u32),
    Cidr { net: u32, mask: u32 },
    NotCidr { net: u32, mask: u32 },
    /// Fast 2ns bitwise RFC-1918 + loopback (+ optional link-local `169.254/16` and `0/8`) mask
    /// directly on packed big-endian `u32` IPv4 column slices (zero allocations, zero branching!).
    Rfc1918Mask {
        include_link_local: bool,
        include_zero: bool,
        negated: bool,
    },
    InSet {
        exact: Arc<HashSet<u32>>,
        cidrs: Arc<Vec<(u32, u32)>>,
    },
    AlwaysTrue,
    AlwaysFalse,
}

impl PreparedIpv4Op {
    fn from_ci_op(op: &CiOp) -> Option<Self> {
        match op {
            CiOp::EqCi { rhs_lower, .. } => match rhs_lower.parse::<std::net::Ipv4Addr>() {
                Ok(addr) => Some(Self::Eq(u32::from(addr))),
                Err(_) => Some(Self::AlwaysFalse),
            },
            CiOp::NeqCi { rhs_lower, .. } => match rhs_lower.parse::<std::net::Ipv4Addr>() {
                Ok(addr) => Some(Self::Neq(u32::from(addr))),
                Err(_) => Some(Self::AlwaysTrue),
            },
            CiOp::IpCidr { cidr, .. } => match *cidr {
                ParsedCidr::V4 {
                    net: 0, mask: 0, ..
                } => Some(Self::AlwaysTrue),
                ParsedCidr::V4 { net, mask, .. } => Some(Self::Cidr { net, mask }),
                ParsedCidr::V6 { .. } => Some(Self::AlwaysFalse),
            },
            CiOp::NotIpCidr { cidr, .. } => match *cidr {
                ParsedCidr::V4 { net, mask, .. } => Some(Self::NotCidr { net, mask }),
                ParsedCidr::V6 { .. } => Some(Self::AlwaysTrue),
            },
            CiOp::InSetCi {
                ipv4_prepared: Some(pre),
                ..
            } => Some(pre.clone()),
            CiOp::InSetCi { set, cidrs, .. } => {
                let mut exact = HashSet::new();
                for s in &set.lower {
                    if let Ok(addr) = s.parse::<std::net::Ipv4Addr>() {
                        exact.insert(u32::from(addr));
                    }
                }
                let mut v4_cidrs = Vec::new();
                for &c in cidrs {
                    if let ParsedCidr::V4 { net, mask, .. } = c {
                        v4_cidrs.push((net, mask));
                    }
                }
                if exact.is_empty() && v4_cidrs.is_empty() {
                    Some(Self::AlwaysFalse)
                } else if exact.len() == 1 && v4_cidrs.is_empty() {
                    Some(Self::Eq(*exact.iter().next().unwrap()))
                } else if exact.is_empty() && v4_cidrs.len() == 1 {
                    let (net, mask) = v4_cidrs[0];
                    Some(Self::Cidr { net, mask })
                } else if exact.is_empty() {
                    if let Some((include_link_local, include_zero)) =
                        classify_rfc1918_cidrs(&v4_cidrs)
                    {
                        Some(Self::Rfc1918Mask {
                            include_link_local,
                            include_zero,
                            negated: false,
                        })
                    } else {
                        Some(Self::InSet {
                            exact: Arc::new(exact),
                            cidrs: Arc::new(v4_cidrs),
                        })
                    }
                } else {
                    Some(Self::InSet {
                        exact: Arc::new(exact),
                        cidrs: Arc::new(v4_cidrs),
                    })
                }
            }
            _ => None,
        }
    }

    #[inline]
    fn eval_u32(&self, v: u32) -> bool {
        match self {
            Self::Eq(t) => v == *t,
            Self::Neq(t) => v != *t,
            Self::Cidr { net, mask } => (v & *mask) == *net,
            Self::NotCidr { net, mask } => (v & *mask) != *net,
            Self::Rfc1918Mask {
                include_link_local,
                include_zero,
                negated,
            } => {
                let is_priv = is_non_public_ipv4_u32(v, *include_link_local, *include_zero);
                if *negated { !is_priv } else { is_priv }
            }
            Self::InSet { exact, cidrs } => {
                (!exact.is_empty() && exact.contains(&v))
                    || cidrs.iter().any(|&(net, mask)| (v & mask) == net)
            }
            Self::AlwaysTrue => true,
            Self::AlwaysFalse => false,
        }
    }
}

/// Per-stripe dictionary & typed-primitive accelerated evaluation tree built ONCE per stripe from
/// a [`CiFilterNode`].
///
/// - `DictStrings` columns evaluate once per dictionary entry (`O(dict_len)`) -> `lut[codes[r]]`.
/// - `Ipv4` columns evaluate `Eq`/`Neq`/`InSet`/`Cidr` directly on packed `u32`s (`CP-4`).
/// - `Int64` / `UInt64` / `Float64` / `Bool` columns evaluate directly on native slices with ZERO
///   per-row `to_string()` / `parse::<i128>()` heap allocations (`CP-5`).
/// - Stripe-constant scalars collapse to `AlwaysTrue` / `AlwaysFalse` before the row loop starts.
pub enum CiStripePreparedEval<'a> {
    AlwaysTrue,
    AlwaysFalse,
    DictLut {
        codes: &'a [u16],
        presence: &'a crate::storage::PresenceBitmap,
        all_present: bool,
        lut: Vec<bool>,
        absent_match: bool,
    },
    Ipv4Op {
        vals: &'a [u32],
        presence: &'a crate::storage::PresenceBitmap,
        all_present: bool,
        op: PreparedIpv4Op,
        absent_match: bool,
    },
    Int64Op {
        vals: &'a [i64],
        presence: &'a crate::storage::PresenceBitmap,
        all_present: bool,
        op: PreparedIntOp,
        absent_match: bool,
    },
    UInt64Op {
        vals: &'a [u64],
        presence: &'a crate::storage::PresenceBitmap,
        all_present: bool,
        op: PreparedIntOp,
        absent_match: bool,
    },
    Float64Op {
        vals: &'a [f64],
        presence: &'a crate::storage::PresenceBitmap,
        all_present: bool,
        op: PreparedFloatOp,
        absent_match: bool,
    },
    BoolOp {
        vals: &'a [bool],
        presence: &'a crate::storage::PresenceBitmap,
        all_present: bool,
        true_match: bool,
        false_match: bool,
        absent_match: bool,
    },
    /// Parent-struct presence check (`process != ""` / `process = ""`) via union child
    /// `PresenceBitmap` (`T2.2` — kills full-stripe JSON reconstruction trap).
    PresenceOp {
        presence: &'a crate::storage::PresenceBitmap,
        match_when_present: bool,
    },
    /// Zero-alloc contiguous FSST `ByteViewColumn` exact substring search via SIMD
    /// `memchr::memmem::Finder` (`T2.2`).
    ByteViewMemmem {
        bv: &'a crate::storage::writer::ByteViewColumn,
        presence: &'a crate::storage::PresenceBitmap,
        all_present: bool,
        finder: memchr::memmem::Finder<'a>,
        absent_match: bool,
    },
    /// Zero-alloc contiguous FSST `ByteViewColumn` evaluation with optional SIMD
    /// `memchr::memmem::Finder` pre-filter before `MetaRegex` / general `CiOp` (`T2.2`).
    ByteViewOp {
        bv: &'a crate::storage::writer::ByteViewColumn,
        presence: &'a crate::storage::PresenceBitmap,
        all_present: bool,
        op: &'a CiOp,
        pre_memmem: Option<memchr::memmem::Finder<'a>>,
        absent_match: bool,
    },
    And(Vec<CiStripePreparedEval<'a>>),
    Or(Vec<CiStripePreparedEval<'a>>),
    Not(Box<CiStripePreparedEval<'a>>),
    Fallback(&'a CiFilterNode),
}

impl<'a> CiStripePreparedEval<'a> {
    pub fn prepare(node: &'a CiFilterNode, view: &'a dyn CiStripeColumnView) -> Self {
        match node {
            CiFilterNode::True => Self::AlwaysTrue,
            CiFilterNode::Compare { field, op } => {
                if let Some(match_when_present) = op.empty_presence_match_when_present() {
                    if let Some(presence) = view.parent_struct_presence(field) {
                        if presence.all_true() {
                            return if match_when_present {
                                Self::AlwaysTrue
                            } else {
                                Self::AlwaysFalse
                            };
                        }
                        if presence.bytes.iter().all(|&b| b == 0) {
                            return if match_when_present {
                                Self::AlwaysFalse
                            } else {
                                Self::AlwaysTrue
                            };
                        }
                        return Self::PresenceOp {
                            presence,
                            match_when_present,
                        };
                    }
                }
                if let Some(const_val) = view.constant_scalar_value(field) {
                    return if op.eval_str(const_val) {
                        Self::AlwaysTrue
                    } else {
                        Self::AlwaysFalse
                    };
                }
                if let Some((bv, presence)) = view.byte_view_column(field) {
                    let absent_match = op.eval_str("");
                    let all_present = presence.all_true();
                    match op {
                        CiOp::Inner(CompiledOp::Contains { needle, .. }) if !needle.is_empty() => {
                            let finder = memchr::memmem::Finder::new(needle.as_bytes());
                            // Whole-stripe SIMD fast-reject over contiguous `bv.data`!
                            if !absent_match && finder.find(&bv.data).is_none() {
                                return Self::AlwaysFalse;
                            }
                            return Self::ByteViewMemmem {
                                bv,
                                presence,
                                all_present,
                                finder,
                                absent_match,
                            };
                        }
                        CiOp::Inner(CompiledOp::ContainsIgnoreCase {
                            needle_lower,
                            is_ascii: true,
                            ac: Some(ac),
                        }) if !needle_lower.is_empty() => {
                            if !absent_match && bv.data.is_ascii() && !ac.is_match(&bv.data) {
                                return Self::AlwaysFalse;
                            }
                            return Self::ByteViewOp {
                                bv,
                                presence,
                                all_present,
                                op,
                                pre_memmem: None,
                                absent_match,
                            };
                        }
                        CiOp::RegexPre {
                            cs_literal,
                            ci_ascii_ac,
                            ..
                        } => {
                            if let Some(lit) = cs_literal {
                                let finder = memchr::memmem::Finder::new(lit.as_ref());
                                if !absent_match && finder.find(&bv.data).is_none() {
                                    return Self::AlwaysFalse;
                                }
                                return Self::ByteViewOp {
                                    bv,
                                    presence,
                                    all_present,
                                    op,
                                    pre_memmem: Some(finder),
                                    absent_match,
                                };
                            }
                            if let Some(ac) = ci_ascii_ac {
                                if !absent_match && bv.data.is_ascii() && !ac.is_match(&bv.data) {
                                    return Self::AlwaysFalse;
                                }
                            }
                            return Self::ByteViewOp {
                                bv,
                                presence,
                                all_present,
                                op,
                                pre_memmem: None,
                                absent_match,
                            };
                        }
                        _ => {
                            return Self::ByteViewOp {
                                bv,
                                presence,
                                all_present,
                                op,
                                pre_memmem: None,
                                absent_match,
                            };
                        }
                    }
                }
                if let Some((dict, codes, presence)) = view.dict_string_column(field) {
                    let absent_match = op.eval_str("");
                    let mut lut = Vec::with_capacity(dict.len());
                    let mut any_true = false;
                    let mut any_false = false;
                    for s in dict {
                        let m = op.eval_str(s);
                        any_true |= m;
                        any_false |= !m;
                        lut.push(m);
                    }
                    let all_present = presence.all_true();
                    if !any_false && (all_present || absent_match) {
                        return Self::AlwaysTrue;
                    }
                    if !any_true && (all_present || !absent_match) {
                        return Self::AlwaysFalse;
                    }
                    return Self::DictLut {
                        codes,
                        presence,
                        all_present,
                        lut,
                        absent_match,
                    };
                }
                if let Some((vals, presence)) = view.ipv4_column(field) {
                    if let Some(ip_op) = PreparedIpv4Op::from_ci_op(op) {
                        let absent_match = op.eval_str("");
                        let all_present = presence.all_true();
                        match ip_op {
                            PreparedIpv4Op::AlwaysTrue if all_present || absent_match => {
                                return Self::AlwaysTrue;
                            }
                            PreparedIpv4Op::AlwaysFalse if all_present || !absent_match => {
                                return Self::AlwaysFalse;
                            }
                            _ => {
                                return Self::Ipv4Op {
                                    vals,
                                    presence,
                                    all_present,
                                    op: ip_op,
                                    absent_match,
                                };
                            }
                        }
                    }
                }
                if let Some((vals, presence)) = view.int64_column(field) {
                    if let Some(iop) = PreparedIntOp::from_ci_op(op) {
                        let absent_match = op.eval_str("");
                        let all_present = presence.all_true();
                        match iop {
                            PreparedIntOp::AlwaysTrue if all_present || absent_match => {
                                return Self::AlwaysTrue;
                            }
                            PreparedIntOp::AlwaysFalse if all_present || !absent_match => {
                                return Self::AlwaysFalse;
                            }
                            _ => {
                                return Self::Int64Op {
                                    vals,
                                    presence,
                                    all_present,
                                    op: iop,
                                    absent_match,
                                };
                            }
                        }
                    }
                }
                if let Some((vals, presence)) = view.uint64_column(field) {
                    if let Some(iop) = PreparedIntOp::from_ci_op(op) {
                        let absent_match = op.eval_str("");
                        let all_present = presence.all_true();
                        match iop {
                            PreparedIntOp::AlwaysTrue if all_present || absent_match => {
                                return Self::AlwaysTrue;
                            }
                            PreparedIntOp::AlwaysFalse if all_present || !absent_match => {
                                return Self::AlwaysFalse;
                            }
                            _ => {
                                return Self::UInt64Op {
                                    vals,
                                    presence,
                                    all_present,
                                    op: iop,
                                    absent_match,
                                };
                            }
                        }
                    }
                }
                if let Some((vals, presence)) = view.float64_column(field) {
                    if let Some(fop) = PreparedFloatOp::from_ci_op(op) {
                        return Self::Float64Op {
                            vals,
                            presence,
                            all_present: presence.all_true(),
                            op: fop,
                            absent_match: op.eval_str(""),
                        };
                    }
                }
                if let Some((vals, presence)) = view.bool_column(field) {
                    let true_match = op.eval_str("true");
                    let false_match = op.eval_str("false");
                    let absent_match = op.eval_str("");
                    let all_present = presence.all_true();
                    if true_match && false_match && (all_present || absent_match) {
                        return Self::AlwaysTrue;
                    }
                    if !true_match && !false_match && (all_present || !absent_match) {
                        return Self::AlwaysFalse;
                    }
                    return Self::BoolOp {
                        vals,
                        presence,
                        all_present,
                        true_match,
                        false_match,
                        absent_match,
                    };
                }
                Self::Fallback(node)
            }
            CiFilterNode::And(cs) => {
                let mut kept = Vec::with_capacity(cs.len());
                for c in cs {
                    match Self::prepare(c, view) {
                        Self::AlwaysFalse => return Self::AlwaysFalse,
                        Self::AlwaysTrue => {}
                        other => kept.push(other),
                    }
                }
                // Fuse `And([Ipv4Op(AlwaysTrue, absent=false), Ipv4Op(op, absent=true)])` on the
                // same IPv4 column slice (e.g. `is_public_ip(ip)` = `ip != "" AND NOT private(ip)`)
                // into a SINGLE `Ipv4Op` with `absent_match = false`!
                if kept.len() == 2 {
                    let can_fuse = matches!(
                        (&kept[0], &kept[1]),
                        (
                            Self::Ipv4Op {
                                vals: v0,
                                presence: p0,
                                op: PreparedIpv4Op::AlwaysTrue,
                                absent_match: false,
                                ..
                            },
                            Self::Ipv4Op {
                                vals: v1,
                                presence: p1,
                                ..
                            }
                        ) if std::ptr::eq(v0.as_ptr(), v1.as_ptr())
                            && std::ptr::eq(*p0 as *const _, *p1 as *const _)
                    );
                    if can_fuse {
                        let mut second = kept.pop().unwrap();
                        if let Self::Ipv4Op { absent_match, .. } = &mut second {
                            *absent_match = false;
                        }
                        return second;
                    }
                    let can_fuse_rev = matches!(
                        (&kept[0], &kept[1]),
                        (
                            Self::Ipv4Op {
                                vals: v0,
                                presence: p0,
                                ..
                            },
                            Self::Ipv4Op {
                                vals: v1,
                                presence: p1,
                                op: PreparedIpv4Op::AlwaysTrue,
                                absent_match: false,
                                ..
                            }
                        ) if std::ptr::eq(v0.as_ptr(), v1.as_ptr())
                            && std::ptr::eq(*p0 as *const _, *p1 as *const _)
                    );
                    if can_fuse_rev {
                        kept.pop();
                        let mut first = kept.pop().unwrap();
                        if let Self::Ipv4Op { absent_match, .. } = &mut first {
                            *absent_match = false;
                        }
                        return first;
                    }
                }
                match kept.len() {
                    0 => Self::AlwaysTrue,
                    1 => kept.pop().unwrap(),
                    _ => Self::And(kept),
                }
            }
            CiFilterNode::Or(cs) => {
                let mut kept = Vec::with_capacity(cs.len());
                for c in cs {
                    match Self::prepare(c, view) {
                        Self::AlwaysTrue => return Self::AlwaysTrue,
                        Self::AlwaysFalse => {}
                        other => kept.push(other),
                    }
                }
                if kept.len() >= 2 {
                    if let Some(fused) = try_fuse_ipv4_or(&kept) {
                        return fused;
                    }
                }
                match kept.len() {
                    0 => Self::AlwaysFalse,
                    1 => kept.pop().unwrap(),
                    _ => Self::Or(kept),
                }
            }
            CiFilterNode::Not(inner) => match Self::prepare(inner, view) {
                Self::AlwaysTrue => Self::AlwaysFalse,
                Self::AlwaysFalse => Self::AlwaysTrue,
                Self::Ipv4Op {
                    vals,
                    presence,
                    all_present,
                    op:
                        PreparedIpv4Op::Rfc1918Mask {
                            include_link_local,
                            include_zero,
                            negated,
                        },
                    absent_match,
                } => Self::Ipv4Op {
                    vals,
                    presence,
                    all_present,
                    op: PreparedIpv4Op::Rfc1918Mask {
                        include_link_local,
                        include_zero,
                        negated: !negated,
                    },
                    absent_match: !absent_match,
                },
                Self::Ipv4Op {
                    vals,
                    presence,
                    all_present,
                    op: PreparedIpv4Op::Cidr { net, mask },
                    absent_match,
                } => Self::Ipv4Op {
                    vals,
                    presence,
                    all_present,
                    op: PreparedIpv4Op::NotCidr { net, mask },
                    absent_match: !absent_match,
                },
                other => Self::Not(Box::new(other)),
            },
            CiFilterNode::ArrayElemMatch { .. } | CiFilterNode::Keyword { .. } => {
                Self::Fallback(node)
            }
        }
    }

    #[inline]
    pub fn eval_row(&self, view: &dyn CiStripeColumnView, row_idx: usize) -> bool {
        match self {
            Self::AlwaysTrue => true,
            Self::AlwaysFalse => false,
            Self::DictLut {
                codes,
                presence,
                all_present,
                lut,
                absent_match,
            } => {
                if *all_present || presence.get(row_idx) {
                    codes
                        .get(row_idx)
                        .and_then(|&c| lut.get(c as usize))
                        .copied()
                        .unwrap_or(*absent_match)
                } else {
                    *absent_match
                }
            }
            Self::Ipv4Op {
                vals,
                presence,
                all_present,
                op,
                absent_match,
            } => {
                if *all_present || presence.get(row_idx) {
                    vals.get(row_idx)
                        .map(|&v| op.eval_u32(v))
                        .unwrap_or(*absent_match)
                } else {
                    *absent_match
                }
            }
            Self::Int64Op {
                vals,
                presence,
                all_present,
                op,
                absent_match,
            } => {
                if *all_present || presence.get(row_idx) {
                    vals.get(row_idx)
                        .map(|&v| op.eval_i128(v as i128))
                        .unwrap_or(*absent_match)
                } else {
                    *absent_match
                }
            }
            Self::UInt64Op {
                vals,
                presence,
                all_present,
                op,
                absent_match,
            } => {
                if *all_present || presence.get(row_idx) {
                    vals.get(row_idx)
                        .map(|&v| op.eval_i128(v as i128))
                        .unwrap_or(*absent_match)
                } else {
                    *absent_match
                }
            }
            Self::Float64Op {
                vals,
                presence,
                all_present,
                op,
                absent_match,
            } => {
                if *all_present || presence.get(row_idx) {
                    vals.get(row_idx)
                        .map(|&v| op.eval_f64(v))
                        .unwrap_or(*absent_match)
                } else {
                    *absent_match
                }
            }
            Self::BoolOp {
                vals,
                presence,
                all_present,
                true_match,
                false_match,
                absent_match,
            } => {
                if *all_present || presence.get(row_idx) {
                    vals.get(row_idx)
                        .map(|&b| if b { *true_match } else { *false_match })
                        .unwrap_or(*absent_match)
                } else {
                    *absent_match
                }
            }
            Self::PresenceOp {
                presence,
                match_when_present,
            } => {
                if presence.get(row_idx) {
                    *match_when_present
                } else {
                    !*match_when_present
                }
            }
            Self::ByteViewMemmem {
                bv,
                presence,
                all_present,
                finder,
                absent_match,
            } => {
                if *all_present || presence.get(row_idx) {
                    bv.get_opt(row_idx)
                        .map(|s| finder.find(s.as_bytes()).is_some())
                        .unwrap_or(*absent_match)
                } else {
                    *absent_match
                }
            }
            Self::ByteViewOp {
                bv,
                presence,
                all_present,
                op,
                pre_memmem,
                absent_match,
            } => {
                if *all_present || presence.get(row_idx) {
                    let Some(s) = bv.get_opt(row_idx) else {
                        return *absent_match;
                    };
                    if let Some(finder) = pre_memmem {
                        if finder.find(s.as_bytes()).is_none() {
                            return false;
                        }
                        if let CiOp::RegexPre { re, .. } = op {
                            return re.is_match(s);
                        }
                    }
                    op.eval_str(s)
                } else {
                    *absent_match
                }
            }
            Self::And(cs) => cs.iter().all(|c| c.eval_row(view, row_idx)),
            Self::Or(cs) => cs.iter().any(|c| c.eval_row(view, row_idx)),
            Self::Not(inner) => !inner.eval_row(view, row_idx),
            Self::Fallback(node) => eval_ci_node_stripe(node, view, row_idx),
        }
    }
}

/// Classify an IPv4 CIDR set as exact RFC-1918 + loopback (`10/8`, `172.16/12`, `192.168/16`,
/// `127/8`) plus optional link-local (`169.254/16`) and zero-net (`0/8`), returning
/// `Some((include_link_local, include_zero))` when no other CIDRs are present.
fn classify_rfc1918_cidrs(cidrs: &[(u32, u32)]) -> Option<(bool, bool)> {
    if !(4..=6).contains(&cidrs.len()) {
        return None;
    }
    const C10: (u32, u32) = (0x0A00_0000, 0xFF00_0000);
    const C172: (u32, u32) = (0xAC10_0000, 0xFFF0_0000);
    const C192: (u32, u32) = (0xC0A8_0000, 0xFFFF_0000);
    const C127: (u32, u32) = (0x7F00_0000, 0xFF00_0000);
    const C169: (u32, u32) = (0xA9FE_0000, 0xFFFF_0000);
    const C0: (u32, u32) = (0x0000_0000, 0xFF00_0000);

    let mut has_10 = false;
    let mut has_172 = false;
    let mut has_192 = false;
    let mut has_127 = false;
    let mut has_169 = false;
    let mut has_0 = false;
    for &c in cidrs {
        match c {
            C10 => has_10 = true,
            C172 => has_172 = true,
            C192 => has_192 = true,
            C127 => has_127 = true,
            C169 => has_169 = true,
            C0 => has_0 = true,
            _ => return None,
        }
    }
    (has_10 && has_172 && has_192 && has_127).then_some((has_169, has_0))
}

/// Fuse a same-column `Or` of `CiStripePreparedEval::Ipv4Op` children into a SINGLE `Ipv4Op`
/// (`PreparedIpv4Op::Rfc1918Mask` for RFC-1918/private CIDR sets, or `PreparedIpv4Op::InSet` for
/// general multi-CIDR / IP disjunctions), eliminating per-branch dynamic dispatch and redundant
/// presence checks on hot IPv4 columns!
fn try_fuse_ipv4_or<'a>(children: &[CiStripePreparedEval<'a>]) -> Option<CiStripePreparedEval<'a>> {
    let CiStripePreparedEval::Ipv4Op {
        vals,
        presence,
        all_present,
        ..
    } = &children[0]
    else {
        return None;
    };
    let mut cidrs: Vec<(u32, u32)> = Vec::new();
    let mut exact: HashSet<u32> = HashSet::new();
    let mut any_absent_match = false;
    for child in children {
        let CiStripePreparedEval::Ipv4Op {
            vals: v2,
            presence: p2,
            op,
            absent_match,
            ..
        } = child
        else {
            return None;
        };
        if !std::ptr::eq(vals.as_ptr(), v2.as_ptr())
            || !std::ptr::eq(*presence as *const _, *p2 as *const _)
        {
            return None;
        }
        any_absent_match |= *absent_match;
        match op {
            PreparedIpv4Op::Cidr { net, mask } => cidrs.push((*net, *mask)),
            PreparedIpv4Op::Eq(ip) => {
                exact.insert(*ip);
            }
            PreparedIpv4Op::InSet {
                exact: ex2,
                cidrs: cs2,
            } => {
                exact.extend(ex2.iter().copied());
                cidrs.extend(cs2.iter().copied());
            }
            _ => return None,
        }
    }

    // Recognize exact RFC-1918 + loopback (+ optional link-local 169.254/16 + optional 0/8).
    if exact.is_empty() {
        if let Some((include_link_local, include_zero)) = classify_rfc1918_cidrs(&cidrs) {
            return Some(CiStripePreparedEval::Ipv4Op {
                vals,
                presence,
                all_present: *all_present,
                op: PreparedIpv4Op::Rfc1918Mask {
                    include_link_local,
                    include_zero,
                    negated: false,
                },
                absent_match: any_absent_match,
            });
        }
    }

    Some(CiStripePreparedEval::Ipv4Op {
        vals,
        presence,
        all_present: *all_present,
        op: PreparedIpv4Op::InSet {
            exact: Arc::new(exact),
            cidrs: Arc::new(cidrs),
        },
        absent_match: any_absent_match,
    })
}

/// Case-insensitive + implicit IPv4/IPv6 CIDR filter evaluator wrapping [`CompiledFilter`].
///
/// Preserves 100% of `BinaryFuse8` / `BinaryFuse16` / v2 trigram / `.seg` v2 zone-map pruning
/// speed for ASCII exact/token/trigram/numeric queries while widening bloom pruning soundly
/// (0% false negatives) for implicit CIDR and non-ASCII equality clauses.
#[derive(Debug, Clone)]
pub struct CiCompiledFilter {
    pub inner: CompiledFilter,
    pub root: CiFilterNode,
    pub pruning: PruningPlan,
    /// Sound L2/cold v1 pruning plan (for `SegmentFooter::trigram_index_version == 1`).
    pub pruning_v1: PruningPlan,
    /// Sound extended v2 pruning plan (for `SegmentFooter::trigram_index_version >= 2`).
    pub pruning_v2: PruningPlan,
    /// Optional widened `CompiledFilter` when `expr_needs_pruning_widening(expr)` is true
    /// (keeps `segment_raw_filter_may_match` and `eval_stripe_pruning_with_version` 0% FN!).
    widened_inner: Option<CompiledFilter>,
}

impl CiCompiledFilter {
    pub fn compile(expr: &FilterExpr) -> Result<Self> {
        let inner = CompiledFilter::compile(expr)?;
        let root = CiFilterNode::from_compiled(&inner.root);
        let (pruning, pruning_v1, pruning_v2, widened_inner) =
            if expr_needs_pruning_widening(expr) {
                let widened = widen_expr_for_sound_pruning(expr);
                match CompiledFilter::compile(&widened) {
                    Ok(c) => {
                        let p0 = c.pruning.clone();
                        let p1 = c.pruning_v1.clone();
                        let p2 = c.pruning_v2.clone();
                        (p0, p1, p2, Some(c))
                    }
                    Err(_) => (
                        PruningPlan::AlwaysScan,
                        PruningPlan::AlwaysScan,
                        PruningPlan::AlwaysScan,
                        None,
                    ),
                }
            } else {
                (
                    inner.pruning.clone(),
                    inner.pruning_v1.clone(),
                    inner.pruning_v2.clone(),
                    None,
                )
            };
        Ok(Self {
            inner,
            root,
            pruning,
            pruning_v1,
            pruning_v2,
            widened_inner,
        })
    }

    /// Borrow the sound `CompiledFilter` for `BinaryFuse16` / `BinaryFuse8` bloom pruning
    /// (uses the widened filter whenever implicit CIDR or non-ASCII equality is present).
    #[inline]
    pub fn pruning_compiled(&self) -> &CompiledFilter {
        self.widened_inner.as_ref().unwrap_or(&self.inner)
    }

    /// Return a packfile-safe [`PruningPlan`] that never emits `ExactValue` or `AllTrigrams`
    /// for `unmapped`, `unmapped.*`, `ext`, `ext.*`, bare-unmapped-eligible names, or dotted
    /// paths that may live inside JSON-encoded strings.
    #[inline]
    pub fn packfile_pruning_plan(&self) -> PruningPlan {
        if matches!(self.pruning, PruningPlan::AlwaysScan) && self.widened_inner.is_none() {
            return PruningPlan::AlwaysScan;
        }
        self.pruning_compiled().packfile_pruning_plan()
    }

    /// Return the sound [`PruningPlan`] for a segment with `trigram_index_version`.
    #[inline]
    pub fn pruning_for_version(&self, trigram_index_version: u8) -> &PruningPlan {
        if trigram_index_version >= crate::storage::filter::TRIGRAM_INDEX_VERSION_V2 {
            &self.pruning_v2
        } else if trigram_index_version >= crate::storage::filter::TRIGRAM_INDEX_VERSION_V1 {
            &self.pruning_v1
        } else {
            &self.pruning
        }
    }

    /// Version-aware stripe bloom pruning (`0%` FN on both legacy v0 and extended v2 segments!).
    #[inline]
    pub fn may_match_stripe_with_version<FT, FV, FG>(
        &self,
        trigram_index_version: u8,
        has_token: FT,
        has_exact_value: FV,
        has_trigram: FG,
    ) -> bool
    where
        FT: Fn(&str) -> bool,
        FV: Fn(&str) -> bool,
        FG: Fn(&[u8; 3]) -> bool,
    {
        self.pruning_for_version(trigram_index_version)
            .may_match_full(&has_token, &has_exact_value, &has_trigram)
    }

    /// Zero-I/O per-stripe `.seg` v2 column zone-map & enum-bitmask pruning check (`0%` FN,
    /// natively handles IPv4 CIDRs via `self.inner.may_match_stripe_zone_map`).
    #[inline]
    pub fn may_match_stripe_zone_map(&self, s_dir: &crate::storage::writer::StripeDirectory) -> bool {
        self.inner.may_match_stripe_zone_map(s_dir)
    }

    /// Segment-aware counterpart to [`Self::may_match_stripe_zone_map`] taking
    /// `SegmentReader::may_have_spilled_root_columns()`.
    #[inline]
    pub fn may_match_stripe_zone_map_for_segment(
        &self,
        s_dir: &crate::storage::writer::StripeDirectory,
        segment_may_have_spilled_root: bool,
    ) -> bool {
        self.inner
            .may_match_stripe_zone_map_for_segment(s_dir, segment_may_have_spilled_root)
    }

    pub fn eval_json(&self, doc: &Value) -> bool {
        eval_ci_node_json(&self.root, doc, None)
    }

    /// Zero-allocation evaluation directly against a typed columnar row (eliminating per-row
    /// `serde_json::Map<String, Value>` cloning inside Gear-1 post-agg `PipeStage::Where`).
    pub fn eval_typed_row<'a>(
        &self,
        col_idx_map: &HashMap<&str, usize>,
        row_len: usize,
        get_cell: &dyn Fn(usize) -> TypedCellRef<'a>,
    ) -> bool {
        self.root.eval_typed_row(col_idx_map, row_len, get_cell)
    }

    /// Zero-cloning evaluation directly against a flat `BTreeMap<String, Value>` row (eliminating
    /// per-row `serde_json::Map` cloning in Gear-1 post-scan `PipeStage::Where`).
    pub fn eval_btree_row(&self, row_map: &BTreeMap<String, Value>) -> bool {
        eval_ci_node_btree(&self.root, row_map)
    }

    pub fn eval_json_with_compat(
        &self,
        doc: &Value,
        version: OcsfVersion,
        class_uid: u32,
        source_type: Option<&str>,
    ) -> bool {
        eval_ci_node_json(&self.root, doc, Some((version, class_uid, source_type)))
    }

    pub fn prepare_stripe_eval<'a>(
        &'a self,
        view: &'a dyn CiStripeColumnView,
    ) -> CiStripePreparedEval<'a> {
        CiStripePreparedEval::prepare(&self.root, view)
    }

    pub fn eval_stripe(
        &self,
        view: &dyn CiStripeColumnView,
        row_count: usize,
        active_rows: Option<&[u32]>,
    ) -> Vec<u32> {
        let prepared = self.prepare_stripe_eval(view);
        match prepared {
            CiStripePreparedEval::AlwaysTrue => match active_rows {
                Some(rows) => rows.to_vec(),
                None => (0..row_count as u32).collect(),
            },
            CiStripePreparedEval::AlwaysFalse => Vec::new(),
            CiStripePreparedEval::DictLut {
                codes,
                presence,
                all_present,
                lut,
                absent_match,
            } => {
                let mut matches = Vec::new();
                if all_present {
                    match active_rows {
                        Some(rows) => {
                            for &r in rows {
                                if let Some(&c) = codes.get(r as usize) {
                                    if lut.get(c as usize).copied().unwrap_or(absent_match) {
                                        matches.push(r);
                                    }
                                }
                            }
                        }
                        None => {
                            let n = row_count.min(codes.len());
                            for (r, &c) in codes[..n].iter().enumerate() {
                                if lut.get(c as usize).copied().unwrap_or(absent_match) {
                                    matches.push(r as u32);
                                }
                            }
                        }
                    }
                } else {
                    match active_rows {
                        Some(rows) => {
                            for &r in rows {
                                let ri = r as usize;
                                let hit = if presence.get(ri) {
                                    codes
                                        .get(ri)
                                        .and_then(|&c| lut.get(c as usize))
                                        .copied()
                                        .unwrap_or(absent_match)
                                } else {
                                    absent_match
                                };
                                if hit {
                                    matches.push(r);
                                }
                            }
                        }
                        None => {
                            for r in 0..row_count {
                                let hit = if presence.get(r) {
                                    codes
                                        .get(r)
                                        .and_then(|&c| lut.get(c as usize))
                                        .copied()
                                        .unwrap_or(absent_match)
                                } else {
                                    absent_match
                                };
                                if hit {
                                    matches.push(r as u32);
                                }
                            }
                        }
                    }
                }
                matches
            }
            CiStripePreparedEval::PresenceOp {
                presence,
                match_when_present,
            } => {
                let mut matches = Vec::new();
                match active_rows {
                    Some(rows) => {
                        for &r in rows {
                            if presence.get(r as usize) == match_when_present {
                                matches.push(r);
                            }
                        }
                    }
                    None => {
                        for (bi, &raw_byte) in presence.bytes.iter().enumerate() {
                            let base = bi << 3;
                            if base >= row_count {
                                break;
                            }
                            let rem = row_count - base;
                            let valid_mask: u8 = if rem >= 8 {
                                u8::MAX
                            } else {
                                (1u8 << rem) - 1
                            };
                            let mut b =
                                (if match_when_present { raw_byte } else { !raw_byte }) & valid_mask;
                            while b != 0 {
                                let tz = b.trailing_zeros() as usize;
                                matches.push((base + tz) as u32);
                                b &= b - 1;
                            }
                        }
                        if !match_when_present {
                            let covered = presence.bytes.len().saturating_mul(8);
                            for r in covered..row_count {
                                matches.push(r as u32);
                            }
                        }
                    }
                }
                matches
            }
            CiStripePreparedEval::ByteViewMemmem {
                bv,
                presence,
                all_present,
                finder,
                absent_match,
            } => {
                let mut matches = Vec::new();
                match active_rows {
                    Some(rows) => {
                        for &r in rows {
                            let ri = r as usize;
                            let hit = if all_present || presence.get(ri) {
                                bv.get_opt(ri)
                                    .map(|s| finder.find(s.as_bytes()).is_some())
                                    .unwrap_or(absent_match)
                            } else {
                                absent_match
                            };
                            if hit {
                                matches.push(r);
                            }
                        }
                    }
                    None => {
                        let n = row_count.min(bv.len());
                        if all_present {
                            for r in 0..n {
                                if finder.find(bv.get(r).as_bytes()).is_some() {
                                    matches.push(r as u32);
                                }
                            }
                        } else {
                            for r in 0..n {
                                let hit = if presence.get(r) {
                                    finder.find(bv.get(r).as_bytes()).is_some()
                                } else {
                                    absent_match
                                };
                                if hit {
                                    matches.push(r as u32);
                                }
                            }
                        }
                        if absent_match {
                            for r in n..row_count {
                                matches.push(r as u32);
                            }
                        }
                    }
                }
                matches
            }
            CiStripePreparedEval::ByteViewOp {
                bv,
                presence,
                all_present,
                op,
                pre_memmem,
                absent_match,
            } => {
                let mut matches = Vec::new();
                let eval_slice = |s: &str| -> bool {
                    if let Some(ref finder) = pre_memmem {
                        if finder.find(s.as_bytes()).is_none() {
                            return false;
                        }
                        if let CiOp::RegexPre { re, .. } = op {
                            return re.is_match(s);
                        }
                    }
                    op.eval_str(s)
                };
                match active_rows {
                    Some(rows) => {
                        for &r in rows {
                            let ri = r as usize;
                            let hit = if all_present || presence.get(ri) {
                                bv.get_opt(ri).map(eval_slice).unwrap_or(absent_match)
                            } else {
                                absent_match
                            };
                            if hit {
                                matches.push(r);
                            }
                        }
                    }
                    None => {
                        let n = row_count.min(bv.len());
                        if all_present {
                            for r in 0..n {
                                if eval_slice(bv.get(r)) {
                                    matches.push(r as u32);
                                }
                            }
                        } else {
                            for r in 0..n {
                                let hit = if presence.get(r) {
                                    eval_slice(bv.get(r))
                                } else {
                                    absent_match
                                };
                                if hit {
                                    matches.push(r as u32);
                                }
                            }
                        }
                        if absent_match {
                            for r in n..row_count {
                                matches.push(r as u32);
                            }
                        }
                    }
                }
                matches
            }
            ref other => {
                let mut matches = Vec::new();
                match active_rows {
                    Some(rows) => {
                        for &r in rows {
                            if other.eval_row(view, r as usize) {
                                matches.push(r);
                            }
                        }
                    }
                    None => {
                        for r in 0..row_count {
                            if other.eval_row(view, r) {
                                matches.push(r as u32);
                            }
                        }
                    }
                }
                matches
            }
        }
    }

    pub fn may_match_stripe<FT, FG>(&self, has_token: FT, has_trigram: FG) -> bool
    where
        FT: Fn(&str) -> bool,
        FG: Fn(&[u8; 3]) -> bool,
    {
        self.pruning.may_match(&has_token, &has_trigram)
    }

    /// Schema-guarded, version-aware stripe bloom pruning (`P1-21`): refuses to prune
    /// field-targeted predicates via raw-token/trigram filters unless `s_dir` proves the field is
    /// a plain scalar string leaf (never a nested JSON object whose keys are absent from value
    /// postings). Always prefer this over the schema-blind [`Self::may_match_stripe_full`].
    ///
    /// Conservatively assumes `segment_may_have_spilled_root = true`; prefer
    /// [`Self::may_match_stripe_with_schema_for_segment`] when a `SegmentReader` is available.
    #[inline]
    pub fn may_match_stripe_with_schema(
        &self,
        s_dir: &crate::storage::StripeDirectory,
        filters: &crate::storage::filter::StripeFilters,
        trigram_index_version: u8,
    ) -> bool {
        crate::query::filter_eval::eval_stripe_pruning_with_schema(
            s_dir,
            self.pruning_compiled(),
            filters,
            trigram_index_version,
        )
    }

    /// Segment-aware counterpart to [`Self::may_match_stripe_with_schema`] (Fable P1-1 / CRE P0-3).
    #[inline]
    pub fn may_match_stripe_with_schema_for_segment(
        &self,
        s_dir: &crate::storage::StripeDirectory,
        filters: &crate::storage::filter::StripeFilters,
        trigram_index_version: u8,
        segment_may_have_spilled_root: bool,
    ) -> bool {
        crate::query::filter_eval::eval_stripe_pruning_with_schema_for_segment(
            s_dir,
            self.pruning_compiled(),
            filters,
            trigram_index_version,
            segment_may_have_spilled_root,
        )
    }

    /// Schema-blind stripe bloom check (legacy/test helper only — NOT safe for nested object
    /// paths whose JSON keys are absent from raw-token postings; use
    /// [`Self::may_match_stripe_with_schema`] for production pruning).
    pub fn may_match_stripe_full<FT, FV, FG>(
        &self,
        has_token: FT,
        has_exact_value: FV,
        has_trigram: FG,
    ) -> bool
    where
        FT: Fn(&str) -> bool,
        FV: Fn(&str) -> bool,
        FG: Fn(&[u8; 3]) -> bool,
    {
        self.pruning
            .may_match_full(&has_token, &has_exact_value, &has_trigram)
    }

    pub fn referenced_scalar_fields(&self) -> BTreeSet<String> {
        self.inner.referenced_scalar_fields()
    }

    pub fn referenced_array_paths(&self) -> BTreeSet<String> {
        self.inner.referenced_array_paths()
    }

    pub fn referenced_array_columns(&self) -> BTreeMap<String, BTreeSet<String>> {
        self.inner.referenced_array_columns()
    }

    pub fn needs_all_text(&self) -> bool {
        self.inner.needs_all_text()
    }

    pub fn split_non_keyword_prefilter(&self) -> Option<(CiCompiledFilter, CiCompiledFilter)> {
        let (pre, post) = self.inner.split_non_keyword_prefilter()?;
        let pre_ci = CiCompiledFilter::compile(&pre.original).ok()?;
        let post_ci = CiCompiledFilter::compile(&post.original).ok()?;
        Some((pre_ci, post_ci))
    }

    /// Split a non-keyword `AND` filter into `(cheap_selective_prefilter, expensive_postfilter)`
    /// so stripe scans evaluate cheap scalar equality/set predicates before decompressing heavy
    /// text/regex/contains/array columns (`process.cmd_line`, `message`, `raw_data`, etc.).
    pub fn split_selective_prefilter(&self) -> Option<(CiCompiledFilter, CiCompiledFilter)> {
        let (cheap, expensive) = self.inner.split_selective_prefilter()?;
        let cheap_ci = CiCompiledFilter::compile(&cheap.original).ok()?;
        let exp_ci = CiCompiledFilter::compile(&expensive.original).ok()?;
        Some((cheap_ci, exp_ci))
    }
}

fn eval_ci_node_json(
    node: &CiFilterNode,
    doc: &Value,
    compat: Option<(OcsfVersion, u32, Option<&str>)>,
) -> bool {
    match node {
        CiFilterNode::True => true,
        CiFilterNode::Compare { field, op } => {
            if let Some((arr_path, sub_path)) = split_array_bracket_path(field) {
                let elems = extract_array_elems_owned(doc, arr_path, compat);
                if elems.is_empty() {
                    return op.eval_str("");
                }
                let eval_elem = |elem: &Value| {
                    if sub_path.is_empty() {
                        op.eval_str(&json_value_to_canonical_string(elem))
                    } else {
                        let vals = extract_json_leaf_strings(elem, sub_path, false);
                        if vals.is_empty() {
                            op.eval_str("")
                        } else if op.is_negated_neq() {
                            vals.iter().all(|v| op.eval_str(v))
                        } else {
                            vals.iter().any(|v| op.eval_str(v))
                        }
                    }
                };
                return if op.is_negated_neq() {
                    elems.iter().all(eval_elem)
                } else {
                    elems.iter().any(eval_elem)
                };
            }
            let vals = match compat {
                Some((ver, cls, src)) => {
                    CompatAdapter::extract_values_from_json(doc, field, ver, cls, src)
                }
                None if CompatAdapter::is_virtual_enrichment_field(field)
                    || CompatAdapter::is_bare_unmapped_fallback_eligible(field)
                    || field == "unmapped"
                    || field.starts_with("unmapped.") =>
                {
                    CompatAdapter::extract_values_from_json(doc, field, OcsfVersion::V1_9, 0, None)
                }
                None => extract_json_leaf_strings(doc, field, field.starts_with("ext.")),
            };
            if vals.is_empty() {
                return op.eval_str("");
            }
            if op.is_negated_neq() {
                vals.iter().all(|v| op.eval_str(v))
            } else {
                vals.iter().any(|v| op.eval_str(v))
            }
        }
        CiFilterNode::ArrayElemMatch {
            array_path,
            predicates,
        } => {
            let elems = extract_array_elems_owned(doc, array_path, compat);
            if elems.is_empty() {
                return false;
            }
            elems.iter().any(|elem| {
                predicates.iter().all(|(sub, op)| {
                    if sub.is_empty() {
                        op.eval_str(&json_value_to_canonical_string(elem))
                    } else {
                        let vals = extract_json_leaf_strings(elem, sub, false);
                        if vals.is_empty() {
                            op.eval_str("")
                        } else if op.is_negated_neq() {
                            vals.iter().all(|v| op.eval_str(v))
                        } else {
                            vals.iter().any(|v| op.eval_str(v))
                        }
                    }
                })
            })
        }
        CiFilterNode::Keyword {
            needle_lower,
            ac,
            glob_re,
        } => {
            if needle_lower.is_empty() {
                return true;
            }
            ci_json_any_leaf_matches(doc, &|s| {
                if let Some(re) = glob_re {
                    re.is_match(s)
                } else {
                    match ac {
                        Some(a) if s.is_ascii() => a.is_match(s),
                        _ => s.to_lowercase().contains(needle_lower.as_str()),
                    }
                }
            })
        }
        CiFilterNode::And(children) => children.iter().all(|c| eval_ci_node_json(c, doc, compat)),
        CiFilterNode::Or(children) => children.iter().any(|c| eval_ci_node_json(c, doc, compat)),
        CiFilterNode::Not(inner) => !eval_ci_node_json(inner, doc, compat),
    }
}

fn ci_json_any_leaf_matches(val: &Value, pred: &dyn Fn(&str) -> bool) -> bool {
    match val {
        Value::Null => false,
        Value::String(s) => pred(s),
        Value::Bool(b) => pred(if *b { "true" } else { "false" }),
        Value::Number(n) => pred(&n.to_string()),
        Value::Array(arr) => arr.iter().any(|e| ci_json_any_leaf_matches(e, pred)),
        Value::Object(map) => map.values().any(|v| ci_json_any_leaf_matches(v, pred)),
    }
}

fn ci_typed_cell_matches_keyword(cell: TypedCellRef<'_>, pred: &dyn Fn(&str) -> bool) -> bool {
    match cell {
        TypedCellRef::Null => false,
        TypedCellRef::Str(s) => pred(s),
        TypedCellRef::Bool(b) => pred(if b { "true" } else { "false" }),
        TypedCellRef::I64(v) => pred(&v.to_string()),
        TypedCellRef::U64(v) => pred(&v.to_string()),
        TypedCellRef::F64(v) => {
            let fv = if v.is_finite() { v } else { 0.0 };
            let jv = serde_json::json!(fv);
            ci_json_any_leaf_matches(&jv, pred)
        }
        TypedCellRef::StrList(list) => list.iter().any(|s| pred(s)),
        TypedCellRef::JsonArray(raw) => match serde_json::from_str::<Value>(raw) {
            Ok(v) => ci_json_any_leaf_matches(&v, pred),
            Err(_) => pred(raw),
        },
    }
}

fn typed_cell_to_array_elems(cell: TypedCellRef<'_>) -> Vec<Value> {
    match cell {
        TypedCellRef::StrList(list) => list
            .iter()
            .map(|s| try_parse_json_container_str(s).unwrap_or_else(|| Value::String(s.clone())))
            .collect(),
        TypedCellRef::JsonArray(raw) | TypedCellRef::Str(raw) => {
            match try_parse_json_container_str(raw) {
                Some(Value::Array(elems)) => elems,
                _ => Vec::new(),
            }
        }
        _ => Vec::new(),
    }
}

fn typed_row_extract_array_elems<'a>(
    col_idx_map: &HashMap<&str, usize>,
    get_cell: &dyn Fn(usize) -> TypedCellRef<'a>,
    array_path: &str,
) -> Vec<Value> {
    let norm = array_path.trim_end_matches("[]");
    let extract_from_parent = |parent: &str, sub: &str| -> Vec<Value> {
        let Some(&idx) = col_idx_map.get(parent) else {
            return Vec::new();
        };
        match get_cell(idx) {
            TypedCellRef::Str(raw) | TypedCellRef::JsonArray(raw) => {
                if let Some(parsed) = try_parse_json_container_str(raw) {
                    extract_array_elems_owned(&parsed, sub, None)
                } else {
                    Vec::new()
                }
            }
            TypedCellRef::StrList(list) => {
                let mut out = Vec::new();
                for raw in list {
                    if let Some(parsed) = try_parse_json_container_str(raw) {
                        out.extend(extract_array_elems_owned(&parsed, sub, None));
                    }
                }
                out
            }
            _ => Vec::new(),
        }
    };

    if let Some(&idx) = col_idx_map.get(norm) {
        let elems = typed_cell_to_array_elems(get_cell(idx));
        if !elems.is_empty() {
            return elems;
        }
    }
    if let Some((parent, sub)) = find_json_string_parent_col(norm, |p| col_idx_map.contains_key(p)) {
        let elems = extract_from_parent(&parent, &sub);
        if !elems.is_empty() {
            return elems;
        }
    }
    if CompatAdapter::is_bare_unmapped_fallback_eligible(norm) {
        let u = format!("unmapped.{norm}");
        if let Some(&idx) = col_idx_map.get(u.as_str()) {
            let elems = typed_cell_to_array_elems(get_cell(idx));
            if !elems.is_empty() {
                return elems;
            }
        }
        if let Some((parent, sub)) =
            find_json_string_parent_col(&u, |p| col_idx_map.contains_key(p))
        {
            let elems = extract_from_parent(&parent, &sub);
            if !elems.is_empty() {
                return elems;
            }
        }
        let elems = extract_from_parent("unmapped", norm);
        if !elems.is_empty() {
            return elems;
        }
    } else if let Some(bare) = norm.strip_prefix("unmapped.") {
        let elems = extract_from_parent("unmapped", bare);
        if !elems.is_empty() {
            return elems;
        }
    }
    Vec::new()
}

impl CiFilterNode {
    /// Zero-allocation evaluation directly against a typed row using a prebuilt column index map.
    pub fn eval_typed_row<'a>(
        &self,
        col_idx_map: &HashMap<&str, usize>,
        row_len: usize,
        get_cell: &dyn Fn(usize) -> TypedCellRef<'a>,
    ) -> bool {
        match self {
            Self::True => true,
            Self::Compare { field, op } => {
                if let Some((arr_path, sub_path)) = split_array_bracket_path(field) {
                    let elems = typed_row_extract_array_elems(col_idx_map, get_cell, arr_path);
                    if elems.is_empty() {
                        return op.eval_str("");
                    }
                    let eval_elem = |elem: &Value| {
                        if sub_path.is_empty() {
                            op.eval_str(&json_value_to_canonical_string(elem))
                        } else {
                            let vals = extract_json_leaf_strings(elem, sub_path, false);
                            if vals.is_empty() {
                                op.eval_str("")
                            } else if op.is_negated_neq() {
                                vals.iter().all(|v| op.eval_str(v))
                            } else {
                                vals.iter().any(|v| op.eval_str(v))
                            }
                        }
                    };
                    return if op.is_negated_neq() {
                        elems.iter().all(eval_elem)
                    } else {
                        elems.iter().any(eval_elem)
                    };
                }
                if let Some(&idx) = col_idx_map.get(field.as_str()) {
                    let cell = get_cell(idx);
                    let is_empty_direct =
                        matches!(cell, TypedCellRef::Null) || matches!(cell, TypedCellRef::Str(""));
                    if !is_empty_direct {
                        if let TypedCellRef::Str(s) = cell {
                            if (field.starts_with("unmapped.")
                                || field.starts_with("ext.")
                                || CompatAdapter::is_bare_unmapped_fallback_eligible(field))
                                && s.starts_with('[')
                                && s.ends_with(']')
                            {
                                if let Some(elems) = try_parse_json_primitive_array_str(s) {
                                    return if op.is_negated_neq() {
                                        elems.iter().all(|v| op.eval_str(v))
                                    } else {
                                        elems.iter().any(|v| op.eval_str(v)) || op.eval_str(s)
                                    };
                                }
                            }
                        }
                        return op.eval_typed_cell(cell);
                    }
                }
                // Check bare `unmapped.<field>` and parent JSON-encoded string columns in typed rows.
                let parent_lookup = find_json_string_parent_col(field, |p| col_idx_map.contains_key(p))
                    .or_else(|| {
                        if CompatAdapter::is_bare_unmapped_fallback_eligible(field) {
                            let u = format!("unmapped.{field}");
                            if col_idx_map.contains_key(u.as_str()) {
                                return Some((u, String::new()));
                            }
                            find_json_string_parent_col(&u, |p| col_idx_map.contains_key(p))
                        } else {
                            None
                        }
                    });
                if let Some((parent_col, sub_path)) = parent_lookup {
                    if let Some(&idx) = col_idx_map.get(parent_col.as_str()) {
                        let cell = get_cell(idx);
                        if sub_path.is_empty() {
                            if let TypedCellRef::Str(s) = cell {
                                if s.starts_with('[') && s.ends_with(']') {
                                    if let Some(elems) = try_parse_json_primitive_array_str(s) {
                                        return if op.is_negated_neq() {
                                            elems.iter().all(|v| op.eval_str(v))
                                        } else {
                                            elems.iter().any(|v| op.eval_str(v)) || op.eval_str(s)
                                        };
                                    }
                                }
                            }
                            return op.eval_typed_cell(cell);
                        }
                        let raw_opt = match cell {
                            TypedCellRef::Str(s) | TypedCellRef::JsonArray(s) => Some(s),
                            _ => None,
                        };
                        if let Some(raw) = raw_opt {
                            if let Some(parsed) = try_parse_json_container_str(raw) {
                                let vals = extract_json_leaf_strings(
                                    &parsed,
                                    &sub_path,
                                    parent_col.starts_with("unmapped.")
                                        || parent_col.starts_with("ext."),
                                );
                                if vals.is_empty() {
                                    return op.eval_str("");
                                }
                                return if op.is_negated_neq() {
                                    vals.iter().all(|v| op.eval_str(v))
                                } else {
                                    vals.iter().any(|v| op.eval_str(v))
                                };
                            }
                        } else if let TypedCellRef::StrList(list) = cell {
                            let mut vals = Vec::new();
                            for raw in list {
                                if let Some(parsed) = try_parse_json_container_str(raw) {
                                    vals.extend(extract_json_leaf_strings(&parsed, &sub_path, false));
                                }
                            }
                            if vals.is_empty() {
                                return op.eval_str("");
                            }
                            return if op.is_negated_neq() {
                                vals.iter().all(|v| op.eval_str(v))
                            } else {
                                vals.iter().any(|v| op.eval_str(v))
                            };
                        }
                    }
                }
                // Virtual enrichment fallback (e.g. `enrichments.ioc_match` derived from an
                // `enrichments` JSON array column when not projected directly as a scalar).
                if CompatAdapter::is_virtual_enrichment_field(field) {
                    if let Some(&enr_idx) = col_idx_map.get("enrichments") {
                        if let TypedCellRef::JsonArray(raw) = get_cell(enr_idx) {
                            if let Ok(enr_val) = serde_json::from_str::<Value>(raw) {
                                let mut obj = serde_json::Map::with_capacity(1);
                                obj.insert("enrichments".to_string(), enr_val);
                                let doc = Value::Object(obj);
                                let v = CompatAdapter::extract_value_from_json(
                                    &doc,
                                    field,
                                    OcsfVersion::V1_9,
                                    0,
                                    None,
                                );
                                return op.eval_str(&v);
                            }
                        }
                    }
                }
                op.eval_str("")
            }
            Self::ArrayElemMatch {
                array_path,
                predicates,
            } => {
                let elems = typed_row_extract_array_elems(col_idx_map, get_cell, array_path);
                if elems.is_empty() {
                    return false;
                }
                elems.iter().any(|elem| {
                    predicates.iter().all(|(sub, op)| {
                        if sub.is_empty() {
                            op.eval_str(&json_value_to_canonical_string(elem))
                        } else {
                            let vals = extract_json_leaf_strings(elem, sub, false);
                            if vals.is_empty() {
                                op.eval_str("")
                            } else if op.is_negated_neq() {
                                vals.iter().all(|v| op.eval_str(v))
                            } else {
                                vals.iter().any(|v| op.eval_str(v))
                            }
                        }
                    })
                })
            }
            Self::Keyword {
                needle_lower,
                ac,
                glob_re,
            } => {
                if needle_lower.is_empty() {
                    return true;
                }
                let pred = |s: &str| {
                    if let Some(re) = glob_re {
                        re.is_match(s)
                    } else {
                        match ac {
                            Some(a) if s.is_ascii() => a.is_match(s),
                            _ => s.to_lowercase().contains(needle_lower.as_str()),
                        }
                    }
                };
                (0..row_len).any(|i| ci_typed_cell_matches_keyword(get_cell(i), &pred))
            }
            Self::And(cs) => cs.iter().all(|c| c.eval_typed_row(col_idx_map, row_len, get_cell)),
            Self::Or(cs) => cs.iter().any(|c| c.eval_typed_row(col_idx_map, row_len, get_cell)),
            Self::Not(inner) => !inner.eval_typed_row(col_idx_map, row_len, get_cell),
        }
    }
}

fn btree_get_path<'a>(row_map: &'a BTreeMap<String, Value>, path: &str) -> Option<&'a Value> {
    if let Some(v) = row_map.get(path) {
        return Some(v);
    }
    let mut parts = path.split('.');
    let first = parts.next()?;
    let mut cur = row_map.get(first)?;
    for seg in parts {
        cur = cur.as_object()?.get(seg)?;
    }
    Some(cur)
}

fn btree_extract_leaf_strings(row_map: &BTreeMap<String, Value>, field: &str) -> Vec<String> {
    fn try_path(row_map: &BTreeMap<String, Value>, path: &str, expand_prim_arr: bool) -> Vec<String> {
        if let Some(v) = row_map.get(path) {
            return match v {
                Value::Null => Vec::new(),
                Value::Array(items) => {
                    let mut out = Vec::new();
                    for item in items {
                        if !item.is_null() {
                            let s = json_value_to_canonical_string(item);
                            if !s.is_empty() {
                                out.push(s);
                            }
                        }
                    }
                    out
                }
                Value::String(s) if expand_prim_arr => {
                    if let Some(elems) = try_parse_json_primitive_array_str(s) {
                        elems
                    } else if !s.is_empty() {
                        vec![s.clone()]
                    } else {
                        Vec::new()
                    }
                }
                other => {
                    let s = json_value_to_canonical_string(other);
                    if s.is_empty() { Vec::new() } else { vec![s] }
                }
            };
        }
        if let Some((parent, sub)) = find_json_string_parent_col(path, |p| row_map.contains_key(p)) {
            if let Some(pv) = row_map.get(&parent) {
                let vals = extract_json_leaf_strings(pv, &sub, expand_prim_arr);
                if !vals.is_empty() {
                    return vals;
                }
            }
        }
        if let Some(dot) = path.find('.') {
            let root = &path[..dot];
            let rest = &path[dot + 1..];
            if let Some(rv) = row_map.get(root) {
                let vals = extract_json_leaf_strings(rv, rest, expand_prim_arr);
                if !vals.is_empty() {
                    return vals;
                }
            }
        }
        Vec::new()
    }

    let is_unmapped = field == "unmapped" || field.starts_with("unmapped.") || field.starts_with("ext.");
    let direct = try_path(row_map, field, is_unmapped);
    if !direct.is_empty() {
        return direct;
    }
    if CompatAdapter::is_bare_unmapped_fallback_eligible(field) {
        let u = format!("unmapped.{field}");
        let from_u = try_path(row_map, &u, true);
        if !from_u.is_empty() {
            return from_u;
        }
        if let Some(u_obj) = row_map.get("unmapped") {
            let from_obj = extract_json_leaf_strings(u_obj, field, true);
            if !from_obj.is_empty() {
                return from_obj;
            }
        }
    } else if let Some(bare) = field.strip_prefix("unmapped.") {
        if let Some(u_obj) = row_map.get("unmapped") {
            let from_obj = extract_json_leaf_strings(u_obj, bare, true);
            if !from_obj.is_empty() {
                return from_obj;
            }
        }
    }
    Vec::new()
}

fn btree_extract_array_elems(row_map: &BTreeMap<String, Value>, array_path: &str) -> Vec<Value> {
    fn from_val(v: &Value) -> Vec<Value> {
        match v {
            Value::Array(items) => items.clone(),
            Value::String(s) => match try_parse_json_container_str(s) {
                Some(Value::Array(items)) => items,
                _ => Vec::new(),
            },
            _ => Vec::new(),
        }
    }
    fn try_path(row_map: &BTreeMap<String, Value>, path: &str) -> Vec<Value> {
        if let Some(v) = btree_get_path(row_map, path) {
            let elems = from_val(v);
            if !elems.is_empty() {
                return elems;
            }
        }
        if let Some((parent, sub)) = find_json_string_parent_col(path, |p| row_map.contains_key(p)) {
            if let Some(pv) = row_map.get(&parent) {
                let elems = extract_array_elems_owned(pv, &sub, None);
                if !elems.is_empty() {
                    return elems;
                }
            }
        }
        if let Some(dot) = path.find('.') {
            let root = &path[..dot];
            let rest = &path[dot + 1..];
            if let Some(rv) = row_map.get(root) {
                let elems = extract_array_elems_owned(rv, rest, None);
                if !elems.is_empty() {
                    return elems;
                }
            }
        }
        Vec::new()
    }

    let norm = array_path.trim_end_matches("[]");
    let direct = try_path(row_map, norm);
    if !direct.is_empty() {
        return direct;
    }
    if CompatAdapter::is_bare_unmapped_fallback_eligible(norm) {
        let u = format!("unmapped.{norm}");
        let from_u = try_path(row_map, &u);
        if !from_u.is_empty() {
            return from_u;
        }
        if let Some(u_obj) = row_map.get("unmapped") {
            let elems = extract_array_elems_owned(u_obj, norm, None);
            if !elems.is_empty() {
                return elems;
            }
        }
    } else if let Some(bare) = norm.strip_prefix("unmapped.") {
        if let Some(u_obj) = row_map.get("unmapped") {
            let elems = extract_array_elems_owned(u_obj, bare, None);
            if !elems.is_empty() {
                return elems;
            }
        }
    }
    Vec::new()
}

fn eval_ci_node_btree(node: &CiFilterNode, row_map: &BTreeMap<String, Value>) -> bool {
    match node {
        CiFilterNode::True => true,
        CiFilterNode::Compare { field, op } => {
            if let Some((arr_path, sub_path)) = split_array_bracket_path(field) {
                let elems = btree_extract_array_elems(row_map, arr_path);
                if elems.is_empty() {
                    return op.eval_str("");
                }
                let eval_elem = |elem: &Value| {
                    if sub_path.is_empty() {
                        op.eval_str(&json_value_to_canonical_string(elem))
                    } else {
                        let vals = extract_json_leaf_strings(elem, sub_path, false);
                        if vals.is_empty() {
                            op.eval_str("")
                        } else if op.is_negated_neq() {
                            vals.iter().all(|v| op.eval_str(v))
                        } else {
                            vals.iter().any(|v| op.eval_str(v))
                        }
                    }
                };
                return if op.is_negated_neq() {
                    elems.iter().all(eval_elem)
                } else {
                    elems.iter().any(eval_elem)
                };
            }
            if let Some(v) = btree_get_path(row_map, field) {
                let is_empty_direct = v.is_null() || v.as_str() == Some("");
                if !is_empty_direct {
                    return match v {
                        Value::String(s) => {
                            if (field.starts_with("unmapped.")
                                || field.starts_with("ext.")
                                || CompatAdapter::is_bare_unmapped_fallback_eligible(field))
                                && s.starts_with('[')
                                && s.ends_with(']')
                            {
                                if let Some(elems) = try_parse_json_primitive_array_str(s) {
                                    return if op.is_negated_neq() {
                                        elems.iter().all(|e| op.eval_str(e))
                                    } else {
                                        elems.iter().any(|e| op.eval_str(e)) || op.eval_str(s)
                                    };
                                }
                            }
                            op.eval_str(s)
                        }
                        Value::Null => op.eval_str(""),
                        Value::Bool(b) => op.eval_str(if *b { "true" } else { "false" }),
                        Value::Number(n) => {
                            if let Some(i) = n.as_i64() {
                                op.eval_typed_cell(TypedCellRef::I64(i))
                            } else if let Some(u) = n.as_u64() {
                                op.eval_typed_cell(TypedCellRef::U64(u))
                            } else if let Some(f) = n.as_f64() {
                                op.eval_typed_cell(TypedCellRef::F64(f))
                            } else {
                                op.eval_str(&n.to_string())
                            }
                        }
                        Value::Array(items) => {
                            let vals: Vec<String> = items
                                .iter()
                                .filter(|i| !i.is_null())
                                .map(json_value_to_canonical_string)
                                .filter(|s| !s.is_empty())
                                .collect();
                            if vals.is_empty() {
                                op.eval_str("")
                            } else if op.is_negated_neq() {
                                vals.iter().all(|e| op.eval_str(e))
                            } else {
                                vals.iter().any(|e| op.eval_str(e))
                            }
                        }
                        other => op.eval_str(&json_value_to_canonical_string(other)),
                    };
                }
            }
            let nested = btree_extract_leaf_strings(row_map, field);
            if !nested.is_empty() {
                return if op.is_negated_neq() {
                    nested.iter().all(|e| op.eval_str(e))
                } else {
                    nested.iter().any(|e| op.eval_str(e))
                };
            }
            if CompatAdapter::is_virtual_enrichment_field(field) {
                if let Some(enr) = row_map.get("enrichments") {
                    let mut obj = serde_json::Map::with_capacity(1);
                    obj.insert("enrichments".to_string(), enr.clone());
                    let doc = Value::Object(obj);
                    let s = CompatAdapter::extract_value_from_json(
                        &doc,
                        field,
                        OcsfVersion::V1_9,
                        0,
                        None,
                    );
                    return op.eval_str(&s);
                }
            }
            op.eval_str("")
        }
        CiFilterNode::ArrayElemMatch {
            array_path,
            predicates,
        } => {
            let elems = btree_extract_array_elems(row_map, array_path);
            if elems.is_empty() {
                return false;
            }
            elems.iter().any(|elem| {
                predicates.iter().all(|(sub, op)| {
                    if sub.is_empty() {
                        op.eval_str(&json_value_to_canonical_string(elem))
                    } else {
                        let vals = extract_json_leaf_strings(elem, sub, false);
                        if vals.is_empty() {
                            op.eval_str("")
                        } else if op.is_negated_neq() {
                            vals.iter().all(|v| op.eval_str(v))
                        } else {
                            vals.iter().any(|v| op.eval_str(v))
                        }
                    }
                })
            })
        }
        CiFilterNode::Keyword {
            needle_lower,
            ac,
            glob_re,
        } => {
            if needle_lower.is_empty() {
                return true;
            }
            let pred = |s: &str| {
                if let Some(re) = glob_re {
                    re.is_match(s)
                } else {
                    match ac {
                        Some(a) if s.is_ascii() => a.is_match(s),
                        _ => s.to_lowercase().contains(needle_lower.as_str()),
                    }
                }
            };
            row_map
                .values()
                .any(|v| ci_json_any_leaf_matches(v, &pred))
        }
        CiFilterNode::And(cs) => cs.iter().all(|c| eval_ci_node_btree(c, row_map)),
        CiFilterNode::Or(cs) => cs.iter().any(|c| eval_ci_node_btree(c, row_map)),
        CiFilterNode::Not(inner) => !eval_ci_node_btree(inner, row_map),
    }
}

fn eval_ci_node_stripe(
    node: &CiFilterNode,
    view: &dyn CiStripeColumnView,
    row_idx: usize,
) -> bool {
    match node {
        CiFilterNode::True => true,
        CiFilterNode::Compare { field, op } => {
            if let Some(matched) = view.eval_array_leaf_ci_op(field, row_idx, op) {
                return matched;
            }
            if let Some((arr_path, sub_path)) = split_array_bracket_path(field) {
                let len = view.array_len(arr_path, row_idx);
                if len == 0 {
                    return op.eval_str("");
                }
                if op.is_negated_neq() {
                    for elem_idx in 0..len {
                        let v = view.array_elem_value(arr_path, row_idx, elem_idx, sub_path);
                        if !op.eval_str(&v) {
                            return false;
                        }
                    }
                    return true;
                }
                for elem_idx in 0..len {
                    let v = view.array_elem_value(arr_path, row_idx, elem_idx, sub_path);
                    if op.eval_str(&v) {
                        return true;
                    }
                }
                return false;
            }
            let val = view.scalar_value_cow(field, row_idx);
            op.eval_str(&val)
        }
        CiFilterNode::ArrayElemMatch {
            array_path,
            predicates,
        } => {
            let len = view.array_len(array_path, row_idx);
            for elem_idx in 0..len {
                let all_match = predicates.iter().all(|(sub, op)| {
                    let v = view.array_elem_value(array_path, row_idx, elem_idx, sub);
                    op.eval_str(&v)
                });
                if all_match {
                    return true;
                }
            }
            false
        }
        CiFilterNode::Keyword {
            needle_lower,
            ac,
            glob_re,
        } => {
            if needle_lower.is_empty() {
                return true;
            }
            view.row_matches_keyword(row_idx, &|s| {
                if let Some(re) = glob_re {
                    re.is_match(s)
                } else {
                    match ac {
                        Some(a) if s.is_ascii() => a.is_match(s),
                        _ => s.to_lowercase().contains(needle_lower.as_str()),
                    }
                }
            })
        }
        CiFilterNode::And(children) => {
            children.iter().all(|c| eval_ci_node_stripe(c, view, row_idx))
        }
        CiFilterNode::Or(children) => {
            children.iter().any(|c| eval_ci_node_stripe(c, view, row_idx))
        }
        CiFilterNode::Not(inner) => !eval_ci_node_stripe(inner, view, row_idx),
    }
}

fn eval_vals_equal(l: &EvalVal, r: &EvalVal) -> bool {
    match (l, r) {
        (EvalVal::Null, EvalVal::Null) => true,
        (EvalVal::Null, EvalVal::Str(s)) | (EvalVal::Str(s), EvalVal::Null) => s.is_empty(),
        (EvalVal::Null, _) | (_, EvalVal::Null) => false,
        (EvalVal::Bool(a), EvalVal::Bool(b)) => a == b,
        (EvalVal::Num(a), EvalVal::Num(b)) => a == b,
        (EvalVal::Num(a), EvalVal::Str(s)) | (EvalVal::Str(s), EvalVal::Num(a)) => {
            s.trim().parse::<f64>().ok().is_some_and(|b| *a == b)
        }
        // Round 3 #8: numeric when both parse as finite numbers, else case-insensitive text.
        (EvalVal::Str(a), EvalVal::Str(b)) => {
            crate::query::filter_eval::semantic_eq(a, b, parse_numeric_lit(b))
        }
        (a, b) => str_eq_ci(&a.clone().into_string(), &b.clone().into_string()),
    }
}

fn eval_vals_cmp(l: &EvalVal, r: &EvalVal) -> Option<std::cmp::Ordering> {
    match (l, r) {
        (EvalVal::Null, _) | (_, EvalVal::Null) => None,
        (EvalVal::Num(a), other) => {
            let b = other.try_as_num()?;
            a.partial_cmp(&b)
        }
        (other, EvalVal::Num(b)) => {
            let a = other.try_as_num()?;
            a.partial_cmp(b)
        }
        (EvalVal::Str(a), EvalVal::Str(b)) => {
            let at = a.trim();
            let bt = b.trim();
            if let Ok(bi) = bt.parse::<i128>() {
                if let Ok(ai) = at.parse::<i128>() {
                    return Some(ai.cmp(&bi));
                }
                if let Ok(af) = at.parse::<f64>() {
                    if af.is_finite() {
                        return af.partial_cmp(&(bi as f64));
                    }
                }
                return None;
            }
            if let Ok(bf) = bt.parse::<f64>() {
                if bf.is_finite() {
                    let af = at.parse::<f64>().ok().filter(|v| v.is_finite())?;
                    return af.partial_cmp(&bf);
                }
            }
            // R3-a4-9: a missing (empty) value never orders, as in the filter rules.
            if a.is_empty() || b.is_empty() {
                return None;
            }
            Some(a.cmp(b))
        }
        (EvalVal::Bool(a), EvalVal::Bool(b)) => Some(a.cmp(b)),
        (a, b) => Some(a.clone().into_string().cmp(&b.clone().into_string())),
    }
}

/// Case-insensitive SQL `LIKE` matcher (`%` any chars, `_` any single char, `\` escape).
fn eval_sql_like_ci(haystack: &str, pattern: &str) -> bool {
    let h: Vec<char> = haystack.to_lowercase().chars().collect();
    let p_lower = pattern.to_lowercase();
    enum PatTok {
        AnySeq,
        AnyOne,
        Lit(char),
    }
    let mut toks = Vec::new();
    let mut chars = p_lower.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(&next) = chars.peek() {
                    if matches!(next, '%' | '_' | '\\') {
                        chars.next();
                        toks.push(PatTok::Lit(next));
                    } else {
                        toks.push(PatTok::Lit('\\'));
                    }
                } else {
                    toks.push(PatTok::Lit('\\'));
                }
            }
            '%' => {
                if !matches!(toks.last(), Some(PatTok::AnySeq)) {
                    toks.push(PatTok::AnySeq);
                }
            }
            '_' => toks.push(PatTok::AnyOne),
            other => toks.push(PatTok::Lit(other)),
        }
    }
    // Classic two-pointer wildcard DP (`O(N * M)` worst-case, zero regex compilation overhead).
    let (mut hi, mut pi) = (0usize, 0usize);
    let (mut star_pi, mut star_hi) = (None, 0usize);
    while hi < h.len() {
        match toks.get(pi) {
            Some(PatTok::AnyOne) => {
                hi += 1;
                pi += 1;
            }
            Some(PatTok::Lit(c)) if *c == h[hi] => {
                hi += 1;
                pi += 1;
            }
            Some(PatTok::AnySeq) => {
                star_pi = Some(pi);
                pi += 1;
                star_hi = hi;
            }
            _ => {
                if let Some(sp) = star_pi {
                    star_hi += 1;
                    hi = star_hi;
                    pi = sp + 1;
                } else {
                    return false;
                }
            }
        }
    }
    while matches!(toks.get(pi), Some(PatTok::AnySeq)) {
        pi += 1;
    }
    pi == toks.len()
}

/// Explicit allowlist of eval functions natively implemented with zero drift across
/// `npl.rs` (Tier-0 / Gear-1 Pure Rust) and `gear2_duckdb.rs` (Embedded DuckDB).
///
/// Any function NOT in this allowlist is rejected by native Gear-1/Tier-0 compilation
/// (or routed out to DuckDB-Push / Post `pipes.rs` in `nanosiem-search/adapter.rs`)
/// rather than silently passing through `arg[0]`.
pub fn is_native_eval_function(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        // Control / null / boolean
        "if"
            | "iif"
            | "case"
            | "isnull"
            | "is_null"
            | "isnotnull"
            | "is_not_null"
            | "not"
            | "coalesce"
            | "nvl"
            | "nullif"
            | "in"
            | "null"
            | "true"
            | "false"
            // Type conversion & inspection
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
            // Math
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
            // String & pattern
            | "concat"
            | "contains"
            | "icontains"
            | "startswith"
            | "starts_with"
            | "endswith"
            | "ends_with"
            | "like"
            | "match"
            | "regex_match"
            | "regexp_extract"
            | "replace"
            | "split"
            | "mvindex"
            | "mvcount"
            | "mvjoin"
            | "mvfind"
            | "lower"
            | "tolower"
            | "upper"
            | "toupper"
            | "len"
            | "length"
            | "trim"
            | "ltrim"
            | "rtrim"
            | "substr"
            | "substring"
            | "reverse"
            // Security, encoding, hashing, entropy & network
            | "sha256"
            | "md5"
            | "entropy"
            | "shannon_entropy"
            | "base64_encode"
            | "base64encode"
            | "base64_decode"
            | "base64decode"
            | "hex_decode"
            | "hexdecode"
            | "fromhex"
            | "extract_tld"
            | "extracttld"
            | "extract_domain"
            | "extractdomain"
            | "is_rfc1918"
            | "is_private_ip"
            | "isprivateip"
            | "is_public_ip"
            | "ispublicip"
            | "is_loopback"
            | "isloopback"
            | "ip_version"
            | "cidrmatch"
            | "cidr_match"
            | "defang"
            | "refang"
            | "urlencode"
            | "url_encode"
            | "urldecode"
            | "url_decode"
            // Time
            | "now"
            | "date_trunc"
            | "datetrunc"
            | "date_part"
            | "datepart"
            | "strftime"
            | "to_char"
            | "strptime"
    )
}

thread_local! {
    static EVAL_DEPTH_EXCEEDED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

impl EvalExpr {
    /// Validate that every function call in this expression is in [`is_native_eval_function`].
    pub fn validate_native_functions(&self) -> Result<()> {
        match self {
            Self::Field(_) | Self::StrLit(_) | Self::NumLit(_) | Self::BoolLit(_) => Ok(()),
            Self::Unary { expr, .. } => expr.validate_native_functions(),
            Self::Binary { left, right, .. } => {
                left.validate_native_functions()?;
                right.validate_native_functions()
            }
            Self::FuncCall { name, args } => {
                if !is_native_eval_function(name) {
                    bail!("unsupported eval function `{name}`");
                }
                for a in args {
                    a.validate_native_functions()?;
                }
                Ok(())
            }
        }
    }

    pub fn referenced_fields(&self, out: &mut BTreeSet<String>) {
        match self {
            Self::Field(f) => {
                out.insert(f.clone());
            }
            Self::StrLit(_) | Self::NumLit(_) | Self::BoolLit(_) => {}
            Self::FuncCall { args, .. } => {
                for a in args {
                    a.referenced_fields(out);
                }
            }
            Self::Unary { expr, .. } => {
                expr.referenced_fields(out);
            }
            Self::Binary { left, right, .. } => {
                left.referenced_fields(out);
                right.referenced_fields(out);
            }
        }
    }

    /// Evaluate `eval` expressions in pure Rust (used by Gear-1 fast path).
    pub fn eval_row(&self, lookup: &dyn Fn(&str) -> String) -> String {
        let _guard = EvalGrowthScope::enter(None);
        let val = self.eval_val(lookup);
        if eval_growth_budget_exceeded() {
            String::new()
        } else {
            val.into_string()
        }
    }

    /// Evaluate `eval` expressions in pure Rust while preserving native JSON scalar types
    /// (`Number`, `Bool`, `String`, `Null`) for Tier-0 real-time detection signals (NAN-6073).
    pub fn eval_to_json_value(&self, lookup: &dyn Fn(&str) -> String) -> serde_json::Value {
        let _guard = EvalGrowthScope::enter(None);
        let val = self.eval_val(lookup);
        if eval_growth_budget_exceeded() {
            serde_json::Value::Null
        } else {
            val.into_json_value()
        }
    }

    /// Evaluate `eval` expressions in pure Rust while charging cumulative string growth against
    /// a caller-owned per-row [`EvalStringBudget`] across chained `PipeStage::Eval` stages (f020).
    pub fn eval_to_json_value_with_budget(
        &self,
        lookup: &dyn Fn(&str) -> String,
        budget: &mut EvalStringBudget,
    ) -> serde_json::Value {
        let _guard = EvalGrowthScope::enter(Some(budget));
        let val = self.eval_val(lookup);
        if eval_growth_budget_exceeded() {
            serde_json::Value::Null
        } else {
            val.into_json_value()
        }
    }

    /// The value of an expression made only of `+ - * / %`, negation, fields and numbers, or
    /// `None` for anything else (NAN-6179). Equals [`Self::eval_to_json_value_with_budget`], which
    /// writes every number as text and parses it back, when `number(f)` is [`parse_eval_num`] of
    /// field `f`'s text. Arithmetic builds no strings, so it needs no string budget.
    pub(crate) fn eval_arithmetic(
        &self,
        number: &dyn Fn(&str) -> f64,
    ) -> Option<serde_json::Value> {
        if matches!(self, Self::Field(_) | Self::NumLit(_)) {
            return None;
        }
        self.arithmetic(number, 0)
            .map(|n| EvalVal::Num(n).into_json_value())
    }

    fn arithmetic(&self, number: &dyn Fn(&str) -> f64, depth: usize) -> Option<f64> {
        if depth > Self::MAX_EVAL_DEPTH {
            return None;
        }
        match self {
            Self::Field(f) => Some(number(f)),
            Self::NumLit(n) => Some(EvalVal::Num(*n).as_num()),
            Self::Unary {
                op: UnaryOp::Neg,
                expr,
            } => Some(-expr.arithmetic(number, depth + 1)?),
            Self::Binary { op, left, right }
                if matches!(
                    op,
                    BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod
                ) =>
            {
                Some(eval_arithmetic_op(
                    *op,
                    left.arithmetic(number, depth + 1)?,
                    right.arithmetic(number, depth + 1)?,
                ))
            }
            _ => None,
        }
    }

    /// Evaluate an `eval` expression as a boolean truthiness predicate against a row budget.
    pub fn eval_to_bool_with_budget(
        &self,
        lookup: &dyn Fn(&str) -> String,
        budget: &mut EvalStringBudget,
    ) -> bool {
        let _guard = EvalGrowthScope::enter(Some(budget));
        let val = self.eval_val(lookup);
        !eval_growth_budget_exceeded() && val.as_bool()
    }

    /// Maximum recursion depth for [`EvalExpr::eval_val`] evaluation (matches `MAX_PARSE_DEPTH = 128`
    /// and Gear-2's `MAX_EVAL_SQL_DEPTH = 128`). Deeper trees return `EvalVal::Null` cleanly instead
    /// of risking a worker-thread stack overflow.
    pub const MAX_EVAL_DEPTH: usize = 128;

    fn eval_val(&self, lookup: &dyn Fn(&str) -> String) -> EvalVal {
        let prev = EVAL_DEPTH_EXCEEDED.with(|f| f.replace(false));
        let val = self.eval_val_depth(lookup, 0);
        let exceeded = EVAL_DEPTH_EXCEEDED.with(|f| f.replace(prev));
        if exceeded {
            EvalVal::Null
        } else {
            val
        }
    }

    fn eval_val_depth(&self, lookup: &dyn Fn(&str) -> String, depth: usize) -> EvalVal {
        if depth > Self::MAX_EVAL_DEPTH || EVAL_DEPTH_EXCEEDED.with(|f| f.get()) {
            EVAL_DEPTH_EXCEEDED.with(|f| f.set(true));
            return EvalVal::Null;
        }
        // One frame holds the locals of every function below: over 16 KiB in a debug build, so
        // 128 levels do not fit in a 2 MiB thread. Continue on a new stack segment before the
        // current one is full, whatever thread this runs on.
        stacker::maybe_grow(EVAL_STACK_RED_ZONE_BYTES, EVAL_STACK_SEGMENT_BYTES, || {
            self.eval_val_node(lookup, depth + 1)
        })
    }

    fn eval_val_node(&self, lookup: &dyn Fn(&str) -> String, next_depth: usize) -> EvalVal {
        match self {
            Self::Field(f) => EvalVal::Str(lookup(f)),
            Self::StrLit(s) => EvalVal::Str(s.clone()),
            Self::NumLit(n) => EvalVal::Num(*n),
            Self::BoolLit(b) => EvalVal::Bool(*b),
            Self::Unary { op, expr } => {
                let v = expr.eval_val_depth(lookup, next_depth);
                match op {
                    UnaryOp::Not => EvalVal::Bool(!v.as_bool()),
                    UnaryOp::Neg => EvalVal::Num(-v.as_num()),
                }
            }
            Self::FuncCall { name, args } => {
                let lname = name.to_ascii_lowercase();
                match lname.as_str() {
                    "if" | "iif" => {
                        if args.len() < 2 {
                            return EvalVal::Null;
                        }
                        if args[0].eval_val_depth(lookup, next_depth).as_bool() {
                            args[1].eval_val_depth(lookup, next_depth)
                        } else if let Some(else_expr) = args.get(2) {
                            else_expr.eval_val_depth(lookup, next_depth)
                        } else {
                            EvalVal::Null
                        }
                    }
                    "case" => {
                        let mut i = 0;
                        while i + 1 < args.len() {
                            if args[i].eval_val_depth(lookup, next_depth).as_bool() {
                                return args[i + 1].eval_val_depth(lookup, next_depth);
                            }
                            i += 2;
                        }
                        if i < args.len() {
                            args[i].eval_val_depth(lookup, next_depth)
                        } else {
                            EvalVal::Null
                        }
                    }
                    "isnull" | "is_null" => {
                        let is_n = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).is_null_or_empty())
                            .unwrap_or(true);
                        EvalVal::Bool(is_n)
                    }
                    "isnotnull" | "is_not_null" => {
                        let is_nn = args
                            .first()
                            .map(|a| !a.eval_val_depth(lookup, next_depth).is_null_or_empty())
                            .unwrap_or(false);
                        EvalVal::Bool(is_nn)
                    }
                    "not" => {
                        let b = args
                            .first()
                            .map(|a| !a.eval_val_depth(lookup, next_depth).as_bool())
                            .unwrap_or(true);
                        EvalVal::Bool(b)
                    }
                    "coalesce" | "nvl" => {
                        for a in args {
                            let v = a.eval_val_depth(lookup, next_depth);
                            if !v.is_null_or_empty() {
                                return v;
                            }
                        }
                        EvalVal::Str(String::new())
                    }
                    "nullif" => {
                        if args.len() != 2 {
                            return EvalVal::Null;
                        }
                        let a = args[0].eval_val_depth(lookup, next_depth);
                        let b = args[1].eval_val_depth(lookup, next_depth);
                        if eval_vals_equal(&a, &b) {
                            EvalVal::Null
                        } else {
                            a
                        }
                    }
                    "in" => {
                        let Some(first) = args.first() else {
                            return EvalVal::Bool(false);
                        };
                        let needle = first.eval_val_depth(lookup, next_depth);
                        for cand in &args[1..] {
                            if eval_vals_equal(&needle, &cand.eval_val_depth(lookup, next_depth)) {
                                return EvalVal::Bool(true);
                            }
                        }
                        EvalVal::Bool(false)
                    }
                    "null" => EvalVal::Null,
                    "true" => EvalVal::Bool(true),
                    "false" => EvalVal::Bool(false),
                    "replace" => {
                        let s = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        let from = args
                            .get(1)
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        let to = args
                            .get(2)
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        // f020: size the result BEFORE allocating it and charge cumulative growth.
                        let largest = s.len().max(from.len()).max(to.len());
                        if to.len() > from.len() {
                            let hits = s.matches(from.as_str()).count();
                            let out_len = s.len().saturating_add(
                                hits.saturating_mul(to.len() - from.len()),
                            );
                            if !charge_eval_growth(out_len, largest) {
                                return EvalVal::Null;
                            }
                        }
                        EvalVal::Str(s.replace(&from, &to))
                    }
                    "round" => {
                        let n = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).as_num())
                            .unwrap_or(0.0);
                        let d = args
                            .get(1)
                            .map(|a| a.eval_val_depth(lookup, next_depth).as_num().trunc() as i32)
                            .unwrap_or(0);
                        let res = if d == 0 {
                            n.round()
                        } else {
                            let factor = 10f64.powi(d.clamp(-15, 15));
                            (n * factor).round() / factor
                        };
                        EvalVal::Num(if res == 0.0 { 0.0 } else { res })
                    }
                    "abs" => {
                        let n = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).as_num())
                            .unwrap_or(0.0);
                        EvalVal::Num(n.abs())
                    }
                    "floor" => {
                        let n = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).as_num())
                            .unwrap_or(0.0);
                        EvalVal::Num(n.floor())
                    }
                    "ceil" | "ceiling" => {
                        let n = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).as_num())
                            .unwrap_or(0.0);
                        EvalVal::Num(n.ceil())
                    }
                    "min" | "least" => {
                        let mut best: Option<f64> = None;
                        for a in args {
                            if let Some(n) = a.eval_val_depth(lookup, next_depth).try_as_num() {
                                best = Some(match best {
                                    Some(cur) => cur.min(n),
                                    None => n,
                                });
                            }
                        }
                        match best {
                            Some(n) => EvalVal::Num(n),
                            None => EvalVal::Null,
                        }
                    }
                    "max" | "greatest" => {
                        let mut best: Option<f64> = None;
                        for a in args {
                            if let Some(n) = a.eval_val_depth(lookup, next_depth).try_as_num() {
                                best = Some(match best {
                                    Some(cur) => cur.max(n),
                                    None => n,
                                });
                            }
                        }
                        match best {
                            Some(n) => EvalVal::Num(n),
                            None => EvalVal::Null,
                        }
                    }
                    "concat" => {
                        let mut out = String::new();
                        let mut largest = 0usize;
                        let mut charged_growth = 0usize;
                        for a in args {
                            let part = a.eval_val_depth(lookup, next_depth).into_string();
                            largest = largest.max(part.len());
                            let next_len = out.len().saturating_add(part.len());
                            let total_growth = next_len.saturating_sub(largest);
                            // f020: charge incremental growth BEFORE allocating past the budget.
                            let delta = total_growth.saturating_sub(charged_growth);
                            if !charge_eval_growth_delta(delta) {
                                return EvalVal::Null;
                            }
                            charged_growth = charged_growth.max(total_growth);
                            out.push_str(&part);
                        }
                        EvalVal::Str(out)
                    }
                    "contains" => {
                        let hay = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        let needle = args
                            .get(1)
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        EvalVal::Bool(hay.contains(&needle))
                    }
                    "icontains" => {
                        let hay = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string().to_lowercase())
                            .unwrap_or_default();
                        let needle = args
                            .get(1)
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string().to_lowercase())
                            .unwrap_or_default();
                        EvalVal::Bool(hay.contains(&needle))
                    }
                    "startswith" | "starts_with" => {
                        let hay = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        let prefix = args
                            .get(1)
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        EvalVal::Bool(hay.starts_with(&prefix))
                    }
                    "endswith" | "ends_with" => {
                        let hay = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        let suffix = args
                            .get(1)
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        EvalVal::Bool(hay.ends_with(&suffix))
                    }
                    "like" => {
                        let hay = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        let pat = args
                            .get(1)
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        EvalVal::Bool(eval_sql_like_ci(&hay, &pat))
                    }
                    "match" | "regex_match" => {
                        let hay = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        let pat = args
                            .get(1)
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        EvalVal::Bool(eval_cached_regex_match(&hay, &pat))
                    }
                    "regexp_extract" => {
                        let hay = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        let pat = args
                            .get(1)
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        let grp = args
                            .get(2)
                            .map(|a| a.eval_val_depth(lookup, next_depth).as_num().max(0.0).trunc() as usize)
                            .unwrap_or(0);
                        let extracted = eval_cached_regex_extract(&hay, &pat, grp);
                        bounded_eval_str(extracted, hay.len())
                    }
                    "split" => {
                        const MAX_EVAL_SPLIT_ITEMS: usize = 4_096;
                        let s = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        let delim = args
                            .get(1)
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        let mut parts: Vec<String> = Vec::new();
                        if delim.is_empty() {
                            for ch in s.chars().take(MAX_EVAL_SPLIT_ITEMS) {
                                if !charge_eval_growth_delta(24) {
                                    return EvalVal::Null;
                                }
                                parts.push(ch.to_string());
                            }
                        } else {
                            for p in s.split(delim.as_str()).take(MAX_EVAL_SPLIT_ITEMS) {
                                if !charge_eval_growth_delta(24) {
                                    return EvalVal::Null;
                                }
                                parts.push(p.to_string());
                            }
                        }
                        EvalVal::List(parts)
                    }
                    "mvindex" => {
                        if args.len() < 2 {
                            return EvalVal::Str(String::new());
                        }
                        let raw = args[0].eval_val_depth(lookup, next_depth);
                        let items = match raw.into_list_or_scalar() {
                            Ok(v) => v,
                            Err(s) => {
                                if s.is_empty() {
                                    Vec::new()
                                } else {
                                    vec![s]
                                }
                            }
                        };
                        let start_raw =
                            args[1].eval_val_depth(lookup, next_depth).as_num().trunc() as isize;
                        let len = items.len() as isize;
                        let start_idx = if start_raw < 0 {
                            len + start_raw
                        } else {
                            start_raw
                        };
                        if let Some(end_arg) = args.get(2) {
                            let end_raw =
                                end_arg.eval_val_depth(lookup, next_depth).as_num().trunc() as isize;
                            let end_idx = if end_raw < 0 { len + end_raw } else { end_raw };
                            if len == 0 || start_idx >= len || end_idx < 0 || start_idx > end_idx {
                                return EvalVal::List(Vec::new());
                            }
                            let lo = start_idx.max(0) as usize;
                            let hi = end_idx.min(len - 1) as usize;
                            let slice = items[lo..=hi].to_vec();
                            if slice.len() == 1 {
                                EvalVal::Str(slice.into_iter().next().unwrap())
                            } else {
                                EvalVal::List(slice)
                            }
                        } else if start_idx >= 0 && start_idx < len {
                            EvalVal::Str(items[start_idx as usize].clone())
                        } else {
                            EvalVal::Str(String::new())
                        }
                    }
                    "mvcount" => {
                        let Some(first) = args.first() else {
                            return EvalVal::Num(0.0);
                        };
                        let val = first.eval_val_depth(lookup, next_depth);
                        match val.into_list_or_scalar() {
                            Ok(v) => EvalVal::Num(v.len() as f64),
                            Err(s) => EvalVal::Num(if s.is_empty() { 0.0 } else { 1.0 }),
                        }
                    }
                    "mvjoin" => {
                        if args.len() < 2 {
                            return EvalVal::Str(String::new());
                        }
                        let raw = args[0].eval_val_depth(lookup, next_depth);
                        let sep = args[1].eval_val_depth(lookup, next_depth).into_string();
                        match raw.into_list_or_scalar() {
                            Ok(v) => {
                                let total_items_len: usize =
                                    v.iter().map(String::len).fold(0usize, usize::saturating_add);
                                let sep_total = v.len().saturating_sub(1).saturating_mul(sep.len());
                                let out_len = total_items_len.saturating_add(sep_total);
                                if !charge_eval_growth(out_len, total_items_len.max(sep.len())) {
                                    return EvalVal::Null;
                                }
                                EvalVal::Str(v.join(&sep))
                            }
                            Err(s) => EvalVal::Str(s),
                        }
                    }
                    "mvfind" => {
                        if args.len() < 2 {
                            return EvalVal::Null;
                        }
                        let raw = args[0].eval_val_depth(lookup, next_depth);
                        let pat = args[1].eval_val_depth(lookup, next_depth).into_string();
                        let Some(re) = get_or_compile_cached_regex(&pat) else {
                            return EvalVal::Null;
                        };
                        match raw.into_list_or_scalar() {
                            Ok(v) => {
                                for (idx, item) in v.iter().enumerate() {
                                    if re.is_match(item) {
                                        return EvalVal::Num(idx as f64);
                                    }
                                }
                                EvalVal::Null
                            }
                            Err(s) => {
                                if re.is_match(&s) {
                                    EvalVal::Num(0.0)
                                } else {
                                    EvalVal::Null
                                }
                            }
                        }
                    }
                    "tostring" | "to_string" => {
                        let s = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        EvalVal::Str(s)
                    }
                    "tonumber" | "to_number" | "tofloat" | "to_float" | "tofloatorzero"
                    | "tofloat64orzero" | "to_float_or_zero" => {
                        let n = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).as_num())
                            .unwrap_or(0.0);
                        EvalVal::Num(n)
                    }
                    "tolong" | "toint" | "to_int" => {
                        match args
                            .first()
                            .and_then(|a| a.eval_val_depth(lookup, next_depth).try_as_num())
                        {
                            Some(n) => EvalVal::Num(n.trunc()),
                            None => EvalVal::Null,
                        }
                    }
                    "tointorzero" | "to_int_or_zero" | "toint64orzero" => {
                        let val = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth))
                            .unwrap_or(EvalVal::Null);
                        let out: i64 = match val {
                            EvalVal::Num(n) if n.is_finite() => {
                                let t = n.trunc();
                                if t >= i64::MIN as f64 && t < 9_223_372_036_854_775_808.0 {
                                    t as i64
                                } else {
                                    0
                                }
                            }
                            EvalVal::Bool(b) => i64::from(b),
                            EvalVal::Str(s) => s.trim().parse::<i64>().unwrap_or(0),
                            _ => 0,
                        };
                        EvalVal::Num(out as f64)
                    }
                    "toint32orzero" | "to_int32_or_zero" => {
                        let val = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth))
                            .unwrap_or(EvalVal::Null);
                        let out: i32 = match val {
                            EvalVal::Num(n) if n.is_finite() => {
                                let t = n.trunc();
                                if t >= i32::MIN as f64 && t <= i32::MAX as f64 {
                                    t as i32
                                } else {
                                    0
                                }
                            }
                            EvalVal::Bool(b) => i32::from(b),
                            EvalVal::Str(s) => s.trim().parse::<i32>().unwrap_or(0),
                            _ => 0,
                        };
                        EvalVal::Num(out as f64)
                    }
                    "typeof" | "type" => {
                        let ty = match args.first().map(|a| a.eval_val_depth(lookup, next_depth)) {
                            Some(EvalVal::Num(_)) => "Number",
                            Some(EvalVal::Bool(_)) => "Bool",
                            Some(EvalVal::Str(_)) => "String",
                            Some(EvalVal::List(_)) => "List",
                            Some(EvalVal::Null) | None => "Null",
                        };
                        EvalVal::Str(ty.to_string())
                    }
                    "sqrt" => match args
                        .first()
                        .and_then(|a| a.eval_val_depth(lookup, next_depth).try_as_num())
                    {
                        Some(n) if n >= 0.0 => EvalVal::Num(n.sqrt()),
                        _ => EvalVal::Null,
                    },
                    "pow" | "power" => {
                        let base = args
                            .first()
                            .and_then(|a| a.eval_val_depth(lookup, next_depth).try_as_num());
                        let exp = args
                            .get(1)
                            .and_then(|a| a.eval_val_depth(lookup, next_depth).try_as_num());
                        match (base, exp) {
                            (Some(b), Some(e)) => {
                                let res = b.powf(e);
                                if res.is_finite() {
                                    EvalVal::Num(res)
                                } else {
                                    EvalVal::Null
                                }
                            }
                            _ => EvalVal::Null,
                        }
                    }
                    "log" | "ln" => match args
                        .first()
                        .and_then(|a| a.eval_val_depth(lookup, next_depth).try_as_num())
                    {
                        Some(n) if n > 0.0 => EvalVal::Num(n.ln()),
                        _ => EvalVal::Null,
                    },
                    "log10" => match args
                        .first()
                        .and_then(|a| a.eval_val_depth(lookup, next_depth).try_as_num())
                    {
                        Some(n) if n > 0.0 => EvalVal::Num(n.log10()),
                        _ => EvalVal::Null,
                    },
                    // Unicode case mapping can lengthen a string (at most 3x), so bound it (f020).
                    "lower" | "tolower" => {
                        let s = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        let n = s.len();
                        bounded_eval_str(s.to_lowercase(), n)
                    }
                    "upper" | "toupper" => {
                        let s = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        let n = s.len();
                        bounded_eval_str(s.to_uppercase(), n)
                    }
                    "len" | "length" => EvalVal::Num(
                        args.first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string().chars().count() as f64)
                            .unwrap_or(0.0),
                    ),
                    "trim" => EvalVal::Str(
                        args.first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string().trim().to_string())
                            .unwrap_or_default(),
                    ),
                    "ltrim" => EvalVal::Str(
                        args.first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string().trim_start().to_string())
                            .unwrap_or_default(),
                    ),
                    "rtrim" => EvalVal::Str(
                        args.first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string().trim_end().to_string())
                            .unwrap_or_default(),
                    ),
                    "reverse" => EvalVal::Str(
                        args.first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string().chars().rev().collect())
                            .unwrap_or_default(),
                    ),
                    "sha256" => {
                        use sha2::Digest as _;
                        let s = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        let n = s.len();
                        let digest = sha2::Sha256::digest(s.as_bytes());
                        const HEX: &[u8; 16] = b"0123456789abcdef";
                        let mut hex = String::with_capacity(64);
                        for byte in digest {
                            hex.push(HEX[(byte >> 4) as usize] as char);
                            hex.push(HEX[(byte & 0x0f) as usize] as char);
                        }
                        bounded_eval_str(hex, n)
                    }
                    "md5" => {
                        let s = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        let n = s.len();
                        let hex = crate::query::gear1_ext_aggs::md5_hex(s.as_bytes());
                        bounded_eval_str(hex, n)
                    }
                    "entropy" | "shannon_entropy" => {
                        let s = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        EvalVal::Num(compute_shannon_entropy(&s))
                    }
                    "base64_encode" | "base64encode" => {
                        let s = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        // f020: base64 output is 4/3 of the input; size & charge before encoding.
                        let encoded_len = s.len().div_ceil(3).saturating_mul(4);
                        if !charge_eval_growth(encoded_len, s.len()) {
                            return EvalVal::Null;
                        }
                        EvalVal::Str(base64_encode_std(s.as_bytes()))
                    }
                    "base64_decode" | "base64decode" => {
                        let s = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        EvalVal::Str(base64_decode_utf8(&s))
                    }
                    "hex_decode" | "hexdecode" | "fromhex" => {
                        let s = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        EvalVal::Str(hex_decode_utf8(&s))
                    }
                    "extract_domain" | "extractdomain" => {
                        let s = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        EvalVal::Str(extract_domain_str(&s))
                    }
                    "extract_tld" | "extracttld" => {
                        let s = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        EvalVal::Str(extract_tld_str(&s))
                    }
                    "is_rfc1918" | "is_private_ip" | "isprivateip" => {
                        let s = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        EvalVal::Bool(is_rfc1918_ip(&s))
                    }
                    "is_public_ip" | "ispublicip" => {
                        let s = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        EvalVal::Bool(is_public_ip_str(&s))
                    }
                    "is_loopback" | "isloopback" => {
                        let s = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        EvalVal::Bool(is_loopback_ip_str(&s))
                    }
                    "ip_version" => {
                        let s = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        EvalVal::Num(ip_version_num(&s) as f64)
                    }
                    "cidrmatch" | "cidr_match" => {
                        if args.len() < 2 {
                            return EvalVal::Bool(false);
                        }
                        let vals: Vec<String> = args
                            .iter()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .collect();
                        let (ip_str, cidrs): (&str, Vec<&str>) =
                            if vals.len() == 2 && vals[0].contains('/') && !vals[1].contains('/') {
                                (&vals[1], vec![&vals[0]])
                            } else {
                                (&vals[0], vals[1..].iter().map(String::as_str).collect())
                            };
                        let matched = cidrs.iter().any(|c| {
                            parse_ip_cidr(c).is_some_and(|cidr| ip_str_in_cidr(ip_str, cidr))
                        });
                        EvalVal::Bool(matched)
                    }
                    "defang" => {
                        let s = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        let n = s.len();
                        bounded_eval_str(defang_str(&s), n)
                    }
                    "refang" => {
                        let s = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        EvalVal::Str(refang_str(&s))
                    }
                    "urlencode" | "url_encode" => {
                        let s = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        let n = s.len();
                        bounded_eval_str(url_encode_str(&s), n)
                    }
                    "urldecode" | "url_decode" => {
                        let s = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        EvalVal::Str(url_decode_str(&s))
                    }
                    "now" => EvalVal::Num((Utc::now().timestamp_millis() as f64) / 1000.0),
                    "date_trunc" | "datetrunc" => {
                        let unit = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        let ts_val = args
                            .get(1)
                            .map(|a| a.eval_val_depth(lookup, next_depth))
                            .unwrap_or(EvalVal::Null);
                        match parse_eval_timestamp_utc(&ts_val)
                            .and_then(|dt| eval_date_trunc_utc(&unit, dt))
                        {
                            Some(s) => EvalVal::Str(s),
                            None => EvalVal::Null,
                        }
                    }
                    "date_part" | "datepart" => {
                        let part = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        let ts_val = args
                            .get(1)
                            .map(|a| a.eval_val_depth(lookup, next_depth))
                            .unwrap_or(EvalVal::Null);
                        match parse_eval_timestamp_utc(&ts_val)
                            .and_then(|dt| eval_date_part_utc(&part, dt))
                        {
                            Some(n) => EvalVal::Num(n),
                            None => EvalVal::Null,
                        }
                    }
                    "strftime" | "to_char" => {
                        let ts_val = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth))
                            .unwrap_or(EvalVal::Null);
                        let fmt = args
                            .get(1)
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        match parse_eval_timestamp_utc(&ts_val) {
                            Some(dt) if !fmt.is_empty() => {
                                // R2 F2: `DelayedFormat::to_string` panics on an invalid format
                                // spec (for example a lone `%`). Write through `fmt::Write` so a
                                // bad spec yields Null instead of panicking search or Tier-0.
                                use std::fmt::Write as _;
                                let mut out = String::new();
                                match write!(out, "{}", dt.format(&fmt)) {
                                    Ok(()) => bounded_eval_str(out, fmt.len()),
                                    Err(_) => EvalVal::Null,
                                }
                            }
                            _ => EvalVal::Null,
                        }
                    }
                    "strptime" => {
                        let raw = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        let fmt = args
                            .get(1)
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        match eval_strptime_utc(&raw, &fmt) {
                            Some(sec) => EvalVal::Num(sec),
                            None => EvalVal::Null,
                        }
                    }
                    "substr" | "substring" => {
                        let s = args
                            .first()
                            .map(|a| a.eval_val_depth(lookup, next_depth).into_string())
                            .unwrap_or_default();
                        let start_1 = args
                            .get(1)
                            .map(|a| a.eval_val_depth(lookup, next_depth).as_num().trunc() as isize)
                            .unwrap_or(1);
                        let chars: Vec<char> = s.chars().collect();
                        let start_idx = if start_1 > 0 {
                            (start_1 - 1) as usize
                        } else if start_1 < 0 {
                            chars.len().saturating_sub(start_1.unsigned_abs())
                        } else {
                            0
                        };
                        if start_idx >= chars.len() {
                            return EvalVal::Str(String::new());
                        }
                        let sliced = match args.get(2) {
                            Some(len_expr) => {
                                let take = len_expr
                                    .eval_val_depth(lookup, next_depth)
                                    .as_num()
                                    .max(0.0)
                                    .trunc() as usize;
                                &chars[start_idx..start_idx.saturating_add(take).min(chars.len())]
                            }
                            None => &chars[start_idx..],
                        };
                        EvalVal::Str(sliced.iter().collect())
                    }
                    // Unreachable for validated plans; NEVER silently pass through `args[0]`!
                    _ => EvalVal::Null,
                }
            }
            Self::Binary { op, left, right } => match op {
                BinOp::And => {
                    let lb = left.eval_val_depth(lookup, next_depth).as_bool();
                    EvalVal::Bool(lb && right.eval_val_depth(lookup, next_depth).as_bool())
                }
                BinOp::Or => {
                    let lb = left.eval_val_depth(lookup, next_depth).as_bool();
                    EvalVal::Bool(lb || right.eval_val_depth(lookup, next_depth).as_bool())
                }
                BinOp::Concat => {
                    let lv = left.eval_val_depth(lookup, next_depth).into_string();
                    let rv = right.eval_val_depth(lookup, next_depth).into_string();
                    // f020: charge cumulative growth before allocating so neither `s . s` nor
                    // staircasing `s . <64KB> . <64KB> ...` can bypass the expression budget.
                    let total = lv.len().saturating_add(rv.len());
                    if !charge_eval_growth(total, lv.len().max(rv.len())) {
                        return EvalVal::Null;
                    }
                    let mut out = lv;
                    out.push_str(&rv);
                    EvalVal::Str(out)
                }
                BinOp::Eq => {
                    let lv = left.eval_val_depth(lookup, next_depth);
                    let rv = right.eval_val_depth(lookup, next_depth);
                    EvalVal::Bool(eval_vals_equal(&lv, &rv))
                }
                BinOp::Neq => {
                    let lv = left.eval_val_depth(lookup, next_depth);
                    let rv = right.eval_val_depth(lookup, next_depth);
                    EvalVal::Bool(!eval_vals_equal(&lv, &rv))
                }
                BinOp::Lt => {
                    let lv = left.eval_val_depth(lookup, next_depth);
                    let rv = right.eval_val_depth(lookup, next_depth);
                    EvalVal::Bool(eval_vals_cmp(&lv, &rv).is_some_and(|o| o.is_lt()))
                }
                BinOp::Lte => {
                    let lv = left.eval_val_depth(lookup, next_depth);
                    let rv = right.eval_val_depth(lookup, next_depth);
                    EvalVal::Bool(eval_vals_cmp(&lv, &rv).is_some_and(|o| o.is_le()))
                }
                BinOp::Gt => {
                    let lv = left.eval_val_depth(lookup, next_depth);
                    let rv = right.eval_val_depth(lookup, next_depth);
                    EvalVal::Bool(eval_vals_cmp(&lv, &rv).is_some_and(|o| o.is_gt()))
                }
                BinOp::Gte => {
                    let lv = left.eval_val_depth(lookup, next_depth);
                    let rv = right.eval_val_depth(lookup, next_depth);
                    EvalVal::Bool(eval_vals_cmp(&lv, &rv).is_some_and(|o| o.is_ge()))
                }
                BinOp::Contains => {
                    let lv = left.eval_val_depth(lookup, next_depth).into_string().to_lowercase();
                    let rv = right.eval_val_depth(lookup, next_depth).into_string().to_lowercase();
                    EvalVal::Bool(lv.contains(&rv))
                }
                BinOp::Like => {
                    let lv = left.eval_val_depth(lookup, next_depth).into_string();
                    let rv = right.eval_val_depth(lookup, next_depth).into_string();
                    EvalVal::Bool(eval_sql_like_ci(&lv, &rv))
                }
                BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod => {
                    let ln = left.eval_val_depth(lookup, next_depth).as_num();
                    let rn = right.eval_val_depth(lookup, next_depth).as_num();
                    EvalVal::Num(eval_arithmetic_op(*op, ln, rn))
                }
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SortKey {
    pub field: String,
    pub descending: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinKind {
    Inner,
    Left,
}

/// Span specification for standalone `| bin` (`T2.3`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum BinSpec {
    /// Time span in milliseconds (e.g. `span=1h` -> `3_600_000`).
    TimeMs(i64),
    /// Numeric bucket width (e.g. `span=5000`).
    Numeric(f64),
}

/// Piped nPL processing stage.
#[derive(Debug, Clone)]
pub enum PipeStage {
    Where(FilterExpr),
    Rename(Vec<(String, String)>),
    Eval {
        target: String,
        expr: EvalExpr,
    },
    /// `| fields - col1, col2` — drop columns while preserving all remaining fields (`T2.3`).
    DropColumns(Vec<String>),
    /// `| fillnull value=<val> [field1, field2]` — fill null/empty cells (`T2.3`).
    FillNull {
        value: String,
        fields: Vec<String>,
    },
    /// Standalone `| bin [span=...] [field] [as alias]` (`T2.3`).
    Bin {
        field: String,
        span: BinSpec,
        alias: Option<String>,
    },
    /// `| rex [field=<col>] [mode=sed] "<pattern>"` (`T2.3`).
    Rex {
        field: String,
        pattern: String,
        /// `Some(replacement)` when `mode=sed`; `None` for capture extraction.
        sed_replacement: Option<String>,
        /// Max matches per row (`1` = first match, `0` or `>1` = bounded multi-match).
        max_match: usize,
    },
    Stats {
        aggs: Vec<AggSpec>,
        by: Vec<String>,
    },
    Timechart {
        span_ms: i64,
        aggs: Vec<AggSpec>,
        by: Vec<String>,
    },
    Eventstats {
        aggs: Vec<AggSpec>,
        by: Vec<String>,
    },
    Top {
        limit: usize,
        fields: Vec<String>,
        show_percent: bool,
    },
    Rare {
        limit: usize,
        fields: Vec<String>,
    },
    Dedup {
        fields: Vec<String>,
    },
    Prevalence {
        field: Option<String>,
        conditions: Vec<PrevalenceStageCondition>,
    },
    Sort(Vec<SortKey>),
    Head(usize),
    Table(Vec<String>),
    Join {
        kind: JoinKind,
        right_table: String,
        on_keys: Vec<(String, String)>,
    },
    AsofJoin {
        right_table: String,
        eq_key: (String, String),
        time_key: (String, String),
    },
}

/// Unoptimized parsed nPL query plan.
#[derive(Debug, Clone)]
pub struct NplPlan {
    pub search: FilterExpr,
    pub stages: Vec<PipeStage>,
}

fn validate_stage_eval_functions(stage: &PipeStage) -> Result<()> {
    match stage {
        PipeStage::Eval { expr, .. } => expr.validate_native_functions(),
        PipeStage::Stats { aggs, .. }
        | PipeStage::Timechart { aggs, .. }
        | PipeStage::Eventstats { aggs, .. } => {
            for a in aggs {
                a.func.validate_eval_functions()?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

impl NplPlan {
    /// Validate that every `PipeStage::Eval` and expression aggregation uses only native functions.
    pub fn validate_eval_functions(&self) -> Result<()> {
        for stage in &self.stages {
            validate_stage_eval_functions(stage)?;
        }
        Ok(())
    }
}

/// Compact, sorted, deduplicated set of OCSF `class_uid` values inferred as a **100% sound
/// superset** of all event classes that can match a query's `scan_filter` (`T1.3`).
///
/// - `Option<ClassUidSet>::None` means unconstrained / unknown (0% false negatives — no class pruning).
/// - `Some(empty)` (`is_empty() == true`) represents an unsatisfiable class contradiction (e.g.
///   `class_uid = 4001 AND class_uid = 1007`), pruning 100% of segments in 0 I/O.
/// - Uses zero-allocation inline storage for up to 4 class UIDs and spills to a sorted `Vec<u32>`
///   for larger multi-class unions (e.g. `http_request.*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassUidSet {
    storage: ClassUidSetStorage,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ClassUidSetStorage {
    Inline { len: u8, items: [u32; 4] },
    Heap(Vec<u32>),
}

impl ClassUidSet {
    #[inline]
    pub const fn empty() -> Self {
        Self {
            storage: ClassUidSetStorage::Inline {
                len: 0,
                items: [0; 4],
            },
        }
    }

    #[inline]
    pub const fn from_single(class_uid: u32) -> Self {
        Self {
            storage: ClassUidSetStorage::Inline {
                len: 1,
                items: [class_uid, 0, 0, 0],
            },
        }
    }

    pub fn from_slice(uids: &[u32]) -> Self {
        if uids.is_empty() {
            return Self::empty();
        }
        if uids.len() == 1 {
            return Self::from_single(uids[0]);
        }
        let mut v: Vec<u32> = uids.to_vec();
        v.sort_unstable();
        v.dedup();
        Self::from_sorted_dedup(v)
    }

    fn from_sorted_dedup(v: Vec<u32>) -> Self {
        if v.len() <= 4 {
            let mut items = [0u32; 4];
            for (i, &u) in v.iter().enumerate() {
                items[i] = u;
            }
            Self {
                storage: ClassUidSetStorage::Inline {
                    len: v.len() as u8,
                    items,
                },
            }
        } else {
            Self {
                storage: ClassUidSetStorage::Heap(v),
            }
        }
    }

    #[inline]
    pub fn as_slice(&self) -> &[u32] {
        match &self.storage {
            ClassUidSetStorage::Inline { len, items } => &items[..(*len as usize)],
            ClassUidSetStorage::Heap(v) => v.as_slice(),
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.as_slice().len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn single(&self) -> Option<u32> {
        let s = self.as_slice();
        if s.len() == 1 { Some(s[0]) } else { None }
    }

    #[inline]
    pub fn matches(&self, class_uid: u32) -> bool {
        let s = self.as_slice();
        if s.len() <= 8 {
            s.contains(&class_uid)
        } else {
            s.binary_search(&class_uid).is_ok()
        }
    }

    /// Return a new set with `excluded` removed (used to enforce `dataset="logs"` isolation from
    /// materialized deviation segments `class_uid = 2099` even when explicitly named in the query).
    pub fn without(&self, excluded: u32) -> Self {
        let s = self.as_slice();
        if !self.matches(excluded) {
            return self.clone();
        }
        let filtered: Vec<u32> = s.iter().copied().filter(|&u| u != excluded).collect();
        Self::from_sorted_dedup(filtered)
    }

    pub fn intersect(&self, other: &Self) -> Self {
        let a = self.as_slice();
        let b = other.as_slice();
        let mut out = Vec::with_capacity(a.len().min(b.len()));
        let (mut i, mut j) = (0usize, 0usize);
        while i < a.len() && j < b.len() {
            match a[i].cmp(&b[j]) {
                std::cmp::Ordering::Less => i += 1,
                std::cmp::Ordering::Greater => j += 1,
                std::cmp::Ordering::Equal => {
                    out.push(a[i]);
                    i += 1;
                    j += 1;
                }
            }
        }
        Self::from_sorted_dedup(out)
    }

    pub fn union(&self, other: &Self) -> Self {
        let a = self.as_slice();
        let b = other.as_slice();
        let mut out = Vec::with_capacity(a.len() + b.len());
        let (mut i, mut j) = (0usize, 0usize);
        while i < a.len() && j < b.len() {
            match a[i].cmp(&b[j]) {
                std::cmp::Ordering::Less => {
                    out.push(a[i]);
                    i += 1;
                }
                std::cmp::Ordering::Greater => {
                    out.push(b[j]);
                    j += 1;
                }
                std::cmp::Ordering::Equal => {
                    out.push(a[i]);
                    i += 1;
                    j += 1;
                }
            }
        }
        out.extend_from_slice(&a[i..]);
        out.extend_from_slice(&b[j..]);
        Self::from_sorted_dedup(out)
    }

    pub fn to_vec(&self) -> Vec<u32> {
        self.as_slice().to_vec()
    }
}

/// Optimized logical + physical plan produced by `optimize_plan`.
#[derive(Debug, Clone)]
pub struct OptimizedNplPlan {
    /// Combined pushed-down scan filter (root search + pushed `where` predicates).
    pub scan_filter: FilterExpr,
    /// Remaining post-scan pipe stages after pushdown.
    pub stages: Vec<PipeStage>,
    /// Minimal set of scalar logical columns required from `OCSF-Seg v1` (backward-pruned!).
    pub required_columns: BTreeSet<String>,
    /// Logical columns explicitly needed by the LEFT scan & stages before any `Join`/`AsofJoin`
    /// (including LHS join keys). Prevents right-table columns projected post-join from being
    /// materialized as empty `""` columns on the left `_scan` table and shadowing the right table!
    pub pre_join_columns: BTreeSet<String>,
    /// True if any stage is a `Join` or `AsofJoin`.
    pub has_join: bool,
    /// Nested array paths required by `ArrayElemMatch` or `arr[].sub` predicates.
    pub required_arrays: BTreeSet<String>,
    /// True if a `Keyword` search requires checking all text columns.
    pub scan_all_text: bool,
    /// True if no projection (`table`/`stats`/`timechart`) narrows the output columns.
    pub select_all_fields: bool,
    /// Optional literal `class_uid = N` equality hint extracted from `scan_filter` for callers.
    pub class_uid_hint: Option<u32>,
    /// Sound superset of OCSF `class_uid` values extracted strictly from explicit `class_uid` /
    /// `_class_uid` predicates for 0-I/O segment pruning (`T1.3`, P1-02).
    ///
    /// Never derived from field-to-class or `activity_name`-to-class heuristics (P1-02): direct
    /// OCSF ingest and custom parsers can legally retain fields like `http_request.user_agent` or
    /// `activity_name="dns_query"` on other classes (e.g. `4001`), so non-explicit predicates must
    /// rely on each segment's authoritative field/value metadata instead of hard class pruning.
    pub class_uid_set: Option<ClassUidSet>,
    /// Optional lowercased source_type / `metadata.log_source` allowlist hint extracted from
    /// `scan_filter` (`=`, `IN`, or `OR`-of-equalities) for 0-byte segment & stripe pruning.
    pub source_type_hint: Option<Vec<String>>,
    /// Optional event-time range hint `(min_ms, max_ms)` extracted from `scan_filter`.
    pub time_range_hint: (Option<i64>, Option<i64>),
    /// Early row-limit hint when Gear-1 can stop scanning after `head N`.
    pub early_limit: Option<usize>,
    /// Automatically selected execution gear.
    pub gear: ExecutionGear,
    /// Number of `where` predicates successfully pushed down into `scan_filter`.
    pub pushed_down_predicates: usize,
    /// Optional reference timestamp (UTC epoch milliseconds) used in place of wall-clock
    /// `now()` when evaluating `| prevalence *_first_seen` conditions (NAN-6428).
    ///
    /// Defaults to `None` (wall-clock now) so live search and scheduled detections are
    /// unaffected; historical stepped backtests anchor each window to `window.end`.
    pub prevalence_reference_ms: Option<i64>,
}

impl OptimizedNplPlan {
    /// Set [`Self::prevalence_reference_ms`] fluently (e.g., for stepped backtest windows).
    pub fn with_prevalence_reference_ms(mut self, reference_ms: Option<i64>) -> Self {
        self.prevalence_reference_ms = reference_ms;
        self
    }

    /// Validate that every `PipeStage::Eval` and expression aggregation uses only native functions.
    pub fn validate_eval_functions(&self) -> Result<()> {
        for stage in &self.stages {
            validate_stage_eval_functions(stage)?;
        }
        Ok(())
    }
}

/// Longest nPL query accepted, in bytes (R2 F1/F5: bounds parse and optimizer cost).
pub const MAX_NPL_QUERY_BYTES: usize = 256 * 1024;
/// Most pipe stages accepted in one query (R2 F3: deep stage stacks overflowed the stack in
/// Gear-2 SQL generation at about 100 stages).
pub const MAX_NPL_PIPE_STAGES: usize = 64;
/// Most operators accepted in one `eval` / function-style `where` expression (R2 F1: flat chains
/// build a left-deep tree whose recursive passes overflowed the stack at about 100 terms).
pub const MAX_EVAL_OPERATORS: usize = 64;
/// Most comma-separated assignments in one `eval` stage (f019). Each assignment becomes its own
/// pipeline stage, so `eval a=1, b=2, ...` with thousands of assignments slipped past
/// [`MAX_NPL_PIPE_STAGES`].
pub const MAX_EVAL_ASSIGNMENTS_PER_STAGE: usize = 64;
/// Most pipeline stages one query may expand into after multi-assignment `eval`, `risk` and
/// helper stages from field comparisons are split out (f019). Each expanded stage is a nested
/// SQL layer in Gear-2, so this is the real bound the [`MAX_NPL_PIPE_STAGES`] cap was meant to give.
pub const MAX_NPL_EXPANDED_STAGES: usize = 2 * MAX_NPL_PIPE_STAGES;

/// Parse an nPL query string into a raw `NplPlan`.
pub fn parse_npl(input: &str) -> Result<NplPlan> {
    if input.len() > MAX_NPL_QUERY_BYTES {
        bail!(
            "query is {} bytes; the maximum is {MAX_NPL_QUERY_BYTES} bytes",
            input.len()
        );
    }
    let segments = split_pipes(input)?;
    if segments.len() > MAX_NPL_PIPE_STAGES + 1 {
        bail!(
            "query has {} pipe stages; the maximum is {MAX_NPL_PIPE_STAGES}",
            segments.len() - 1
        );
    }
    if segments.is_empty() {
        return Ok(NplPlan {
            search: FilterExpr::True,
            stages: Vec::new(),
        });
    }

    let mut where_fallback_idx = 0usize;
    let mut stages = Vec::with_capacity(segments.len().saturating_sub(1));
    let first = segments[0].trim();
    let search = if first.is_empty() || first == "*" {
        FilterExpr::True
    } else {
        let (expr, field_cmps) = parse_filter_expr_with_field_cmps(first, &mut where_fallback_idx)?;
        if field_cmps.is_empty() {
            expr
        } else {
            // R3-a4-6: the scan cannot read a helper column, so the conjuncts that use one run
            // as a `where` after the comparisons; every other conjunct (keywords included)
            // stays in the scan.
            let helpers: BTreeSet<String> = field_cmps
                .iter()
                .filter_map(|st| match st {
                    PipeStage::Eval { target, .. } => Some(target.clone()),
                    _ => None,
                })
                .collect();
            let mut conjuncts = Vec::new();
            flatten_and(expr, &mut conjuncts);
            let (post, scan): (Vec<FilterExpr>, Vec<FilterExpr>) = conjuncts.into_iter().partition(|c| {
                let mut fields = BTreeSet::new();
                collect_all_filter_fields(c, &mut fields);
                fields.iter().any(|f| helpers.contains(f))
            });
            stages.extend(field_cmps);
            stages.push(PipeStage::Where(combine_and(post)));
            check_expanded_stage_count(stages.len())?;
            combine_and(scan)
        }
    };

    let mut has_prior_risk = false;
    for seg in &segments[1..] {
        let trimmed = seg.trim();
        if trimmed.is_empty() {
            continue;
        }
        stages.extend(parse_stages_with_ctx(
            trimmed,
            &mut has_prior_risk,
            &mut where_fallback_idx,
        )?);
        // f019: checked per segment so a huge expansion fails before the next one is parsed.
        check_expanded_stage_count(stages.len())?;
    }

    let mut search = search;
    normalize_nested_array_paths(&mut search);
    for st in &mut stages {
        if let PipeStage::Where(expr) = st {
            normalize_nested_array_paths(expr);
        }
    }
    Ok(NplPlan { search, stages })
}

/// The fields that the `| risk` stages of `query` write, read by the splitter and the stage parser
/// that run them. Other stages are not looked at, so this also answers for a query with stages
/// that nano handles elsewhere (`| sequence`). `None` when the text cannot be read.
pub fn risk_stage_fields(query: &str) -> Option<Vec<String>> {
    let mut fields = Vec::new();
    let mut has_prior_risk = false;
    for segment in split_pipes(query).ok()?.iter().skip(1) {
        let (cmd, rest) = split_first_word(segment.trim());
        if !cmd.eq_ignore_ascii_case("risk") {
            continue;
        }
        for stage in parse_risk_stages(rest, has_prior_risk).ok()? {
            if let PipeStage::Eval { target, .. } = stage {
                fields.push(target);
            }
        }
        has_prior_risk = true;
    }
    Some(fields)
}

/// f019: bound the expanded pipeline, not just the `|`-separated segments.
fn check_expanded_stage_count(n: usize) -> Result<()> {
    if n > MAX_NPL_EXPANDED_STAGES {
        bail!(
            "query expands to {n} pipeline stages (eval assignments count one each); \
             the maximum is {MAX_NPL_EXPANDED_STAGES}"
        );
    }
    Ok(())
}

/// R2 parity C4: `attacks[].tactics[].name` split only at the first `[]`, so the element
/// predicate looked up `tactics[].name` inside each attack and matched nothing on every gear.
/// A path with more than one `[]` means "any element at every level", which is exactly what the
/// dotted form `attacks.tactics.name` already does on all three paths, so rewrite to it.
fn normalize_nested_array_field(field: &mut String) {
    if field.matches("[]").count() > 1 {
        *field = field.replace("[]", "");
    }
}

fn normalize_nested_array_paths(expr: &mut FilterExpr) {
    match expr {
        FilterExpr::Compare { field, .. } | FilterExpr::InSet { field, .. } => {
            normalize_nested_array_field(field)
        }
        FilterExpr::And(cs) | FilterExpr::Or(cs) => {
            for c in cs {
                normalize_nested_array_paths(c);
            }
        }
        FilterExpr::Not(inner) => normalize_nested_array_paths(inner),
        FilterExpr::ArrayElemMatch { .. } | FilterExpr::Keyword(_) | FilterExpr::True => {}
    }
}

/// Parse and optimize an nPL query string in one step.
pub fn parse_and_optimize(input: &str) -> Result<OptimizedNplPlan> {
    let plan = parse_npl(input)?;
    // Round 3 #8 (R2 C10): legacy field names (`src_ip`, `user`, `command_line`, ...) resolve
    // to OCSF paths in every gear, the same way Tier-0 already resolved them.
    Ok(optimize_plan(crate::detection::resolve_legacy_field_aliases(plan)))
}

/// Run predicate pushdown, backward column pruning, and automatic Gear-1/Gear-2 dispatch.
/// Build the exact RFC-1918 + loopback CIDR union matching [`is_rfc1918_ip`] (`CP-6`).
fn rfc1918_cidr_filter(field: &str) -> FilterExpr {
    FilterExpr::Or(vec![
        FilterExpr::Compare {
            field: field.to_string(),
            op: CmpOp::Eq,
            value: "10.0.0.0/8".to_string(),
        },
        FilterExpr::Compare {
            field: field.to_string(),
            op: CmpOp::Eq,
            value: "172.16.0.0/12".to_string(),
        },
        FilterExpr::Compare {
            field: field.to_string(),
            op: CmpOp::Eq,
            value: "192.168.0.0/16".to_string(),
        },
        FilterExpr::Compare {
            field: field.to_string(),
            op: CmpOp::Eq,
            value: "127.0.0.0/8".to_string(),
        },
        FilterExpr::Compare {
            field: field.to_string(),
            op: CmpOp::Eq,
            value: "::1/128".to_string(),
        },
        FilterExpr::Compare {
            field: field.to_string(),
            op: CmpOp::Eq,
            value: "fc00::/7".to_string(),
        },
        FilterExpr::Compare {
            field: field.to_string(),
            op: CmpOp::Eq,
            value: "fe80::/10".to_string(),
        },
    ])
}

/// Build the exact public IP predicate (`(field = "0.0.0.0/0" OR field = "::/0")` AND NOT
/// non-public IPv4/IPv6 CIDRs `10/8`, `172.16/12`, `192.168/16`, `127/8`, `169.254/16`, `0/8`,
/// `::1/128`, `::/128`, `fc00::/7`, `fe80::/10`, `ff00::/8`) for positive `is_public_ip(ip_col) = true`.
fn public_ip_cidr_filter(field: &str) -> FilterExpr {
    FilterExpr::And(vec![
        FilterExpr::Or(vec![
            FilterExpr::Compare {
                field: field.to_string(),
                op: CmpOp::Eq,
                value: "0.0.0.0/0".to_string(),
            },
            FilterExpr::Compare {
                field: field.to_string(),
                op: CmpOp::Eq,
                value: "::/0".to_string(),
            },
        ]),
        FilterExpr::Not(Box::new(FilterExpr::Or(vec![
            FilterExpr::Compare {
                field: field.to_string(),
                op: CmpOp::Eq,
                value: "10.0.0.0/8".to_string(),
            },
            FilterExpr::Compare {
                field: field.to_string(),
                op: CmpOp::Eq,
                value: "172.16.0.0/12".to_string(),
            },
            FilterExpr::Compare {
                field: field.to_string(),
                op: CmpOp::Eq,
                value: "192.168.0.0/16".to_string(),
            },
            FilterExpr::Compare {
                field: field.to_string(),
                op: CmpOp::Eq,
                value: "127.0.0.0/8".to_string(),
            },
            FilterExpr::Compare {
                field: field.to_string(),
                op: CmpOp::Eq,
                value: "169.254.0.0/16".to_string(),
            },
            FilterExpr::Compare {
                field: field.to_string(),
                op: CmpOp::Eq,
                value: "0.0.0.0/8".to_string(),
            },
            FilterExpr::Compare {
                field: field.to_string(),
                op: CmpOp::Eq,
                value: "::1/128".to_string(),
            },
            FilterExpr::Compare {
                field: field.to_string(),
                op: CmpOp::Eq,
                value: "::/128".to_string(),
            },
            FilterExpr::Compare {
                field: field.to_string(),
                op: CmpOp::Eq,
                value: "fc00::/7".to_string(),
            },
            FilterExpr::Compare {
                field: field.to_string(),
                op: CmpOp::Eq,
                value: "fe80::/10".to_string(),
            },
            FilterExpr::Compare {
                field: field.to_string(),
                op: CmpOp::Eq,
                value: "ff00::/8".to_string(),
            },
            FilterExpr::Compare {
                field: field.to_string(),
                op: CmpOp::Eq,
                value: "2001:db8::/32".to_string(),
            },
        ]))),
    ])
}

/// Pattern recognized by Pass 0.5 for folding `is_private_ip` / `is_public_ip` / `cidr_match` /
/// `len` evals directly into native Gear-1 scan filters (`CP-6` + `T1.6`).
enum FoldableEvalBinding {
    /// `eval target = is_private_ip(ip_col)` -> boolean (`true`/`false`).
    IsPrivateBool { ip_col: String },
    /// `eval target = if(is_private_ip(ip_col), "private_label", "public_label")`.
    IsPrivateIfLabels {
        ip_col: String,
        true_lower: String,
        false_lower: String,
    },
    /// `eval target = is_public_ip(ip_col)` -> boolean (`true`/`false`).
    IsPublicBool { ip_col: String },
    /// `eval target = if(is_public_ip(ip_col), "pub_label", "priv_label")`.
    IsPublicIfLabels {
        ip_col: String,
        true_lower: String,
        false_lower: String,
    },
    /// `eval target = cidr_match(ip_col, "cidr1", ...)` -> boolean (`true`/`false`).
    CidrMatchBool { ip_col: String, cidrs: Vec<String> },
    /// `eval target = if(cidr_match(ip_col, ...), "a", "b")`.
    CidrMatchIfLabels {
        ip_col: String,
        cidrs: Vec<String>,
        true_lower: String,
        false_lower: String,
    },
    /// `eval target = len(col)` / `length(col)` -> integer character length.
    StrLen { col: String },
}

impl FoldableEvalBinding {
    fn source_col(&self) -> &str {
        match self {
            Self::IsPrivateBool { ip_col }
            | Self::IsPrivateIfLabels { ip_col, .. }
            | Self::IsPublicBool { ip_col }
            | Self::IsPublicIfLabels { ip_col, .. }
            | Self::CidrMatchBool { ip_col, .. }
            | Self::CidrMatchIfLabels { ip_col, .. } => ip_col.as_str(),
            Self::StrLen { col } => col.as_str(),
        }
    }

    fn is_public_ip_binding(&self) -> bool {
        matches!(self, Self::IsPublicBool { .. } | Self::IsPublicIfLabels { .. })
    }
}

/// If `expr` is `is_private_ip(col)` / `is_rfc1918(col)` / `isprivateip(col)` where `col` is an
/// IP-typed field (`is_ip_field(col)`), return `Some(col)`.
fn extract_is_private_ip_field(expr: &EvalExpr) -> Option<&str> {
    let EvalExpr::FuncCall { name, args } = expr else {
        return None;
    };
    if args.len() != 1 {
        return None;
    }
    let lc = name.to_ascii_lowercase();
    if !matches!(lc.as_str(), "is_private_ip" | "isprivateip" | "is_rfc1918") {
        return None;
    }
    match &args[0] {
        EvalExpr::Field(col) if is_ip_field(col) => Some(col.as_str()),
        _ => None,
    }
}

/// If `expr` is `is_public_ip(col)` / `ispublicip(col)` where `col` is an IP-typed field, return `Some(col)`.
fn extract_is_public_ip_field(expr: &EvalExpr) -> Option<&str> {
    let EvalExpr::FuncCall { name, args } = expr else {
        return None;
    };
    if args.len() != 1 {
        return None;
    }
    let lc = name.to_ascii_lowercase();
    if !matches!(lc.as_str(), "is_public_ip" | "ispublicip") {
        return None;
    }
    match &args[0] {
        EvalExpr::Field(col) if is_ip_field(col) => Some(col.as_str()),
        _ => None,
    }
}

/// If `expr` is `cidr_match(ip_col, "cidr1", ...)` or `cidrmatch("cidr", ip_col)` where `ip_col`
/// is an IP-typed field and every CIDR parses as valid IPv4/IPv6 CIDR, return `(ip_col, cidrs)`.
fn extract_cidr_match_call(expr: &EvalExpr) -> Option<(String, Vec<String>)> {
    let EvalExpr::FuncCall { name, args } = expr else {
        return None;
    };
    if args.len() < 2 {
        return None;
    }
    let lc = name.to_ascii_lowercase();
    if !matches!(lc.as_str(), "cidrmatch" | "cidr_match") {
        return None;
    }
    match (&args[0], &args[1]) {
        (EvalExpr::StrLit(cidr), EvalExpr::Field(col))
            if args.len() == 2 && is_ip_field(col) && parse_ip_cidr(cidr).is_some() =>
        {
            Some((col.clone(), vec![cidr.trim().to_string()]))
        }
        (EvalExpr::Field(col), _) if is_ip_field(col) => {
            let mut cidrs = Vec::with_capacity(args.len() - 1);
            for a in &args[1..] {
                let EvalExpr::StrLit(c) = a else {
                    return None;
                };
                if parse_ip_cidr(c).is_none() {
                    return None;
                }
                cidrs.push(c.trim().to_string());
            }
            if cidrs.is_empty() {
                None
            } else {
                Some((col.clone(), cidrs))
            }
        }
        _ => None,
    }
}

/// If `expr` is `len(col)` / `length(col)`, return `Some(col)`.
fn extract_str_len_field(expr: &EvalExpr) -> Option<&str> {
    let EvalExpr::FuncCall { name, args } = expr else {
        return None;
    };
    if args.len() != 1 {
        return None;
    }
    let lc = name.to_ascii_lowercase();
    if !matches!(lc.as_str(), "len" | "length") {
        return None;
    }
    match &args[0] {
        EvalExpr::Field(col) => Some(col.as_str()),
        _ => None,
    }
}

/// Extract a foldable `Eval` binding (`is_private_ip`, `is_public_ip`, `cidr_match`, `if(...)`, or `len`).
fn extract_foldable_eval_binding(expr: &EvalExpr) -> Option<FoldableEvalBinding> {
    if let Some(col) = extract_is_private_ip_field(expr) {
        return Some(FoldableEvalBinding::IsPrivateBool {
            ip_col: col.to_string(),
        });
    }
    if let Some(col) = extract_is_public_ip_field(expr) {
        return Some(FoldableEvalBinding::IsPublicBool {
            ip_col: col.to_string(),
        });
    }
    if let Some((ip_col, cidrs)) = extract_cidr_match_call(expr) {
        return Some(FoldableEvalBinding::CidrMatchBool { ip_col, cidrs });
    }
    if let Some(col) = extract_str_len_field(expr) {
        return Some(FoldableEvalBinding::StrLen {
            col: col.to_string(),
        });
    }
    let EvalExpr::FuncCall { name, args } = expr else {
        return None;
    };
    if !name.eq_ignore_ascii_case("if") || args.len() != 3 {
        return None;
    }
    let (EvalExpr::StrLit(t_lit), EvalExpr::StrLit(f_lit)) = (&args[1], &args[2]) else {
        return None;
    };
    let true_lower = t_lit.to_ascii_lowercase();
    let false_lower = f_lit.to_ascii_lowercase();
    if true_lower == false_lower {
        return None;
    }
    if let Some(col) = extract_is_private_ip_field(&args[0]) {
        return Some(FoldableEvalBinding::IsPrivateIfLabels {
            ip_col: col.to_string(),
            true_lower,
            false_lower,
        });
    }
    if let Some(col) = extract_is_public_ip_field(&args[0]) {
        return Some(FoldableEvalBinding::IsPublicIfLabels {
            ip_col: col.to_string(),
            true_lower,
            false_lower,
        });
    }
    if let Some((ip_col, cidrs)) = extract_cidr_match_call(&args[0]) {
        return Some(FoldableEvalBinding::CidrMatchIfLabels {
            ip_col,
            cidrs,
            true_lower,
            false_lower,
        });
    }
    None
}

/// Convert a numeric comparison `len(field) <op> n` into a sound `FilterExpr`.
pub fn compile_len_cmp_filter(field: &str, op: &CmpOp, n: f64) -> Option<FilterExpr> {
    if !n.is_finite() {
        return None;
    }
    match op {
        CmpOp::Gte => {
            if n <= 0.0 {
                Some(FilterExpr::True)
            } else {
                let min = n.ceil() as usize;
                byte_len_range_to_filter(field, min, None)
            }
        }
        CmpOp::Gt => {
            if n < 0.0 {
                Some(FilterExpr::True)
            } else {
                let min = (n.floor() as usize).saturating_add(1);
                byte_len_range_to_filter(field, min, None)
            }
        }
        CmpOp::Lte => {
            if n < 0.0 {
                Some(FilterExpr::Not(Box::new(FilterExpr::True)))
            } else {
                let max = n.floor() as usize;
                byte_len_range_to_filter(field, 0, Some(max))
            }
        }
        CmpOp::Lt => {
            if n <= 0.0 {
                Some(FilterExpr::Not(Box::new(FilterExpr::True)))
            } else {
                let max = (n.ceil() as usize).saturating_sub(1);
                byte_len_range_to_filter(field, 0, Some(max))
            }
        }
        CmpOp::Eq => {
            if n < 0.0 || n.fract() != 0.0 {
                Some(FilterExpr::Not(Box::new(FilterExpr::True)))
            } else {
                let k = n as usize;
                byte_len_range_to_filter(field, k, Some(k))
            }
        }
        CmpOp::Neq => {
            if n < 0.0 || n.fract() != 0.0 {
                Some(FilterExpr::True)
            } else {
                let k = n as usize;
                if k == 0 {
                    Some(FilterExpr::Compare {
                        field: field.to_string(),
                        op: CmpOp::Neq,
                        value: String::new(),
                    })
                } else {
                    byte_len_range_to_filter(field, k, Some(k))
                        .map(|eq_f| FilterExpr::Not(Box::new(eq_f)))
                }
            }
        }
        _ => None,
    }
}

/// Rewrite a predicate on a synthesized `is_private_ip` / `is_public_ip` / `cidr_match` / `len`
/// target column into the mathematically equivalent native scan filter (`CP-6` + `T1.6`).
fn rewrite_foldable_eval_where_conjunct(
    conj: &FilterExpr,
    target: &str,
    binding: &FoldableEvalBinding,
) -> Option<FilterExpr> {
    let FilterExpr::Compare { field, op, value } = conj else {
        return None;
    };
    if field != target {
        return None;
    }
    if let FoldableEvalBinding::StrLen { col } = binding {
        let n = value.trim().parse::<f64>().ok()?;
        return compile_len_cmp_filter(col, op, n);
    }
    let want_true = match binding {
        FoldableEvalBinding::IsPrivateBool { .. }
        | FoldableEvalBinding::IsPublicBool { .. }
        | FoldableEvalBinding::CidrMatchBool { .. } => {
            let v = value.to_ascii_lowercase();
            match (op, v.as_str()) {
                (CmpOp::Eq, "true" | "1") | (CmpOp::Neq, "false" | "0") => true,
                (CmpOp::Eq, "false" | "0") | (CmpOp::Neq, "true" | "1") => false,
                _ => return None,
            }
        }
        FoldableEvalBinding::IsPrivateIfLabels {
            true_lower,
            false_lower,
            ..
        }
        | FoldableEvalBinding::IsPublicIfLabels {
            true_lower,
            false_lower,
            ..
        }
        | FoldableEvalBinding::CidrMatchIfLabels {
            true_lower,
            false_lower,
            ..
        } => {
            let v = value.to_ascii_lowercase();
            if v == *true_lower {
                match op {
                    CmpOp::Eq => true,
                    CmpOp::Neq => false,
                    _ => return None,
                }
            } else if v == *false_lower {
                match op {
                    CmpOp::Eq => false,
                    CmpOp::Neq => true,
                    _ => return None,
                }
            } else {
                return None;
            }
        }
        FoldableEvalBinding::StrLen { .. } => unreachable!(),
    };
    let positive = match binding {
        FoldableEvalBinding::IsPrivateBool { ip_col }
        | FoldableEvalBinding::IsPrivateIfLabels { ip_col, .. } => rfc1918_cidr_filter(ip_col),
        FoldableEvalBinding::IsPublicBool { ip_col }
        | FoldableEvalBinding::IsPublicIfLabels { ip_col, .. } => {
            // Fable P2: Only rewrite the positive form (`is_public_ip(...) = true`); NEVER
            // rewrite `= false` into IPv4-only CIDR checks (which would drop IPv6 & malformed IPs!).
            if !want_true {
                return None;
            }
            public_ip_cidr_filter(ip_col)
        }
        FoldableEvalBinding::CidrMatchBool { ip_col, cidrs }
        | FoldableEvalBinding::CidrMatchIfLabels { ip_col, cidrs, .. } => {
            let branches: Vec<FilterExpr> = cidrs
                .iter()
                .map(|c| FilterExpr::Compare {
                    field: ip_col.clone(),
                    op: CmpOp::Eq,
                    value: c.clone(),
                })
                .collect();
            if branches.len() == 1 {
                branches.into_iter().next().unwrap()
            } else {
                FilterExpr::Or(branches)
            }
        }
        FoldableEvalBinding::StrLen { .. } => unreachable!(),
    };
    Some(if want_true {
        positive
    } else {
        FilterExpr::Not(Box::new(positive))
    })
}

/// True when `expr` is pure and deterministic (no wall-clock `now()`, random, etc.) so it can
/// safely commute past `Stats` / `Timechart` when all referenced inputs are already group-by keys.
fn eval_expr_is_pure_deterministic(expr: &EvalExpr) -> bool {
    match expr {
        EvalExpr::Field(_) | EvalExpr::StrLit(_) | EvalExpr::NumLit(_) | EvalExpr::BoolLit(_) => {
            true
        }
        EvalExpr::Unary { expr, .. } => eval_expr_is_pure_deterministic(expr),
        EvalExpr::Binary { left, right, .. } => {
            eval_expr_is_pure_deterministic(left) && eval_expr_is_pure_deterministic(right)
        }
        EvalExpr::FuncCall { name, args } => {
            let lc = name.to_ascii_lowercase();
            if matches!(lc.as_str(), "now" | "random" | "rand" | "uuid") {
                return false;
            }
            args.iter().all(eval_expr_is_pure_deterministic)
        }
    }
}

/// Backward liveness check for dead `PipeStage::Eval` elimination (`CP-6`).
///
/// Only hard aggregating barriers (`Stats`, `Timechart`, `Top`, `Rare`) clear liveness and set
/// `select_all = false`; `PipeStage::Table` is deliberately NOT treated as killing earlier `Eval`
/// stages because Tier-0 real-time detection rules (`detection.rs`) ignore `PipeStage::Table` while
/// still reading `eval` / `| risk` overlay fields (`risk_entity`, `risk_entity_field`, etc.)!
fn is_eval_dead_before_hard_agg(target: &str, downstream: &[PipeStage]) -> bool {
    let mut needed: BTreeSet<String> = BTreeSet::new();
    let mut arrays: BTreeSet<String> = BTreeSet::new();
    let mut select_all = true;

    for stage in downstream.iter().rev() {
        match stage {
            PipeStage::Stats { aggs, by } => {
                needed.clear();
                for g in by {
                    needed.insert(g.clone());
                }
                for a in aggs {
                    a.collect_required_fields(&mut needed, &mut arrays);
                }
                select_all = false;
            }
            PipeStage::Timechart { aggs, by, .. } => {
                needed.clear();
                needed.insert("event_time_ms".to_string());
                for g in by {
                    needed.insert(g.clone());
                }
                for a in aggs {
                    a.collect_required_fields(&mut needed, &mut arrays);
                }
                select_all = false;
            }
            PipeStage::Top { fields, .. } | PipeStage::Rare { fields, .. } => {
                needed.clear();
                for f in fields {
                    needed.insert(f.clone());
                }
                select_all = false;
            }
            PipeStage::Table(_) => {}
            PipeStage::Dedup { fields } => {
                for f in fields {
                    needed.insert(f.clone());
                }
                needed.insert("event_time_ms".to_string());
                needed.insert("_id".to_string());
            }
            PipeStage::Prevalence { field, conditions } => {
                for &out_col in PREVALENCE_OUTPUT_COLS {
                    needed.remove(out_col);
                }
                add_prevalence_required_columns(
                    field.as_deref(),
                    conditions,
                    &mut needed,
                    &mut arrays,
                );
            }
            PipeStage::Eventstats { aggs, by } => {
                for a in aggs {
                    needed.remove(&a.alias);
                    a.collect_required_fields(&mut needed, &mut arrays);
                }
                for g in by {
                    needed.insert(g.clone());
                }
            }
            PipeStage::Eval { target: t2, expr } => {
                let target_used = select_all || needed.remove(t2);
                if target_used {
                    expr.referenced_fields(&mut needed);
                }
            }
            PipeStage::DropColumns(cols) => {
                for c in cols {
                    needed.remove(c);
                }
            }
            PipeStage::FillNull { fields, .. } => {
                for f in fields {
                    needed.insert(f.clone());
                }
            }
            PipeStage::Bin { field, alias, .. } => {
                let out_col = alias.as_deref().unwrap_or(field.as_str());
                let used = select_all || needed.contains(out_col) || needed.contains("time_bucket");
                if let Some(a) = alias {
                    if a != field {
                        needed.remove(a);
                    }
                }
                if used {
                    needed.insert(field.clone());
                }
            }
            PipeStage::Rex {
                field,
                pattern,
                sed_replacement,
                ..
            } => {
                if sed_replacement.is_some() {
                    if select_all || needed.contains(field) {
                        needed.insert(field.clone());
                    }
                } else {
                    let cap_names = extract_rex_capture_names(pattern);
                    let mut used = select_all;
                    if cap_names.is_empty() {
                        used |= needed.remove("rex_matches");
                    } else {
                        for name in &cap_names {
                            used |= needed.remove(name);
                        }
                    }
                    if used {
                        needed.insert(field.clone());
                    }
                }
            }
            PipeStage::Rename(pairs) => {
                for (old_name, new_name) in pairs {
                    if needed.remove(new_name) {
                        needed.insert(old_name.clone());
                    }
                }
            }
            PipeStage::Where(expr) => {
                collect_scalar_and_array_fields(expr, &mut needed, &mut arrays);
            }
            PipeStage::Sort(keys) => {
                for k in keys {
                    needed.insert(k.field.clone());
                }
            }
            PipeStage::Join { on_keys, .. } => {
                for (lhs, _) in on_keys {
                    needed.insert(lhs.clone());
                }
            }
            PipeStage::AsofJoin {
                eq_key, time_key, ..
            } => {
                needed.insert(eq_key.0.clone());
                needed.insert(time_key.0.clone());
            }
            PipeStage::Head(_) => {}
        }
    }

    !select_all && !needed.contains(target)
}

pub fn optimize_plan(plan: NplPlan) -> OptimizedNplPlan {
    let mut scan_conjuncts = Vec::new();
    flatten_and(plan.search, &mut scan_conjuncts);

    let mut stages = plan.stages;
    let mut pushed_down_predicates = 0usize;

    // Pass 0.5 (`CP-6` + `T1.6`): Fold `eval x = is_private_ip(ip)` / `is_public_ip(ip)` /
    // `cidr_match(ip, ...)` / `if(..., "a", "b")` / `len(col)` followed by `where x ...`
    // directly into native CIDR / `ByteLenRange` predicates on the source column so Pass 1 pushes
    // them into `scan_filter` (2ns `PreparedIpv4Op::Rfc1918Mask` / `CiOp::ByteLenRange`!) and
    // dead-eval elimination / Pass 1.25 unlock Gear-1 Pure Rust (`Q68, Q84, Q85, Q87, Q88, Q89`)!
    for i in 0..stages.len() {
        let (target, binding) = match &stages[i] {
            PipeStage::Eval { target, expr } => {
                let Some(binding) = extract_foldable_eval_binding(expr) else {
                    continue;
                };
                if target == binding.source_col() {
                    continue;
                }
                (target.clone(), binding)
            }
            _ => continue,
        };
        let src_col = binding.source_col().to_string();
        for st in &mut stages[i + 1..] {
            match st {
                PipeStage::Where(expr) => {
                    let mut conjuncts = Vec::new();
                    flatten_and(expr.clone(), &mut conjuncts);
                    let mut changed = false;
                    for c in &mut conjuncts {
                        if let Some(rewritten) =
                            rewrite_foldable_eval_where_conjunct(c, &target, &binding)
                        {
                            *c = rewritten;
                            changed = true;
                        }
                    }
                    if changed {
                        *expr = combine_and(conjuncts);
                    }
                }
                PipeStage::Eval { target: t2, .. } if t2 == &target || t2 == &src_col => break,
                PipeStage::Eval { .. } => {}
                PipeStage::Rename(pairs)
                    if pairs.iter().any(|(o, n)| {
                        o == &target || n == &target || o == &src_col || n == &src_col
                    }) =>
                {
                    break;
                }
                PipeStage::Rename(_) => {}
                _ => break,
            }
        }
    }

    // Pass 1: Predicate pushdown across `where`, `rename`, `sort`, and group-by keys of `stats`/`timechart`.
    let mut idx = 0;
    while idx < stages.len() {
        if let PipeStage::Where(expr) = &stages[idx] {
            let mut conjuncts = Vec::new();
            flatten_and(expr.clone(), &mut conjuncts);

            let mut kept = Vec::new();
            for conj in conjuncts {
                if let Some(rewritten) = try_push_before_prefix(&conj, &stages[..idx]) {
                    scan_conjuncts.push(rewritten);
                    pushed_down_predicates += 1;
                } else {
                    kept.push(conj);
                }
            }

            if kept.is_empty() {
                stages.remove(idx);
                continue;
            } else {
                stages[idx] = PipeStage::Where(combine_and(kept));
            }
        }
        idx += 1;
    }

    // Pass 1.2 (`CP-6` + `T1.6`): Eliminate dead pure `PipeStage::Eval` stages whose target column
    // is provably unused before a hard aggregating barrier (`Stats`/`Timechart`/`Top`/`Rare`),
    // walking backward so chained dead evals collapse cleanly while preserving all `| risk` /
    // Tier-0 `| table` overlay fields AND keeping evals with unknown functions intact so
    // `validate_eval_functions()` still rejects typos (Opus LOW #7)!
    for eval_idx in (0..stages.len()).rev() {
        let dead = if let PipeStage::Eval { target, expr } = &stages[eval_idx] {
            let valid_pure = expr.validate_native_functions().is_ok()
                || extract_foldable_eval_binding(expr)
                    .is_some_and(|b| b.is_public_ip_binding());
            valid_pure && is_eval_dead_before_hard_agg(target, &stages[eval_idx + 1..])
        } else {
            false
        };
        if dead {
            stages.remove(eval_idx);
        }
    }

    // Pass 1.25 (`T1.6`): Commute a pure deterministic `Eval { target, expr }` past an immediately
    // following `Stats` / `Timechart` when `target` is in `by` (not in `aggs` or agg aliases) and
    // EVERY field referenced by `expr` is ALSO in `by` (`Q87`: `eval qlen=len(query) | stats count
    // by src_host, query, qlen` -> `stats count by src_host, query | eval qlen=len(query)`).
    // Grouping by `(..., x, f(x))` yields the exact same groups as grouping by `(..., x)` and
    // evaluating `f(x)` once per output group!
    loop {
        let mut commuted = false;
        let mut i = 0;
        while i + 1 < stages.len() {
            let can_commute = match (&stages[i], &stages[i + 1]) {
                (
                    PipeStage::Eval { target, expr },
                    PipeStage::Stats { aggs, by } | PipeStage::Timechart { aggs, by, .. },
                ) => {
                    if expr.validate_native_functions().is_ok()
                        && eval_expr_is_pure_deterministic(expr)
                        && by.iter().any(|g| g == target)
                        && !aggs.iter().any(|a| &a.alias == target)
                    {
                        let mut refs = BTreeSet::new();
                        expr.referenced_fields(&mut refs);
                        let mut agg_req = BTreeSet::new();
                        let mut agg_arr = BTreeSet::new();
                        for a in aggs {
                            a.collect_required_fields(&mut agg_req, &mut agg_arr);
                        }
                        !refs.is_empty()
                            && !refs.contains(target)
                            && !agg_req.contains(target)
                            && refs.iter().all(|f| by.iter().any(|g| g == f))
                    } else {
                        false
                    }
                }
                _ => false,
            };
            if can_commute {
                let target_name = match &stages[i] {
                    PipeStage::Eval { target, .. } => target.clone(),
                    _ => unreachable!(),
                };
                match &mut stages[i + 1] {
                    PipeStage::Stats { by, .. } | PipeStage::Timechart { by, .. } => {
                        by.retain(|g| g != &target_name);
                    }
                    _ => unreachable!(),
                }
                stages.swap(i, i + 1);
                commuted = true;
                break;
            }
            i += 1;
        }
        if !commuted {
            break;
        }
    }

    let scan_filter = combine_and(scan_conjuncts);

    // Pass 1.5 (`T1.2`): Commute `Sort(keys)` past any immediately preceding `[Rename | Table]+`
    // run (optionally preceded by a pre-agg prefix such as `Eval`) while rewriting `SortKey`
    // aliases backward through `Rename`. Unlocks Gear-1 bounded top-K on `| table ... | sort ...`,
    // `| eval ... | table ... | sort ... | head N`, and `| rename a as b | table b, c | sort -b | head 50`
    // while keeping exact `Table` backward column pruning, `Eval` ordering, and rename semantics.
    if let Some(sort_idx) = stages
        .iter()
        .position(|s| !is_pre_agg_prefix_stage(s) && !matches!(s, PipeStage::Table(_)))
    {
        let mut commute_start = sort_idx;
        while commute_start > 0
            && matches!(
                stages[commute_start - 1],
                PipeStage::Rename(_) | PipeStage::Table(_)
            )
        {
            commute_start -= 1;
        }
        if commute_start < sort_idx {
            if let PipeStage::Sort(keys) = &stages[sort_idx] {
                if !keys.is_empty() {
                    let mut rewritten = keys.clone();
                    let mut valid = true;
                    for prefix_stage in stages[commute_start..sort_idx].iter().rev() {
                        match prefix_stage {
                            PipeStage::Table(tcols) => {
                                if !rewritten
                                    .iter()
                                    .all(|k| tcols.iter().any(|c| c == &k.field))
                                {
                                    valid = false;
                                    break;
                                }
                            }
                            PipeStage::Rename(pairs) => {
                                let mut rev_map: BTreeMap<&str, &str> = BTreeMap::new();
                                let mut created_targets: BTreeSet<&str> = BTreeSet::new();
                                for (old_name, new_name) in pairs {
                                    rev_map.insert(new_name.as_str(), old_name.as_str());
                                    created_targets.insert(new_name.as_str());
                                }
                                let mut removed_old: BTreeSet<&str> = BTreeSet::new();
                                for (old_name, new_name) in pairs {
                                    if old_name != new_name
                                        && !created_targets.contains(old_name.as_str())
                                    {
                                        removed_old.insert(old_name.as_str());
                                    }
                                }
                                if rewritten
                                    .iter()
                                    .any(|k| removed_old.contains(k.field.as_str()))
                                {
                                    valid = false;
                                    break;
                                }
                                for k in &mut rewritten {
                                    if let Some(&orig) = rev_map.get(k.field.as_str()) {
                                        k.field = orig.to_string();
                                    }
                                }
                            }
                            _ => {
                                valid = false;
                                break;
                            }
                        }
                    }
                    if valid {
                        stages.remove(sort_idx);
                        stages.insert(commute_start, PipeStage::Sort(rewritten));
                    }
                }
            }
        }
    }

    // Pass 2: Choose execution gear automatically.
    let gear = choose_gear(&stages);

    // Pass 3: Backward column pruning across all stages!
    let (mut required_columns, mut required_arrays, select_all_fields) =
        compute_required_columns_backward(&stages);

    // Add columns referenced by the pushed-down scan filter.
    let mut pre_join_columns = compute_pre_join_columns(&scan_filter, &stages);
    if let Ok(cf) = CompiledFilter::compile(&scan_filter) {
        let scan_scalars = cf.referenced_scalar_fields();
        required_columns.extend(scan_scalars.iter().cloned());
        pre_join_columns.extend(scan_scalars);
        required_arrays.extend(cf.referenced_array_paths());
    }
    let has_join = stages
        .iter()
        .any(|s| matches!(s, PipeStage::Join { .. } | PipeStage::AsofJoin { .. }));
    let scan_all_text = filter_has_keyword(&scan_filter);

    // Extract routing hints from scan_filter (`class_uid = X`, inferred `ClassUidSet`,
    // `source_type`/`metadata.log_source`, `event_time_ms >= T`).
    let class_uid_hint = extract_class_uid_hint(&scan_filter);
    let class_uid_set = extract_class_uid_set(&scan_filter);
    let source_type_hint = extract_source_type_hint(&scan_filter);
    let time_range_hint = extract_time_range_hint(&scan_filter);

    // Extract early limit ONLY when Gear-1 executes a non-blocking streaming scan (no `stats`,
    // `timechart`, `top`, `rare`, `dedup`, or `sort` before `head N`), and NEVER hoist `head N`
    // past a subsequent `Where` stage (`head 10 | where ...` must limit first, then filter!).
    let mut saw_head = false;
    let mut has_where_after_head = false;
    for s in &stages {
        match s {
            PipeStage::Head(_) => saw_head = true,
            PipeStage::Where(_) if saw_head => {
                has_where_after_head = true;
                break;
            }
            PipeStage::Prevalence { conditions, .. } if saw_head && !conditions.is_empty() => {
                has_where_after_head = true;
                break;
            }
            _ => {}
        }
    }
    let early_limit = if gear == ExecutionGear::Gear1PureRust
        && !has_where_after_head
        && stages.iter().all(|s| {
            matches!(
                s,
                PipeStage::Where(_)
                    | PipeStage::Rename(_)
                    | PipeStage::Eval { .. }
                    | PipeStage::DropColumns(_)
                    | PipeStage::FillNull { .. }
                    | PipeStage::Bin { .. }
                    | PipeStage::Rex { .. }
                    | PipeStage::Prevalence { .. }
                    | PipeStage::Head(_)
                    | PipeStage::Table(_)
            )
        }) {
        stages
            .iter()
            .filter_map(|s| match s {
                PipeStage::Head(n) => Some(*n),
                _ => None,
            })
            .min()
    } else {
        None
    };

    OptimizedNplPlan {
        scan_filter,
        stages,
        required_columns,
        pre_join_columns,
        has_join,
        required_arrays,
        scan_all_text,
        select_all_fields,
        class_uid_hint,
        class_uid_set,
        source_type_hint,
        time_range_hint,
        early_limit,
        gear,
        pushed_down_predicates,
        prevalence_reference_ms: None,
    }
}

impl OptimizedNplPlan {
    /// Return the exact left-table scan columns, excluding columns that belong exclusively to a
    /// joined right table (and were not referenced prior to the join or as an LHS join key).
    pub fn scan_columns_excluding_right(
        &self,
        right_table_cols: &std::collections::HashSet<String>,
    ) -> BTreeSet<String> {
        if !self.has_join || right_table_cols.is_empty() {
            return self.required_columns.clone();
        }
        self.required_columns
            .iter()
            .filter(|c| !right_table_cols.contains(*c) || self.pre_join_columns.contains(*c))
            .cloned()
            .collect()
    }
}

/// Collect logical scalar columns explicitly referenced by `scan_filter` and all stages UP TO AND
/// INCLUDING the LHS keys of the first `Join`/`AsofJoin`.
fn compute_pre_join_columns(scan_filter: &FilterExpr, stages: &[PipeStage]) -> BTreeSet<String> {
    let mut cols = BTreeSet::new();
    let mut arrays_ignored = BTreeSet::new();
    collect_scalar_and_array_fields(scan_filter, &mut cols, &mut arrays_ignored);

    for stage in stages {
        match stage {
            PipeStage::Where(expr) => {
                collect_scalar_and_array_fields(expr, &mut cols, &mut arrays_ignored);
            }
            PipeStage::Rename(pairs) => {
                for (old_name, _) in pairs {
                    cols.insert(old_name.clone());
                }
            }
            PipeStage::Eval { expr, .. } => {
                expr.referenced_fields(&mut cols);
            }
            PipeStage::DropColumns(_) => {}
            PipeStage::FillNull { fields, .. } => {
                for f in fields {
                    cols.insert(f.clone());
                }
            }
            PipeStage::Bin { field, .. } => {
                cols.insert(field.clone());
            }
            PipeStage::Rex { field, .. } => {
                cols.insert(field.clone());
            }
            PipeStage::Stats { aggs, by } | PipeStage::Eventstats { aggs, by } => {
                for g in by {
                    cols.insert(g.clone());
                }
                for a in aggs {
                    a.collect_required_fields(&mut cols, &mut arrays_ignored);
                }
            }
            PipeStage::Timechart { aggs, by, .. } => {
                cols.insert("event_time_ms".to_string());
                for g in by {
                    cols.insert(g.clone());
                }
                for a in aggs {
                    a.collect_required_fields(&mut cols, &mut arrays_ignored);
                }
            }
            PipeStage::Top { fields, .. }
            | PipeStage::Rare { fields, .. }
            | PipeStage::Dedup { fields } => {
                for f in fields {
                    cols.insert(f.clone());
                }
            }
            PipeStage::Prevalence { field, conditions } => {
                add_prevalence_required_columns(
                    field.as_deref(),
                    conditions,
                    &mut cols,
                    &mut arrays_ignored,
                );
            }
            PipeStage::Sort(keys) => {
                for k in keys {
                    cols.insert(k.field.clone());
                }
            }
            PipeStage::Table(cs) => {
                for c in cs {
                    cols.insert(c.clone());
                }
            }
            PipeStage::Join { on_keys, .. } => {
                for (lhs, _) in on_keys {
                    cols.insert(lhs.clone());
                }
                break;
            }
            PipeStage::AsofJoin {
                eq_key, time_key, ..
            } => {
                cols.insert(eq_key.0.clone());
                cols.insert(time_key.0.clone());
                break;
            }
            PipeStage::Head(_) => {}
        }
    }
    cols
}

/// Try to rewrite `pred` so it can be pushed all the way to the scan before `prefix` stages.
fn try_push_before_prefix(pred: &FilterExpr, prefix: &[PipeStage]) -> Option<FilterExpr> {
    let mut current = pred.clone();
    for stage in prefix.iter().rev() {
        match stage {
            PipeStage::Where(_) => {}
            // Never push predicates across `Table` (dropped columns materialize as `""` post-table
            // and `Keyword` only searches remaining columns).
            PipeStage::Table(_) => return None,
            PipeStage::Rename(pairs) => {
                if filter_has_keyword(&current) {
                    return None;
                }
                let mut rev_map = BTreeMap::new();
                let mut created_targets = BTreeSet::new();
                for (old_name, new_name) in pairs {
                    rev_map.insert(new_name.as_str(), old_name.as_str());
                    created_targets.insert(new_name.as_str());
                }
                let mut removed_old = BTreeSet::new();
                for (old_name, new_name) in pairs {
                    if old_name != new_name && !created_targets.contains(old_name.as_str()) {
                        removed_old.insert(old_name.as_str());
                    }
                }
                // Never push a predicate referencing a pre-rename column name that no longer exists
                // after `Rename` (e.g. `rename a as b | where a = "x"`).
                let mut fields = BTreeSet::new();
                collect_all_filter_fields(&current, &mut fields);
                if fields.iter().any(|f| removed_old.contains(f.as_str())) {
                    return None;
                }
                current = rewrite_filter_fields(&current, &rev_map);
            }
            PipeStage::Stats { by, .. } | PipeStage::Timechart { by, .. } => {
                // Pushdown through stats/timechart is valid iff EVERY field referenced by `current`
                // is one of the `by` group-by keys (and not a Keyword or aggregate output!).
                if filter_has_keyword(&current) {
                    return None;
                }
                let mut fields = BTreeSet::new();
                collect_all_filter_fields(&current, &mut fields);
                if fields.is_empty() {
                    return None;
                }
                let by_set: BTreeSet<&str> = by.iter().map(|s| s.as_str()).collect();
                if fields.iter().all(|f| by_set.contains(f.as_str())) {
                    // Valid pushdown!
                } else {
                    return None;
                }
            }
            PipeStage::Eventstats { by, .. } => {
                // Pushing past eventstats is only safe on partition keys (`by`) because filtering
                // rows before window functions changes partition counts.
                if filter_has_keyword(&current) {
                    return None;
                }
                let mut fields = BTreeSet::new();
                collect_all_filter_fields(&current, &mut fields);
                let by_set: BTreeSet<&str> = by.iter().map(|s| s.as_str()).collect();
                if !fields.is_empty() && fields.iter().all(|f| by_set.contains(f.as_str())) {
                    // Safe pushdown across partitions
                } else {
                    return None;
                }
            }
            PipeStage::Eval { target, .. } => {
                let mut fields = BTreeSet::new();
                collect_all_filter_fields(&current, &mut fields);
                if fields.contains(target) || filter_has_keyword(&current) {
                    return None;
                }
            }
            PipeStage::DropColumns(dropped) => {
                if filter_has_keyword(&current) {
                    return None;
                }
                let mut fields = BTreeSet::new();
                collect_all_filter_fields(&current, &mut fields);
                if dropped.iter().any(|d| fields.contains(d)) {
                    return None;
                }
            }
            PipeStage::FillNull { fields: target_fields, .. } => {
                if filter_has_keyword(&current) || target_fields.is_empty() {
                    return None;
                }
                let mut fields = BTreeSet::new();
                collect_all_filter_fields(&current, &mut fields);
                if target_fields.iter().any(|f| fields.contains(f)) {
                    return None;
                }
            }
            PipeStage::Bin { field, alias, .. } => {
                if filter_has_keyword(&current) {
                    return None;
                }
                let out_col = alias.as_deref().unwrap_or(field.as_str());
                let mut fields = BTreeSet::new();
                collect_all_filter_fields(&current, &mut fields);
                if fields.contains(out_col) || fields.contains("time_bucket") {
                    return None;
                }
            }
            PipeStage::Rex {
                field,
                pattern,
                sed_replacement,
                ..
            } => {
                if filter_has_keyword(&current) {
                    return None;
                }
                let mut fields = BTreeSet::new();
                collect_all_filter_fields(&current, &mut fields);
                if sed_replacement.is_some() {
                    if fields.contains(field) {
                        return None;
                    }
                } else {
                    let cap_names = extract_rex_capture_names(pattern);
                    if cap_names.is_empty() {
                        if fields.contains("rex_matches") {
                            return None;
                        }
                    } else if cap_names.iter().any(|n| fields.contains(n)) {
                        return None;
                    }
                }
            }
            PipeStage::Prevalence { .. } => {
                if filter_has_keyword(&current) {
                    return None;
                }
                let mut fields = BTreeSet::new();
                collect_all_filter_fields(&current, &mut fields);
                if fields.iter().any(|f| is_prevalence_output_col(f)) {
                    return None;
                }
            }
            PipeStage::Dedup { fields } => {
                if filter_has_keyword(&current) {
                    return None;
                }
                let mut fset = BTreeSet::new();
                collect_all_filter_fields(&current, &mut fset);
                let dedup_set: BTreeSet<&str> = fields.iter().map(|s| s.as_str()).collect();
                if fset.is_empty() || !fset.iter().all(|f| dedup_set.contains(f.as_str())) {
                    return None;
                }
            }
            PipeStage::Sort(_)
            | PipeStage::Top { .. }
            | PipeStage::Rare { .. }
            | PipeStage::Head(_)
            | PipeStage::Join { .. }
            | PipeStage::AsofJoin { .. } => {
                return None;
            }
        }
    }
    Some(current)
}

fn rewrite_filter_fields(expr: &FilterExpr, map: &BTreeMap<&str, &str>) -> FilterExpr {
    match expr {
        FilterExpr::Compare { field, op, value } => FilterExpr::Compare {
            field: map
                .get(field.as_str())
                .map(|s| (*s).to_string())
                .unwrap_or_else(|| field.clone()),
            op: op.clone(),
            value: value.clone(),
        },
        FilterExpr::InSet { field, values } => FilterExpr::InSet {
            field: map
                .get(field.as_str())
                .map(|s| (*s).to_string())
                .unwrap_or_else(|| field.clone()),
            values: Arc::clone(values),
        },
        FilterExpr::ArrayElemMatch {
            array_path,
            predicates,
        } => FilterExpr::ArrayElemMatch {
            array_path: map
                .get(array_path.as_str())
                .map(|s| (*s).to_string())
                .unwrap_or_else(|| array_path.clone()),
            predicates: predicates.clone(),
        },
        FilterExpr::And(cs) => {
            FilterExpr::And(cs.iter().map(|c| rewrite_filter_fields(c, map)).collect())
        }
        FilterExpr::Or(cs) => {
            FilterExpr::Or(cs.iter().map(|c| rewrite_filter_fields(c, map)).collect())
        }
        FilterExpr::Not(inner) => FilterExpr::Not(Box::new(rewrite_filter_fields(inner, map))),
        FilterExpr::Keyword(k) => FilterExpr::Keyword(k.clone()),
        FilterExpr::True => FilterExpr::True,
    }
}

fn compute_required_columns_backward(
    stages: &[PipeStage],
) -> (BTreeSet<String>, BTreeSet<String>, bool) {
    let mut needed: BTreeSet<String> = BTreeSet::new();
    let mut arrays: BTreeSet<String> = BTreeSet::new();
    let mut select_all = true;

    for stage in stages.iter().rev() {
        match stage {
            PipeStage::Table(cols) => {
                needed.clear();
                for c in cols {
                    needed.insert(c.clone());
                }
                select_all = false;
            }
            PipeStage::Stats { aggs, by } => {
                needed.clear();
                for g in by {
                    needed.insert(g.clone());
                }
                for a in aggs {
                    a.collect_required_fields(&mut needed, &mut arrays);
                }
                select_all = false;
            }
            PipeStage::Timechart { aggs, by, .. } => {
                needed.clear();
                needed.insert("event_time_ms".to_string());
                for g in by {
                    needed.insert(g.clone());
                }
                for a in aggs {
                    a.collect_required_fields(&mut needed, &mut arrays);
                }
                select_all = false;
            }
            PipeStage::Top { fields, .. } | PipeStage::Rare { fields, .. } => {
                needed.clear();
                for f in fields {
                    needed.insert(f.clone());
                }
                select_all = false;
            }
            PipeStage::Dedup { fields } => {
                for f in fields {
                    needed.insert(f.clone());
                }
                // Round 3 #8: the winner rule (newest event, then smallest id) needs both.
                needed.insert("event_time_ms".to_string());
                needed.insert("_id".to_string());
            }
            PipeStage::Prevalence { field, conditions } => {
                for &out_col in PREVALENCE_OUTPUT_COLS {
                    needed.remove(out_col);
                }
                add_prevalence_required_columns(
                    field.as_deref(),
                    conditions,
                    &mut needed,
                    &mut arrays,
                );
            }
            PipeStage::Eventstats { aggs, by } => {
                for a in aggs {
                    needed.remove(&a.alias);
                    a.collect_required_fields(&mut needed, &mut arrays);
                }
                for g in by {
                    needed.insert(g.clone());
                }
            }
            PipeStage::Eval { target, expr } => {
                let target_used = select_all || needed.remove(target);
                if target_used {
                    expr.referenced_fields(&mut needed);
                }
            }
            PipeStage::DropColumns(cols) => {
                for c in cols {
                    needed.remove(c);
                }
            }
            PipeStage::FillNull { fields, .. } => {
                for f in fields {
                    needed.insert(f.clone());
                }
            }
            PipeStage::Bin { field, alias, .. } => {
                let out_col = alias.as_deref().unwrap_or(field.as_str());
                let used = select_all || needed.contains(out_col) || needed.contains("time_bucket");
                if let Some(a) = alias {
                    if a != field {
                        needed.remove(a);
                    }
                }
                if used {
                    needed.insert(field.clone());
                }
            }
            PipeStage::Rex {
                field,
                pattern,
                sed_replacement,
                ..
            } => {
                if sed_replacement.is_some() {
                    if select_all || needed.contains(field) {
                        needed.insert(field.clone());
                    }
                } else {
                    let cap_names = extract_rex_capture_names(pattern);
                    let mut used = select_all;
                    if cap_names.is_empty() {
                        used |= needed.remove("rex_matches");
                    } else {
                        for name in &cap_names {
                            used |= needed.remove(name);
                        }
                    }
                    if used {
                        needed.insert(field.clone());
                    }
                }
            }
            PipeStage::Rename(pairs) => {
                for (old_name, new_name) in pairs {
                    if needed.remove(new_name) {
                        needed.insert(old_name.clone());
                    }
                }
            }
            PipeStage::Where(expr) => {
                collect_scalar_and_array_fields(expr, &mut needed, &mut arrays);
            }
            PipeStage::Sort(keys) => {
                for k in keys {
                    needed.insert(k.field.clone());
                }
            }
            PipeStage::Join { on_keys, .. } => {
                for (lhs, _) in on_keys {
                    needed.insert(lhs.clone());
                }
            }
            PipeStage::AsofJoin {
                eq_key, time_key, ..
            } => {
                needed.insert(eq_key.0.clone());
                needed.insert(time_key.0.clone());
            }
            PipeStage::Head(_) => {}
        }
    }

    (needed, arrays, select_all)
}

/// Per-kind field targeted by a native Gear-1 `PipeStage::Prevalence` filter condition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum PrevalenceStageField {
    HashPrevalence,
    HashFirstSeen,
    DomainPrevalence,
    DomainFirstSeen,
    RegisteredDomainPrevalence,
    RegisteredDomainFirstSeen,
    IpPrevalence,
    IpFirstSeen,
    SrcIpPrevalence,
    SrcIpFirstSeen,
    WebSrcIpPrevalence,
    WebSrcIpFirstSeen,
    ProcessPrevalence,
    ProcessFirstSeen,
    ParentChildPrevalence,
    ParentChildFirstSeen,
}

impl PrevalenceStageField {
    /// Return the underlying [`crate::types::PrevalenceEntityKind`] for this condition field.
    #[inline]
    pub const fn entity_kind(self) -> crate::types::PrevalenceEntityKind {
        use crate::types::PrevalenceEntityKind;
        match self {
            Self::HashPrevalence | Self::HashFirstSeen => PrevalenceEntityKind::FileHash,
            Self::DomainPrevalence | Self::DomainFirstSeen => PrevalenceEntityKind::Domain,
            Self::RegisteredDomainPrevalence | Self::RegisteredDomainFirstSeen => {
                PrevalenceEntityKind::RegisteredDomain
            }
            Self::IpPrevalence | Self::IpFirstSeen => PrevalenceEntityKind::DestIp,
            Self::SrcIpPrevalence | Self::SrcIpFirstSeen => PrevalenceEntityKind::SrcIp,
            Self::WebSrcIpPrevalence | Self::WebSrcIpFirstSeen => PrevalenceEntityKind::WebSrcIp,
            Self::ProcessPrevalence | Self::ProcessFirstSeen => PrevalenceEntityKind::ProcessName,
            Self::ParentChildPrevalence | Self::ParentChildFirstSeen => {
                PrevalenceEntityKind::ParentChildProcess
            }
        }
    }

    /// True when this condition compares an entity's `first_seen_ms` timestamp rather than host count.
    #[inline]
    pub const fn is_first_seen(self) -> bool {
        matches!(
            self,
            Self::HashFirstSeen
                | Self::DomainFirstSeen
                | Self::RegisteredDomainFirstSeen
                | Self::IpFirstSeen
                | Self::SrcIpFirstSeen
                | Self::WebSrcIpFirstSeen
                | Self::ProcessFirstSeen
                | Self::ParentChildFirstSeen
        )
    }
}

/// Comparison operator for a native Gear-1 `PipeStage::Prevalence` condition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum PrevalenceStageOp {
    Lt,
    Lte,
    Gt,
    Gte,
    Eq,
    Ne,
}

/// Right-hand threshold for a native Gear-1 `PipeStage::Prevalence` condition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum PrevalenceStageThreshold {
    Count(u64),
    DurationMs(i64),
}

/// Single filter condition pushed into native Gear-1 `PipeStage::Prevalence`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct PrevalenceStageCondition {
    pub field: PrevalenceStageField,
    pub op: PrevalenceStageOp,
    pub threshold: PrevalenceStageThreshold,
}

/// Columns synthesized by `| prevalence [field]`.
pub const PREVALENCE_OUTPUT_COLS: &[&str] = &[
    "prevalence_host_count",
    "prevalence_is_exact",
    "prevalence_first_seen_ms",
    "prevalence_last_seen_ms",
    "prevalence_rarity",
    "host_count",
    "is_rare",
    "total_occurrences",
];

#[inline]
pub fn is_prevalence_output_col(col: &str) -> bool {
    PREVALENCE_OUTPUT_COLS.contains(&col)
}

/// Split an array-of-structs prevalence path like `file.hashes.value`, `file.hashes[].value`,
/// `process.file.hashes.value`, `actor.process.file.hashes.value`, or `process.file.hashes[].value`
/// into `(array_path, child_field)`.
pub fn split_prevalence_array_field(field: &str) -> Option<(&str, &str)> {
    if let Some((arr, sub)) = split_array_bracket_path(field) {
        return Some((arr, if sub.is_empty() { "value" } else { sub }));
    }
    for arr in [
        "process.file.hashes",
        "file.hashes",
        "actor.process.file.hashes",
    ] {
        if field == arr {
            return Some((arr, "value"));
        }
        if let Some(sub) = field.strip_prefix(arr).and_then(|s| s.strip_prefix('.')) {
            return Some((arr, sub));
        }
    }
    None
}

pub(crate) fn add_prevalence_required_columns(
    field: Option<&str>,
    conditions: &[PrevalenceStageCondition],
    scalars: &mut BTreeSet<String>,
    arrays: &mut BTreeSet<String>,
) {
    let add_kind_cols = |kind: crate::types::PrevalenceEntityKind,
                         scalars: &mut BTreeSet<String>,
                         arrays: &mut BTreeSet<String>| {
        use crate::types::PrevalenceEntityKind;
        match kind {
            PrevalenceEntityKind::FileHash => {
                for col in [
                    "file.hash",
                    "file.hashes.sha256",
                    "file.hashes.sha1",
                    "file.hashes.md5",
                    "process.file.hashes.sha256",
                    "process.file.hashes.sha1",
                    "process.file.hashes.md5",
                    "actor.process.file.hashes.sha256",
                    "actor.process.file.hashes.sha1",
                    "actor.process.file.hashes.md5",
                ] {
                    scalars.insert(col.to_string());
                }
                arrays.insert("file.hashes".to_string());
                arrays.insert("process.file.hashes".to_string());
                arrays.insert("actor.process.file.hashes".to_string());
            }
            PrevalenceEntityKind::Domain | PrevalenceEntityKind::RegisteredDomain => {
                for col in [
                    "query.hostname",
                    "http_request.url.hostname",
                    "dst_endpoint.domain",
                    "dst_endpoint.hostname",
                ] {
                    scalars.insert(col.to_string());
                }
            }
            PrevalenceEntityKind::DestIp => {
                scalars.insert("dst_endpoint.ip".to_string());
            }
            PrevalenceEntityKind::SrcIp | PrevalenceEntityKind::WebSrcIp => {
                for col in [
                    "src_endpoint.ip",
                    "class_uid",
                    "http_request.url.hostname",
                    "http_request.http_method",
                    "http_request.x_forwarded_for",
                ] {
                    scalars.insert(col.to_string());
                }
            }
            PrevalenceEntityKind::ProcessName => {
                for col in ["process.name", "process.file.name", "process.file.path"] {
                    scalars.insert(col.to_string());
                }
            }
            PrevalenceEntityKind::ParentChildProcess => {
                for col in [
                    "process.name",
                    "process.file.name",
                    "process.file.path",
                    "process.parent_process.name",
                    "process.parent_process.file.name",
                    "process.parent_process.file.path",
                    "actor.process.name",
                    "actor.process.file.name",
                    "actor.process.file.path",
                ] {
                    scalars.insert(col.to_string());
                }
            }
        }
    };

    if let Some(f) = field {
        if let Some((arr, _)) = split_prevalence_array_field(f) {
            arrays.insert(arr.to_string());
            scalars.insert(f.to_string());
        } else {
            scalars.insert(f.to_string());
        }
    }

    if !conditions.is_empty() {
        for c in conditions {
            add_kind_cols(c.field.entity_kind(), scalars, arrays);
        }
    } else if field.is_none() {
        for kind in crate::types::PrevalenceEntityKind::ALL {
            add_kind_cols(kind, scalars, arrays);
        }
    }
}

/// True when `stage` is a pure row-local pre-aggregation transform that can fuse into a
/// stripe-local columnar scratch overlay ahead of `Stats`/`Timechart`/`Top`/`Rare`/`Dedup`/
/// `Eventstats`/`Sort` in Gear-1 Pure Rust (`T2.1`).
#[inline]
pub fn is_pre_agg_prefix_stage(stage: &PipeStage) -> bool {
    matches!(
        stage,
        PipeStage::Eval { .. }
            | PipeStage::Where(_)
            | PipeStage::Rename(_)
            | PipeStage::DropColumns(_)
            | PipeStage::FillNull { .. }
            | PipeStage::Bin { .. }
            | PipeStage::Rex { .. }
            | PipeStage::Prevalence { .. }
    )
}

fn is_trailing_post_agg_stage(stage: &PipeStage) -> bool {
    match stage {
        PipeStage::Sort(_)
        | PipeStage::Head(_)
        | PipeStage::Table(_)
        | PipeStage::DropColumns(_)
        | PipeStage::Rename(_)
        | PipeStage::Where(_)
        | PipeStage::Eval { .. }
        | PipeStage::FillNull { .. }
        | PipeStage::Bin { .. }
        | PipeStage::Rex { .. }
        | PipeStage::Prevalence { .. }
        | PipeStage::Eventstats { .. }
        | PipeStage::Stats { .. } => true,
        PipeStage::Timechart { span_ms, .. } => *span_ms > 0,
        PipeStage::Top { fields, .. }
        | PipeStage::Rare { fields, .. }
        | PipeStage::Dedup { fields } => !fields.is_empty(),
        PipeStage::Join { .. } | PipeStage::AsofJoin { .. } => false,
    }
}

/// Returns true if `stages` is eligible for Gear-1 Pure Rust fast-path execution:
/// - pure streaming scans (`Where`/`Rename`/`Eval`/`DropColumns`/`FillNull`/`Bin`/`Rex`/`Prevalence`/`Head`/`Table`),
/// - optional pre-agg row-transform prefix (`Eval`/`Where`/`Rename`/`DropColumns`/`FillNull`/`Bin`/`Rex`)*
///   followed by `Stats`/`Timechart`/`Top`/`Rare`/`Dedup`/`Eventstats` + arbitrary post-agg
///   relational chains (`Eventstats`, secondary `Stats`/`Timechart`/`Top`/`Rare`/`Dedup`, `Where`, `Eval`, `Sort`, `Head`, `Table`, etc.),
/// - or optional pre-agg prefix + bounded `Sort | Head N` (`N <= 10_000` / `65_536` for time sorts).
pub fn is_gear1_fast_path_eligible(stages: &[PipeStage]) -> bool {
    if stages.is_empty() {
        return true;
    }

    // 1. Pure streaming scan (Where / Rename / Eval / DropColumns / FillNull / Bin / Rex /
    //    Prevalence / Head / Table only), provided no `Where` follows a `Head` (`head N | where ...`
    //    must execute `LIMIT N` before filtering rather than applying `head` after `where`).
    if stages.iter().all(|s| {
        matches!(
            s,
            PipeStage::Where(_)
                | PipeStage::Rename(_)
                | PipeStage::Eval { .. }
                | PipeStage::DropColumns(_)
                | PipeStage::FillNull { .. }
                | PipeStage::Bin { .. }
                | PipeStage::Rex { .. }
                | PipeStage::Prevalence { .. }
                | PipeStage::Head(_)
                | PipeStage::Table(_)
        )
    }) {
        let mut saw_head = false;
        let mut where_after_head = false;
        for s in stages {
            match s {
                PipeStage::Head(_) => saw_head = true,
                PipeStage::Where(_) if saw_head => {
                    where_after_head = true;
                    break;
                }
                PipeStage::Prevalence { conditions, .. } if saw_head && !conditions.is_empty() => {
                    where_after_head = true;
                    break;
                }
                _ => {}
            }
        }
        if !where_after_head {
            return true;
        }
    }

    // 2. Optional fused pre-agg prefix (`Eval`/`Where`/`Rename`/`DropColumns`/`FillNull`/`Bin`/`Rex`)*
    //    ahead of `Stats`, `Timechart`, `Top`, `Rare`, `Dedup`, `Eventstats`, or bounded `Sort` (`T2.1`)!
    let Some(core_idx) = stages.iter().position(|s| !is_pre_agg_prefix_stage(s)) else {
        return true;
    };
    let trailing = &stages[core_idx + 1..];

    match &stages[core_idx] {
        PipeStage::Stats { .. } => {
            return trailing.iter().all(is_trailing_post_agg_stage);
        }
        PipeStage::Timechart { span_ms, .. } if *span_ms > 0 => {
            return trailing.iter().all(is_trailing_post_agg_stage);
        }
        PipeStage::Top { fields, .. } | PipeStage::Rare { fields, .. } if !fields.is_empty() => {
            return trailing.iter().all(is_trailing_post_agg_stage);
        }
        PipeStage::Dedup { fields } if !fields.is_empty() => {
            return trailing.iter().all(is_trailing_post_agg_stage);
        }
        // Two-pass bounded raw `Eventstats` (`Q37`): Pass 1 groups via `execute_gear1_grouped_agg`
        // (escalating cleanly if > 65,536 groups or 64 MiB), Pass 2 scans / top-K sorts with
        // pushed base-column `Where` + O(1) lookup join!
        PipeStage::Eventstats { .. } => {
            return trailing.iter().all(is_trailing_post_agg_stage);
        }
        // 3. `sort <col>` with optional bounded `head N` (`N <= 10_000`, or `N <= 65_536` for
        //    single-key timestamp sorts when no prefix rewrites `event_time_ms`) or implicit limit.
        PipeStage::Sort(keys) => {
            let max_head = if core_idx == 0 && is_single_key_time_sort(keys) {
                GEAR1_MAX_TIME_TOPK_HEAD
            } else {
                GEAR1_MAX_TOPK_HEAD
            };
            let mut saw_head = false;
            for s in trailing {
                if !is_trailing_post_agg_stage(s) {
                    return false;
                }
                match s {
                    PipeStage::Head(n) => {
                        if !saw_head {
                            if *n > max_head {
                                return false;
                            }
                            saw_head = true;
                        }
                    }
                    // Any filtering/grouping/reordering barrier BEFORE `Head` cannot be safely
                    // bounded by the leading Top-K cap without altering membership or ordering.
                    PipeStage::Where(_)
                    | PipeStage::Sort(_)
                    | PipeStage::Stats { .. }
                    | PipeStage::Timechart { .. }
                    | PipeStage::Eventstats { .. }
                    | PipeStage::Top { .. }
                    | PipeStage::Rare { .. }
                    | PipeStage::Dedup { .. }
                        if !saw_head =>
                    {
                        return false;
                    }
                    PipeStage::Prevalence { conditions, .. }
                        if !saw_head && !conditions.is_empty() =>
                    {
                        return false;
                    }
                    _ => {}
                }
            }
            return true;
        }
        _ => {}
    }

    false
}

fn choose_gear(stages: &[PipeStage]) -> ExecutionGear {
    if is_gear1_fast_path_eligible(stages) {
        ExecutionGear::Gear1PureRust
    } else {
        ExecutionGear::Gear2DuckDb
    }
}

fn flatten_and(expr: FilterExpr, out: &mut Vec<FilterExpr>) {
    match expr {
        FilterExpr::True => {}
        FilterExpr::And(cs) => {
            for c in cs {
                flatten_and(c, out);
            }
        }
        other => out.push(other),
    }
}

fn combine_and(mut parts: Vec<FilterExpr>) -> FilterExpr {
    parts.retain(|p| !matches!(p, FilterExpr::True));
    match parts.len() {
        0 => FilterExpr::True,
        1 => parts.pop().unwrap(),
        _ => FilterExpr::And(parts),
    }
}

fn collect_all_filter_fields(expr: &FilterExpr, out: &mut BTreeSet<String>) {
    match expr {
        FilterExpr::Compare { field, .. } | FilterExpr::InSet { field, .. } => {
            out.insert(field.clone());
        }
        FilterExpr::ArrayElemMatch { array_path, .. } => {
            out.insert(array_path.clone());
        }
        FilterExpr::And(cs) | FilterExpr::Or(cs) => {
            for c in cs {
                collect_all_filter_fields(c, out);
            }
        }
        FilterExpr::Not(inner) => collect_all_filter_fields(inner, out),
        FilterExpr::Keyword(_) | FilterExpr::True => {}
    }
}

fn collect_scalar_and_array_fields(
    expr: &FilterExpr,
    scalars: &mut BTreeSet<String>,
    arrays: &mut BTreeSet<String>,
) {
    match expr {
        FilterExpr::Compare { field, .. } | FilterExpr::InSet { field, .. } => {
            if let Some((arr, _)) = split_array_bracket_path(field) {
                arrays.insert(arr.to_string());
            } else {
                scalars.insert(field.clone());
            }
        }
        FilterExpr::ArrayElemMatch { array_path, .. } => {
            arrays.insert(array_path.clone());
        }
        FilterExpr::And(cs) | FilterExpr::Or(cs) => {
            for c in cs {
                collect_scalar_and_array_fields(c, scalars, arrays);
            }
        }
        FilterExpr::Not(inner) => collect_scalar_and_array_fields(inner, scalars, arrays),
        FilterExpr::Keyword(_) | FilterExpr::True => {}
    }
}

fn filter_has_keyword(expr: &FilterExpr) -> bool {
    match expr {
        FilterExpr::Keyword(_) => true,
        FilterExpr::And(cs) | FilterExpr::Or(cs) => cs.iter().any(filter_has_keyword),
        FilterExpr::Not(inner) => filter_has_keyword(inner),
        _ => false,
    }
}

fn extract_class_uid_hint(expr: &FilterExpr) -> Option<u32> {
    match expr {
        FilterExpr::Compare {
            field,
            op: CmpOp::Eq,
            value,
        } if field == "class_uid" || field == "_class_uid" => value.trim().parse::<u32>().ok(),
        FilterExpr::InSet { field, values }
            if (field == "class_uid" || field == "_class_uid") && values.len() == 1 =>
        {
            values[0].trim().parse::<u32>().ok()
        }
        FilterExpr::And(cs) => cs.iter().find_map(extract_class_uid_hint),
        _ => None,
    }
}

/// Advisory-only map from standard OCSF `activity_name` values (case-insensitive) to their typical
/// `class_uid` (`T1.3`, P1-02).
///
/// **NOT sound for hard segment pruning (P1-02):** direct OCSF ingestion can legally accept e.g.
/// `class_uid=4001` with `activity_name="dns_query"`. Use this ONLY for advisory scan ordering /
/// UI hints via [`extract_advisory_class_uid_set`], NEVER inside hard-pruning
/// [`extract_class_uid_set`].
pub fn infer_class_uid_from_activity_name(activity_name: &str) -> Option<ClassUidSet> {
    match activity_name.trim().to_ascii_lowercase().as_str() {
        "network_connection" => Some(ClassUidSet::from_single(4001)),
        "dns_query" => Some(ClassUidSet::from_single(4003)),
        "http_activity" => Some(ClassUidSet::from_single(4002)),
        "process_create" | "process_launch" | "process_terminate" => {
            Some(ClassUidSet::from_single(1007))
        }
        "file_create" | "file_delete" | "file_modify" => Some(ClassUidSet::from_single(1001)),
        "logon_success" | "logon_failure" | "authentication" => {
            Some(ClassUidSet::from_single(3002))
        }
        "api_activity" => Some(ClassUidSet::from_single(6003)),
        _ => None,
    }
}

/// Advisory-only map from standard OCSF 1.10.0 field domains to the typical superset of
/// `class_uid`s carrying that field.
///
/// **NOT sound for hard segment pruning (P1-02):** direct OCSF ingestion, vendor extensions,
/// and custom parsers may retain valid fields such as `http_request.user_agent` on other classes
/// (for example Network Activity `4001`). Use this ONLY for advisory ordering / UI hints, NEVER
/// to exclude segments before checking their authoritative field inventory.
pub fn infer_class_uid_from_positive_field(field: &str) -> Option<ClassUidSet> {
    // Strip array bracket syntax (`answers[].rdata` -> `answers.rdata`).
    let clean = field.split('[').next().unwrap_or(field);
    if clean == "query"
        || clean.starts_with("query.")
        || clean == "answers"
        || clean.starts_with("answers.")
    {
        return Some(ClassUidSet::from_single(4003));
    }
    if clean == "logon_type" || clean == "logon_type_id" {
        return Some(ClassUidSet::from_single(3002));
    }
    if clean == "auth_protocol" || clean == "auth_protocol_id" {
        return Some(ClassUidSet::from_slice(&[3002, 8001]));
    }
    if clean == "http_request.url" || clean.starts_with("http_request.url.") {
        // Fable P1 #8: `CompatAdapter::resolve_field` coalesces `http_request.url.hostname`
        // across class 4003 (`query.hostname`), class 4001 (`url.hostname`), and class 0, and
        // coalesces `http_request.url.url_string`/`full_url` with `url.url_string`/`full_url`
        // across classes. Never infer a narrow `ClassUidSet` for `http_request.url.*`!
        return None;
    }
    if clean.starts_with("http_request.") || clean.starts_with("http_response.") {
        // Complete OCSF 1.10.0 superset carrying top-level `http_request` / `http_response`
        // (IAM 3001..3008, HTTP 4002, App/API 6001, 6003..6006) — zero cross-class compat aliases!
        return Some(ClassUidSet::from_slice(&[
            3001, 3002, 3003, 3004, 3005, 3006, 3007, 3008, 4002, 6001, 6003, 6004, 6005, 6006,
        ]));
    }
    if clean == "reg_key" || clean.starts_with("reg_key.") {
        return Some(ClassUidSet::from_slice(&[201001, 205004]));
    }
    if clean == "reg_value" || clean.starts_with("reg_value.") {
        return Some(ClassUidSet::from_slice(&[201002, 205005]));
    }
    None
}

/// True iff `Compare { op, value }` is provably FALSE on an absent / empty (`""`) field value,
/// guaranteeing it is sound to infer the owning OCSF class set from `field`.
fn compare_requires_non_empty_field(op: &CmpOp, value: &str) -> bool {
    match op {
        CmpOp::Eq => !value.is_empty(),
        // `field != ""` is exact existence (`field=*`) -> strictly requires non-empty value!
        // `field != "foo"` matches `""` -> NOT positive!
        CmpOp::Neq => value.is_empty(),
        CmpOp::Contains | CmpOp::ContainsIgnoreCase => !value.is_empty(),
        // Ordered comparisons reject empty/absent strings in both `filter_eval` and Gear-1.
        CmpOp::Gt | CmpOp::Gte | CmpOp::Lt | CmpOp::Lte => !value.is_empty(),
        CmpOp::Regex | CmpOp::RegexIgnoreCase => {
            if let Some((min, _)) = parse_byte_len_range_regex(value) {
                return min >= 1;
            }
            // Anchored non-empty literal prefix (`^/admin.*$` or `^foo`) cannot match `""`.
            let pat = value.strip_prefix("(?i)").unwrap_or(value);
            if let Some(after_caret) = pat.strip_prefix('^') {
                let body = after_caret.strip_suffix(".*$").unwrap_or(after_caret);
                if extract_plain_regex_literal(body).is_some() {
                    return true;
                }
            }
            false
        }
    }
}

/// Extract a **100% sound hard-pruning** [`ClassUidSet`] from `expr` (`T1.3`, P1-02):
/// - strictly explicit `class_uid = N` / `_class_uid = N` / `class_uid IN (...)` / `_class_uid IN (...)`
/// - `And` -> intersection, `Or` -> union (`None` if ANY branch is `None`), `Not` -> `None`.
///
/// Both field-name heuristics (`infer_class_uid_from_positive_field`) and `activity_name`
/// heuristics (`infer_class_uid_from_activity_name`) are intentionally **excluded** from hard
/// pruning (P1-02) because direct OCSF ingest and vendor extensions can legally carry e.g.
/// `http_request.user_agent` or `activity_name="dns_query"` on non-default classes such as `4001`.
/// Advisory inference remains available via [`extract_advisory_class_uid_set`].
pub fn extract_class_uid_set(expr: &FilterExpr) -> Option<ClassUidSet> {
    match expr {
        FilterExpr::Compare { field, op, value } => {
            if (field == "class_uid" || field == "_class_uid") && matches!(op, CmpOp::Eq) {
                return value.trim().parse::<u32>().ok().map(ClassUidSet::from_single);
            }
            None
        }
        FilterExpr::InSet { field, values } => {
            if values.is_empty() {
                return None;
            }
            if field == "class_uid" || field == "_class_uid" {
                let mut uids = Vec::with_capacity(values.len());
                for v in values.iter() {
                    let parsed = v.trim().parse::<u32>().ok()?;
                    uids.push(parsed);
                }
                return Some(ClassUidSet::from_slice(&uids));
            }
            None
        }
        FilterExpr::ArrayElemMatch { .. } => None,
        FilterExpr::And(children) => {
            let mut acc: Option<ClassUidSet> = None;
            for child in children {
                if let Some(sub) = extract_class_uid_set(child) {
                    acc = Some(match acc {
                        None => sub,
                        Some(prev) => prev.intersect(&sub),
                    });
                }
            }
            acc
        }
        FilterExpr::Or(children) if !children.is_empty() => {
            let mut acc: Option<ClassUidSet> = None;
            for child in children {
                let sub = extract_class_uid_set(child)?;
                acc = Some(match acc {
                    None => sub,
                    Some(prev) => prev.union(&sub),
                });
            }
            acc
        }
        // Never infer from `Not`, empty `Or`, `Keyword`, or `True`.
        FilterExpr::Not(_) | FilterExpr::Or(_) | FilterExpr::Keyword(_) | FilterExpr::True => None,
    }
}

/// Advisory-only [`ClassUidSet`] inference combining explicit class/activity predicates with
/// schema field-domain hints (`infer_class_uid_from_positive_field`).
///
/// Suitable ONLY for segment scan ordering / UI prioritization — NEVER for destructive pruning.
pub fn extract_advisory_class_uid_set(expr: &FilterExpr) -> Option<ClassUidSet> {
    match expr {
        FilterExpr::Compare { field, op, value } => {
            if (field == "class_uid" || field == "_class_uid") && matches!(op, CmpOp::Eq) {
                return value.trim().parse::<u32>().ok().map(ClassUidSet::from_single);
            }
            if (field == "activity_name" || field == "action") && matches!(op, CmpOp::Eq) {
                return infer_class_uid_from_activity_name(value);
            }
            if compare_requires_non_empty_field(op, value) {
                return infer_class_uid_from_positive_field(field);
            }
            None
        }
        FilterExpr::InSet { field, values } => {
            if values.is_empty() {
                return None;
            }
            if field == "class_uid" || field == "_class_uid" {
                let mut uids = Vec::with_capacity(values.len());
                for v in values.iter() {
                    let parsed = v.trim().parse::<u32>().ok()?;
                    uids.push(parsed);
                }
                return Some(ClassUidSet::from_slice(&uids));
            }
            if field == "activity_name" || field == "action" {
                let mut acc: Option<ClassUidSet> = None;
                for v in values.iter() {
                    let sub = infer_class_uid_from_activity_name(v)?;
                    acc = Some(match acc {
                        None => sub,
                        Some(prev) => prev.union(&sub),
                    });
                }
                return acc;
            }
            if values.iter().all(|v| !v.is_empty()) {
                return infer_class_uid_from_positive_field(field);
            }
            None
        }
        FilterExpr::ArrayElemMatch { array_path, .. } => {
            infer_class_uid_from_positive_field(array_path)
        }
        FilterExpr::And(children) => {
            let mut acc: Option<ClassUidSet> = None;
            for child in children {
                if let Some(sub) = extract_advisory_class_uid_set(child) {
                    acc = Some(match acc {
                        None => sub,
                        Some(prev) => prev.intersect(&sub),
                    });
                }
            }
            acc
        }
        FilterExpr::Or(children) if !children.is_empty() => {
            let mut acc: Option<ClassUidSet> = None;
            for child in children {
                let sub = extract_advisory_class_uid_set(child)?;
                acc = Some(match acc {
                    None => sub,
                    Some(prev) => prev.union(&sub),
                });
            }
            acc
        }
        FilterExpr::Not(_) | FilterExpr::Or(_) | FilterExpr::Keyword(_) | FilterExpr::True => None,
    }
}

#[inline]
pub(crate) fn is_source_type_filter_field(field: &str) -> bool {
    matches!(field, "source_type" | "_source_type" | "metadata.log_source")
}

/// Maximum number of source-type names captured in a routing hint (`OR` / `IN`).
const MAX_SOURCE_TYPE_HINT_VALUES: usize = 64;

/// Extract a sound (0% false-negative) lowercased allowlist of `source_type` /
/// `metadata.log_source` names from `expr` so segment catalogs, `SegmentReader`s, and
/// `StripeDirectory` headers can prune non-matching sources with 0 column I/O.
///
/// Recognizes `Eq`, `And` (intersection), and `Or` (union ONLY when every branch constrains
/// source type). Contradictory `And` (e.g. `source_type=a AND source_type=b`) yields `Some(vec![])`.
pub fn extract_source_type_hint(expr: &FilterExpr) -> Option<Vec<String>> {
    match expr {
        FilterExpr::Compare {
            field,
            op: CmpOp::Eq,
            value,
        } if is_source_type_filter_field(field) && !value.is_empty() => {
            Some(vec![value.to_ascii_lowercase()])
        }
        FilterExpr::InSet { field, values } if is_source_type_filter_field(field) => {
            if values.is_empty() {
                return Some(Vec::new());
            }
            let mut union: Vec<String> =
                Vec::with_capacity(values.len().min(MAX_SOURCE_TYPE_HINT_VALUES));
            for v in values.iter() {
                if v.is_empty() {
                    return None;
                }
                let low = v.to_ascii_lowercase();
                if !union.iter().any(|u| u == &low) {
                    union.push(low);
                    if union.len() > MAX_SOURCE_TYPE_HINT_VALUES {
                        return None;
                    }
                }
            }
            Some(union)
        }
        FilterExpr::And(children) => {
            let mut acc: Option<Vec<String>> = None;
            for child in children {
                if let Some(sub) = extract_source_type_hint(child) {
                    acc = Some(match acc {
                        None => sub,
                        Some(prev) => prev
                            .into_iter()
                            .filter(|p| sub.iter().any(|s| s == p))
                            .collect(),
                    });
                }
            }
            acc
        }
        FilterExpr::Or(children) if !children.is_empty() => {
            let mut union: Vec<String> = Vec::new();
            for child in children {
                let sub = extract_source_type_hint(child)?;
                for item in sub {
                    if !union.iter().any(|u| u == &item) {
                        union.push(item);
                        if union.len() > MAX_SOURCE_TYPE_HINT_VALUES {
                            return None;
                        }
                    }
                }
            }
            Some(union)
        }
        _ => None,
    }
}

/// Returns `true` if a segment with `names` (`source_type_id -> source_type`) may match `hint`.
/// Always returns `true` when `hint` is `None` or `names` is empty (fail-safe for legacy segments
/// that do not carry `source_type_names`).
pub fn source_type_hint_matches_names(
    hint: Option<&[String]>,
    names: &std::collections::BTreeMap<u16, String>,
) -> bool {
    let Some(allowed) = hint else {
        return true;
    };
    // Empty map (legacy segments) or catch-all quarantine `source_type_id == 0` (which merges
    // multiple distinct unparsed source names under key 0) cannot be soundly pruned by name.
    if names.is_empty() || names.contains_key(&0) {
        return true;
    }
    names
        .values()
        .any(|name| allowed.iter().any(|h| name.eq_ignore_ascii_case(h)))
}

/// Result of analyzing a `FilterExpr` that consists EXCLUSIVELY of header-evaluable metadata
/// predicates (`True`, `class_uid = X`, `event_time_ms` / `time` integer bounds, and
/// `source_type` / `_source_type` / `metadata.log_source` equalities / `IN` / `OR`-of-equalities).
///
/// When `analyze_pure_meta_filter` returns `Some(pmf)`, Gear-1 can:
/// 1. Execute Tier-A header-only counts (`< 1 ms`, 0 stripe reads) when time bounds strictly
///    enclose every surviving segment, and
/// 2. Elide per-stripe filter decompression & bloom reads (and execute Tier-A.5 single-bucket
///    stripe-header histograms in O(1)) on every stripe whose metadata satisfies `pmf`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PureMetaFilter {
    /// If `Some`, only rows whose `source_type` matches one of these lowercased names pass.
    pub allowed_sources: Option<Vec<String>>,
    /// True if any source-type constraint came from `metadata.log_source` (requiring the
    /// segment/stripe to actually carry the `metadata.log_source` column before eliding scans).
    pub uses_metadata_log_source: bool,
    /// Optional exact `class_uid` equality constraint (contradictory `class_uid` yields `None`).
    pub class_uid: Option<u32>,
    /// Sorted, deduplicated `class_uid` values explicitly excluded by `class_uid != X`,
    /// `NOT (class_uid = X)`, `NOT (class_uid IN (...))`, or `NOT (class_uid = X OR ...)`.
    pub excluded_class_uids: Vec<u32>,
    /// Inclusive lower bound on `event_time_ms`.
    pub min_time_ms: Option<i64>,
    /// Inclusive upper bound on `event_time_ms`.
    pub max_time_ms: Option<i64>,
}

impl PureMetaFilter {
    /// Returns `true` if `class_uid` satisfies both `self.class_uid` and `self.excluded_class_uids`.
    #[inline]
    pub fn matches_class_uid(&self, class_uid: u32) -> bool {
        if let Some(cls) = self.class_uid {
            if class_uid != cls {
                return false;
            }
        }
        !self.excluded_class_uids.contains(&class_uid)
    }
}

/// Analyze `expr` and return `Some(PureMetaFilter)` ONLY if 100% of `expr` is provably
/// equivalent to `(class_uid / excluded class_uids, event_time_ms bounds, source_type/metadata.log_source allowlist)`.
/// Any other predicate (column comparison, keyword, regex, non-class `!=`/`NOT`, etc.) returns `None`.
pub fn analyze_pure_meta_filter(expr: &FilterExpr) -> Option<PureMetaFilter> {
    fn extract_pure_class_uid_or(expr: &FilterExpr, out: &mut Vec<u32>) -> bool {
        match expr {
            FilterExpr::Compare {
                field,
                op: CmpOp::Eq,
                value,
            } if field == "class_uid" || field == "_class_uid" => {
                let Ok(cls) = value.trim().parse::<u32>() else {
                    return false;
                };
                out.push(cls);
                true
            }
            FilterExpr::InSet { field, values }
                if (field == "class_uid" || field == "_class_uid") && !values.is_empty() =>
            {
                for v in values.iter() {
                    let Ok(cls) = v.trim().parse::<u32>() else {
                        return false;
                    };
                    out.push(cls);
                }
                true
            }
            FilterExpr::Or(children) if !children.is_empty() => {
                children.iter().all(|ch| extract_pure_class_uid_or(ch, out))
            }
            _ => false,
        }
    }

    fn extract_pure_source_or(expr: &FilterExpr) -> Option<(Vec<String>, bool)> {
        match expr {
            FilterExpr::Compare {
                field,
                op: CmpOp::Eq,
                value,
            } if is_source_type_filter_field(field) && !value.is_empty() => {
                Some((vec![value.to_ascii_lowercase()], field == "metadata.log_source"))
            }
            FilterExpr::InSet { field, values }
                if is_source_type_filter_field(field) && !values.is_empty() =>
            {
                let mut union: Vec<String> =
                    Vec::with_capacity(values.len().min(MAX_SOURCE_TYPE_HINT_VALUES));
                for v in values.iter() {
                    if v.is_empty() {
                        return None;
                    }
                    let low = v.to_ascii_lowercase();
                    if !union.iter().any(|u| u == &low) {
                        union.push(low);
                        if union.len() > MAX_SOURCE_TYPE_HINT_VALUES {
                            return None;
                        }
                    }
                }
                Some((union, field == "metadata.log_source"))
            }
            FilterExpr::Or(children) if !children.is_empty() => {
                let mut union: Vec<String> = Vec::new();
                let mut uses_meta = false;
                for child in children {
                    let (sub, m) = extract_pure_source_or(child)?;
                    uses_meta |= m;
                    for item in sub {
                        if !union.iter().any(|u| u == &item) {
                            union.push(item);
                            if union.len() > MAX_SOURCE_TYPE_HINT_VALUES {
                                return None;
                            }
                        }
                    }
                }
                Some((union, uses_meta))
            }
            _ => None,
        }
    }

    let mut conjuncts = Vec::new();
    flatten_and(expr.clone(), &mut conjuncts);

    let mut allowed_sources: Option<Vec<String>> = None;
    let mut uses_metadata_log_source = false;
    let mut class_uid: Option<u32> = None;
    let mut excluded_class_uids: Vec<u32> = Vec::new();
    let mut min_time_ms: Option<i64> = None;
    let mut max_time_ms: Option<i64> = None;

    for c in conjuncts {
        match c {
            FilterExpr::True => {}
            FilterExpr::Compare {
                ref field,
                op: CmpOp::Eq,
                ref value,
            } if field == "class_uid" || field == "_class_uid" => {
                let cls = value.trim().parse::<u32>().ok()?;
                if let Some(prev) = class_uid {
                    if prev != cls {
                        return None;
                    }
                } else {
                    class_uid = Some(cls);
                }
            }
            FilterExpr::Compare {
                ref field,
                op: CmpOp::Neq,
                ref value,
            } if field == "class_uid" || field == "_class_uid" => {
                let cls = value.trim().parse::<u32>().ok()?;
                excluded_class_uids.push(cls);
            }
            FilterExpr::Not(ref inner) => {
                let mut neg_classes = Vec::new();
                if !extract_pure_class_uid_or(inner, &mut neg_classes) || neg_classes.is_empty() {
                    return None;
                }
                excluded_class_uids.extend(neg_classes);
            }
            FilterExpr::InSet {
                ref field,
                ref values,
            } if (field == "class_uid" || field == "_class_uid") && values.len() == 1 => {
                let cls = values[0].trim().parse::<u32>().ok()?;
                if let Some(prev) = class_uid {
                    if prev != cls {
                        return None;
                    }
                } else {
                    class_uid = Some(cls);
                }
            }
            FilterExpr::Compare {
                ref field,
                ref op,
                ref value,
            } if field == "event_time_ms" || field == "time" => {
                let ts = value.parse::<i64>().ok()?;
                match op {
                    CmpOp::Gte => min_time_ms = Some(min_time_ms.map_or(ts, |m| m.max(ts))),
                    CmpOp::Gt => {
                        let t = ts.checked_add(1)?;
                        min_time_ms = Some(min_time_ms.map_or(t, |m| m.max(t)));
                    }
                    CmpOp::Lte => max_time_ms = Some(max_time_ms.map_or(ts, |m| m.min(ts))),
                    CmpOp::Lt => {
                        let t = ts.checked_sub(1)?;
                        max_time_ms = Some(max_time_ms.map_or(t, |m| m.min(t)));
                    }
                    CmpOp::Eq => {
                        min_time_ms = Some(min_time_ms.map_or(ts, |m| m.max(ts)));
                        max_time_ms = Some(max_time_ms.map_or(ts, |m| m.min(ts)));
                    }
                    _ => return None,
                }
            }
            other => {
                let (sub, m) = extract_pure_source_or(&other)?;
                uses_metadata_log_source |= m;
                allowed_sources = Some(match allowed_sources {
                    None => sub,
                    Some(prev) => prev
                        .into_iter()
                        .filter(|p| sub.iter().any(|s| s == p))
                        .collect(),
                });
            }
        }
    }

    excluded_class_uids.sort_unstable();
    excluded_class_uids.dedup();
    if let Some(cls) = class_uid {
        if excluded_class_uids.contains(&cls) {
            return None;
        }
    }

    if let (Some(lo), Some(hi)) = (min_time_ms, max_time_ms) {
        if lo > hi {
            return None;
        }
    }

    Some(PureMetaFilter {
        allowed_sources,
        uses_metadata_log_source,
        class_uid,
        excluded_class_uids,
        min_time_ms,
        max_time_ms,
    })
}

fn extract_time_range_hint(expr: &FilterExpr) -> (Option<i64>, Option<i64>) {
    let mut min_ts: Option<i64> = None;
    let mut max_ts: Option<i64> = None;
    let mut conjuncts = Vec::new();
    flatten_and(expr.clone(), &mut conjuncts);
    for c in conjuncts {
        if let FilterExpr::Compare { field, op, value } = c {
            if field == "event_time_ms" || field == "time" {
                if let Ok(ts) = value.parse::<i64>() {
                    match op {
                        CmpOp::Gte => min_ts = Some(min_ts.map_or(ts, |m| m.max(ts))),
                        CmpOp::Gt => {
                            let t = ts.saturating_add(1);
                            min_ts = Some(min_ts.map_or(t, |m| m.max(t)))
                        }
                        CmpOp::Lte => max_ts = Some(max_ts.map_or(ts, |m| m.min(ts))),
                        CmpOp::Lt => {
                            let t = ts.saturating_sub(1);
                            max_ts = Some(max_ts.map_or(t, |m| m.min(t)))
                        }
                        CmpOp::Eq => {
                            min_ts = Some(min_ts.map_or(ts, |m| m.max(ts)));
                            max_ts = Some(max_ts.map_or(ts, |m| m.min(ts)));
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    (min_ts, max_ts)
}

// ============================================================================
// Lexer & Recursive-Descent Parser
// ============================================================================

/// NAN-1157 lookahead quote scanner over `chars`: returns the index of the closing
/// quote matching `chars[open_idx]`, or `chars.len()` if unterminated.
fn scan_npl_quoted_end_chars(chars: &[char], open_idx: usize) -> usize {
    let Some(&q) = chars.get(open_idx) else {
        return chars.len();
    };
    if q == '\'' {
        let mut i = open_idx + 1;
        while i < chars.len() {
            if chars[i] == '\'' {
                return i;
            }
            i += 1;
        }
        return chars.len();
    }
    let mut i = open_idx + 1;
    let mut slash_run = 0usize;
    let mut inner_brackets = 0usize;
    let mut saw_interior_escaped_quote = false;
    while i < chars.len() {
        match chars[i] {
            '\\' => slash_run += 1,
            '"' => {
                if slash_run.is_multiple_of(2) {
                    return i;
                }
                let after = chars.get(i + 1).copied();
                let at_delim = after.is_none()
                    || after.is_some_and(|c| {
                        c.is_whitespace() || matches!(c, '|' | ')' | ',' | ';')
                    })
                    || (after == Some(']') && inner_brackets == 0);
                if after.is_none() || (!saw_interior_escaped_quote && at_delim) {
                    return i;
                }
                saw_interior_escaped_quote = true;
                slash_run = 0;
            }
            '[' => {
                inner_brackets += 1;
                slash_run = 0;
            }
            ']' => {
                inner_brackets = inner_brackets.saturating_sub(1);
                slash_run = 0;
            }
            _ => slash_run = 0,
        }
        i += 1;
    }
    chars.len()
}

fn has_only_even_backslash_runs_str(s: &str) -> bool {
    let mut run = 0usize;
    let mut saw_any = false;
    for b in s.bytes() {
        if b == b'\\' {
            run += 1;
            saw_any = true;
        } else {
            if run % 2 == 1 {
                return false;
            }
            run = 0;
        }
    }
    saw_any && run.is_multiple_of(2)
}

/// Decode the interior of a quoted string literal matching nPL's NAN-1157 rules:
/// - Never decodes C escapes (`\n`, `\t`, `\r`, `\W`), preserving Windows paths like
///   `"C:\Windows\System32\net.exe"` and `'C:\Windows\System32\net.exe'`.
/// - For double quotes with interior SPL-escaped `\"`, unescapes `\"` / `\\`.
/// - Otherwise `\\` collapses to `\` ONLY when every backslash run is even-length (matching
///   `nanosiem-core`'s `double_quoted_string` & `single_quoted_string` so backslash-doubling
///   callers such as web `nplLiteral` and SOAR `soar/flow/search.rs` round-trip losslessly,
///   while raw Windows/UNC paths stay verbatim). Regex RHS skips this helper to stay strictly raw.
fn decode_npl_quoted_chars(inner: &[char], quote: char) -> String {
    if quote == '"' && inner.contains(&'"') {
        let mut out = String::with_capacity(inner.len());
        let mut i = 0usize;
        while i < inner.len() {
            if inner[i] == '\\' && i + 1 < inner.len() && matches!(inner[i + 1], '"' | '\\') {
                out.push(inner[i + 1]);
                i += 2;
            } else {
                out.push(inner[i]);
                i += 1;
            }
        }
        return out;
    }
    let raw: String = inner.iter().collect();
    if has_only_even_backslash_runs_str(&raw) || raw.contains("\\\\\\\\") {
        raw.replace("\\\\", "\\")
    } else {
        raw
    }
}

fn is_pipe_stage_command_after_chars(chars: &[char], pipe_idx: usize) -> bool {
    let mut k = pipe_idx + 1;
    while k < chars.len() && chars[k].is_whitespace() {
        k += 1;
    }
    let start = k;
    while k < chars.len() && (chars[k].is_ascii_alphanumeric() || chars[k] == '_') {
        k += 1;
    }
    if start == k {
        return false;
    }
    // Must be followed by whitespace or end-of-input (NOT `/` like `/foo | stats/`).
    if k < chars.len() && !chars[k].is_whitespace() {
        return false;
    }
    let word: String = chars[start..k].iter().collect();
    matches!(
        word.to_ascii_lowercase().as_str(),
        "stats"
            | "where"
            | "eval"
            | "table"
            | "fields"
            | "sort"
            | "head"
            | "tail"
            | "dedup"
            | "top"
            | "rare"
            | "rename"
            | "rex"
            | "regex"
            | "timechart"
            | "bin"
            | "bucket"
            | "eventstats"
            | "streamstats"
            | "prevalence"
            | "fillnull"
            | "join"
            | "append"
            | "spath"
            | "mvexpand"
            | "transaction"
            | "reverse"
            | "lookup"
            | "risk"
            | "search"
            | "chart"
            | "tree"
            | "limit"
            | "extract"
            | "anomaly"
            | "asof_join"
    )
}

/// True iff `chars[open_slash]` (`'/'`) opens a complete `/pattern/flags` regex literal rather
/// than an unquoted Unix/URL path such as `/admin | prevalence` or `/api/v1/users | stats count`.
fn looks_like_regex_literal_at_chars(chars: &[char], open_slash: usize) -> bool {
    if chars.get(open_slash) != Some(&'/') {
        return false;
    }
    let mut i = open_slash + 1;
    let mut escaped = false;
    while i < chars.len() {
        let c = chars[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if c == '\\' {
            escaped = true;
            i += 1;
            continue;
        }
        // Only treat `|` as a pipeline stage boundary when preceded by whitespace AND followed by
        // a known nPL pipe command + whitespace/EOF (so regexes like `/error | warning/` stay intact).
        if c == '|'
            && i > open_slash + 1
            && chars[i - 1].is_whitespace()
            && is_pipe_stage_command_after_chars(chars, i)
        {
            return false;
        }
        if c == '/' {
            // A URL scheme `http://` / `https://` (`://`) is never a closing regex delimiter,
            // while `/error:/` and `/user:|pass:/` (single `/` after `:`) remain valid regexes.
            if i > open_slash + 1
                && chars[i - 1] == ':'
                && chars.get(i + 1) == Some(&'/')
            {
                return false;
            }
            let content: String = chars[open_slash + 1..i].iter().collect();
            if content.is_empty() {
                return false;
            }
            const UNIX_PREFIXES: &[&str] = &[
                "var/", "etc/", "usr/", "home/", "tmp/", "opt/", "bin/", "sbin/", "lib/",
                "proc/", "sys/", "dev/",
            ];
            if UNIX_PREFIXES.iter().any(|p| content.starts_with(p)) {
                return false;
            }
            let mut j = i + 1;
            let mut flag_count = 0usize;
            while j < chars.len() && matches!(chars[j], 'i' | 'g' | 'm' | 's' | 'u' | 'y') {
                flag_count += 1;
                j += 1;
            }
            if j >= chars.len() {
                return true;
            }
            let next = chars[j];
            if next.is_whitespace() || matches!(next, '|' | ')' | ']' | ',' | ';') {
                return true;
            }
            if flag_count == 0
                && (next.is_alphanumeric() || matches!(next, '_' | '-' | '.' | '*'))
            {
                return false;
            }
            return true;
        }
        i += 1;
    }
    false
}

/// Split top-level pipe stages `|`, ignoring `|` inside quotes, `/regex/`, or parentheses.
fn split_pipes(input: &str) -> Result<Vec<String>> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    let mut in_regex = false;
    let mut paren_depth = 0usize;

    while i < chars.len() {
        let ch = chars[i];
        if in_regex {
            cur.push(ch);
            if ch == '\\' && i + 1 < chars.len() {
                i += 1;
                cur.push(chars[i]);
            } else if ch == '/' {
                in_regex = false;
            }
            i += 1;
            continue;
        }
        match ch {
            '"' | '\'' => {
                let close = scan_npl_quoted_end_chars(&chars, i);
                if close >= chars.len() {
                    bail!("unterminated string literal in nPL query");
                }
                cur.extend(chars[i..=close].iter());
                i = close + 1;
                continue;
            }
            '/' => {
                // Start of regex literal only if preceded by operator/delimiter AND followed
                // by a valid closing `/flags` (never misclassifying `/admin | prevalence`).
                let trimmed = cur.trim_end();
                if (matches!(trimmed.chars().last(), Some('=' | '~' | '(' | ',') | None)
                    || trimmed.ends_with("<>"))
                    && looks_like_regex_literal_at_chars(&chars, i)
                {
                    in_regex = true;
                }
                cur.push(ch);
            }
            '(' => {
                paren_depth += 1;
                cur.push(ch);
            }
            ')' => {
                paren_depth = paren_depth.saturating_sub(1);
                cur.push(ch);
            }
            '|' if paren_depth == 0 => {
                if chars.get(i + 1) == Some(&'|') {
                    // Logical OR (`||`) inside eval expressions — NOT a pipe separator!
                    cur.push('|');
                    cur.push('|');
                    i += 2;
                    continue;
                }
                parts.push(std::mem::take(&mut cur));
            }
            _ => cur.push(ch),
        }
        i += 1;
    }

    if in_regex {
        bail!("unterminated regex literal in nPL query");
    }
    parts.push(cur);
    Ok(parts)
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    LParen,
    RParen,
    Comma,
    Eq,
    Neq,
    RegexEq,
    NotRegexEq,
    ContainsOp,
    Gt,
    Gte,
    Lt,
    Lte,
    NotBang,
    AndAnd,
    OrOr,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Dot,
    Str { value: String, double_quoted: bool },
    Regex(String, bool),
    Word(String),
}

fn tokenize_filter(input: &str) -> Result<Vec<Tok>> {
    let mut toks = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        let ch = chars[i];
        if ch.is_whitespace() {
            i += 1;
            continue;
        }
        match ch {
            '(' => {
                toks.push(Tok::LParen);
                i += 1;
            }
            ')' => {
                toks.push(Tok::RParen);
                i += 1;
            }
            ',' => {
                toks.push(Tok::Comma);
                i += 1;
            }
            '=' => {
                if i + 1 < chars.len() && chars[i + 1] == '=' {
                    toks.push(Tok::Eq);
                    i += 2;
                } else if i + 1 < chars.len() && chars[i + 1] == '~' {
                    toks.push(Tok::RegexEq);
                    i += 2;
                } else {
                    toks.push(Tok::Eq);
                    i += 1;
                }
            }
            '!' => {
                if i + 1 < chars.len() && chars[i + 1] == '=' {
                    toks.push(Tok::Neq);
                    i += 2;
                } else if i + 1 < chars.len() && chars[i + 1] == '~' {
                    toks.push(Tok::NotRegexEq);
                    i += 2;
                } else {
                    toks.push(Tok::NotBang);
                    i += 1;
                }
            }
            '~' => {
                if i + 1 < chars.len() && chars[i + 1] == '=' {
                    toks.push(Tok::ContainsOp);
                    i += 2;
                } else {
                    toks.push(Tok::RegexEq);
                    i += 1;
                }
            }
            '>' => {
                if i + 1 < chars.len() && chars[i + 1] == '=' {
                    toks.push(Tok::Gte);
                    i += 2;
                } else {
                    toks.push(Tok::Gt);
                    i += 1;
                }
            }
            '<' => {
                if i + 1 < chars.len() && chars[i + 1] == '=' {
                    toks.push(Tok::Lte);
                    i += 2;
                } else if i + 1 < chars.len() && chars[i + 1] == '>' {
                    toks.push(Tok::Neq);
                    i += 2;
                } else {
                    toks.push(Tok::Lt);
                    i += 1;
                }
            }
            '&' if i + 1 < chars.len() && chars[i + 1] == '&' => {
                toks.push(Tok::AndAnd);
                i += 2;
            }
            '|' if i + 1 < chars.len() && chars[i + 1] == '|' => {
                toks.push(Tok::OrOr);
                i += 2;
            }
            '"' | '\'' => {
                let q = ch;
                let open = i;
                let close = scan_npl_quoted_end_chars(&chars, open);
                if close >= chars.len() {
                    bail!("unterminated string literal");
                }
                let is_regex_rhs = matches!(toks.last(), Some(Tok::RegexEq | Tok::NotRegexEq))
                    || matches!(toks.last(), Some(Tok::Word(w)) if w.eq_ignore_ascii_case("matches"));
                let s = if is_regex_rhs {
                    chars[open + 1..close].iter().collect()
                } else {
                    decode_npl_quoted_chars(&chars[open + 1..close], q)
                };
                i = close + 1; // advance past closing quote
                // R3-a4-10: a quoted path segment (`unmapped.labels."app.kubernetes.io/name"`)
                // continues the field name right before it. Dots inside a key are path dots
                // too: a dotted path matches a nested key or a flat key spelled with dots, the
                // same in every gear (that is how columns are named).
                let glued = open > 0
                    && chars[open - 1] == '.'
                    && matches!(toks.last(), Some(Tok::Word(w)) if w.ends_with('.'));
                if glued {
                    let Some(Tok::Word(mut w)) = toks.pop() else { unreachable!() };
                    w.push_str(&s);
                    // A further `.rest` after the closing quote belongs to the same path.
                    while i < chars.len() && chars[i] == '.' {
                        let start = i;
                        i += 1;
                        while i < chars.len()
                            && !chars[i].is_whitespace()
                            && !matches!(chars[i], '(' | ')' | ',' | '=' | '!' | '~' | '>' | '<' | '"' | '\'' | '|' | '&')
                        {
                            i += 1;
                        }
                        w.extend(chars[start..i].iter());
                    }
                    toks.push(Tok::Word(w));
                } else {
                    toks.push(Tok::Str {
                        value: s,
                        double_quoted: q == '"',
                    });
                }
            }
            // `"a b">/x/y` is text: an ordering has no regex.
            '/' if !matches!(
                toks[..],
                [.., Tok::Str { .. }, Tok::Gt | Tok::Gte | Tok::Lt | Tok::Lte]
            ) && looks_like_regex_literal_at_chars(&chars, i) =>
            {
                i += 1;
                let mut pat = String::new();
                while i < chars.len() && chars[i] != '/' {
                    if chars[i] == '\\' && i + 1 < chars.len() {
                        if chars[i + 1] == '/' {
                            pat.push('/');
                            i += 2;
                            continue;
                        }
                        pat.push('\\');
                        i += 1;
                        pat.push(chars[i]);
                    } else {
                        pat.push(chars[i]);
                    }
                    i += 1;
                }
                if i >= chars.len() {
                    bail!("unterminated regex literal");
                }
                i += 1; // closing `/`
                let mut ci = false;
                let mut multiline = false;
                let mut dotall = false;
                while i < chars.len() && chars[i].is_ascii_alphabetic() {
                    match chars[i] {
                        'i' | 'I' => ci = true,
                        'm' | 'M' => multiline = true,
                        's' | 'S' => dotall = true,
                        _ => {}
                    }
                    i += 1;
                }
                let mut inline_flags = String::new();
                if multiline {
                    inline_flags.push('m');
                }
                if dotall {
                    inline_flags.push('s');
                }
                if !inline_flags.is_empty() {
                    pat = format!("(?{inline_flags}){pat}");
                }
                toks.push(Tok::Regex(pat, ci));
            }
            _ => {
                let start = i;
                while i < chars.len() {
                    let c = chars[i];
                    if c.is_whitespace()
                        || matches!(c, '(' | ')' | ',' | '=' | '!' | '~' | '>' | '<' | '"' | '\'')
                        || (c == '&' && i + 1 < chars.len() && chars[i + 1] == '&')
                        || (c == '|' && i + 1 < chars.len() && chars[i + 1] == '|')
                    {
                        break;
                    }
                    i += 1;
                }
                if i == start {
                    bail!(
                        "unexpected character `{}` in filter expression",
                        chars[start]
                    );
                }
                let word: String = chars[start..i].iter().collect();
                toks.push(Tok::Word(word));
            }
        }
    }

    Ok(toks)
}

/// Maximum recursive expression nesting depth allowed in nPL filter & eval parsers (A3.3)
/// so hostile/malformed deeply nested `((((...` or `NOT NOT ...` inputs return a clean parse
/// error instead of overflowing the Rust call stack.
const MAX_PARSE_DEPTH: usize = 128;

/// Stack left below which `eval` continues on a new segment (more than one debug frame plus the
/// functions it calls), and the size of that segment.
const EVAL_STACK_RED_ZONE_BYTES: usize = 256 * 1024;
const EVAL_STACK_SEGMENT_BYTES: usize = 2 * 1024 * 1024;

/// Parse a standalone nPL filter expression (search head or `| where <expr>`).
pub fn parse_filter_expr(input: &str) -> Result<FilterExpr> {
    let mut idx = 0usize;
    let (expr, field_cmps) = parse_filter_expr_with_field_cmps(input, &mut idx)?;
    if !field_cmps.is_empty() {
        bail!(
            "`field > other_field` compares two fields and needs the query pipeline; \
             quote the right side to compare with text"
        );
    }
    Ok(expr)
}

/// Controls whether double-quoted LHS field names are unquoted into field
/// predicates (NAN-6244). Mirrors `nanosiem-query`'s search vs `where` split so
/// base search / `| search` accepts SQL-style `"actor.user.email_addr"="..."`
/// while `| where "a" = "b"` keeps string-literal comparison semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuotedLhsMode {
    Search,
    Where,
}

/// Returns `true` when `s` (unquoted body of a double-quoted LHS string) is a
/// valid nPL search field name — kept in exact parity with
/// `nanosiem-query::query::parser::values::is_valid_quoted_search_field_name`
/// (NAN-6244).
fn is_valid_quoted_search_field_name(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    if let Some(tail) = s
        .strip_prefix("unmapped.")
        .or_else(|| s.strip_prefix("ext."))
    {
        if tail.trim().is_empty()
            || tail.starts_with('.')
            || tail.ends_with('.')
            || tail.contains("..")
        {
            return false;
        }
        let mut chars = tail.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '~' && matches!(chars.peek(), Some('0' | '1')) {
                chars.next();
                continue;
            }
            if !ch.is_ascii_alphanumeric()
                && !matches!(ch, '_' | '.' | '-' | '/' | ':' | '@' | '$' | ' ')
            {
                return false;
            }
        }
        return true;
    }

    if matches!(
        s.to_ascii_uppercase().as_str(),
        "AND" | "OR" | "NOT" | "TRUE" | "FALSE"
    ) {
        return false;
    }

    let mut segments = s.split('.');
    let Some(first) = segments.next() else {
        return false;
    };
    let mut first_chars = first.chars().peekable();
    match first_chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    while let Some(ch) = first_chars.next() {
        if ch == '~' && matches!(first_chars.peek(), Some('0' | '1')) {
            first_chars.next();
            continue;
        }
        if !ch.is_ascii_alphanumeric() && ch != '_' {
            return false;
        }
    }

    for seg in segments {
        let mut chars = seg.chars().peekable();
        match chars.next() {
            Some(c) if c.is_ascii_alphanumeric() || c == '_' => {}
            _ => return false,
        }
        while let Some(ch) = chars.next() {
            if ch == '~' && matches!(chars.peek(), Some('0' | '1')) {
                chars.next();
                continue;
            }
            if !ch.is_ascii_alphanumeric() && ch != '_' {
                return false;
            }
        }
    }

    true
}

/// Strip outer double quotes from a field argument (e.g. `dc("actor.user.email_addr")`,
/// `| table "actor.user.email_addr"`) when the inner text is a valid field name.
fn unquote_double_quoted_field_arg(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        if !inner.contains('"') && is_valid_quoted_search_field_name(inner) {
            return inner.to_string();
        }
    }
    trimmed.to_string()
}

/// Parse a filter and lower every field-to-field ordering comparison (`bytes_out > bytes_in`)
/// to an `Eval` stage plus a `Compare` on its helper column (R3-a4-6).
///
/// nPL (the ClickHouse generator, the search adapter) reads an unquoted identifier after `>`,
/// `>=`, `<` or `<=` as a field: `where first_seen > last_seen` compares two fields, while
/// `where x > "last_seen"` compares with text. `=` and `!=` keep reading a bare word as text
/// (`action=blocked`). The comparison runs through the shared eval rules, so every gear and
/// Tier-0 give the same answer. Returns the filter and the `Eval` stages that must run first.
pub(crate) fn parse_filter_expr_with_field_cmps(
    input: &str,
    next_helper_idx: &mut usize,
) -> Result<(FilterExpr, Vec<PipeStage>)> {
    parse_filter_expr_with_field_cmps_mode(input, next_helper_idx, QuotedLhsMode::Search)
}

fn parse_filter_expr_with_field_cmps_mode(
    input: &str,
    next_helper_idx: &mut usize,
    quoted_lhs_mode: QuotedLhsMode,
) -> Result<(FilterExpr, Vec<PipeStage>)> {
    let toks = tokenize_filter(input)?;
    if toks.is_empty() {
        return Ok((FilterExpr::True, Vec::new()));
    }
    let mut p = FilterParser {
        toks: &toks,
        pos: 0,
        depth: 0,
        field_cmps: Vec::new(),
        next_helper_idx: *next_helper_idx,
        quoted_lhs_mode,
    };
    let expr = p.parse_or()?;
    if p.pos < p.toks.len() {
        bail!("unexpected trailing token in filter: {:?}", p.toks[p.pos]);
    }
    *next_helper_idx = p.next_helper_idx;
    Ok((expr, p.field_cmps))
}

/// An unquoted word that nPL reads as a field name on the right of an ordering operator: it
/// starts like an identifier, every dotted segment does too, and it is not `true`, `false` or
/// an `INTERVAL` (the `nanosiem-core` `field_filter` rule).
fn is_field_ref_word(w: &str) -> bool {
    let well_formed = !w.is_empty()
        && !w.ends_with('.')
        && w.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '.')
        && w.split('.').all(|seg| seg.chars().next().is_some_and(|c| c.is_alphabetic() || c == '_'));
    let upper = w.to_uppercase();
    well_formed && upper != "TRUE" && upper != "FALSE" && !upper.starts_with("INTERVAL")
}

struct FilterParser<'a> {
    toks: &'a [Tok],
    pos: usize,
    depth: usize,
    /// `Eval` stages for field-to-field comparisons met so far (R3-a4-6).
    field_cmps: Vec<PipeStage>,
    next_helper_idx: usize,
    quoted_lhs_mode: QuotedLhsMode,
}

impl<'a> FilterParser<'a> {
    fn with_depth<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        if self.depth >= MAX_PARSE_DEPTH {
            bail!("filter expression exceeds maximum nesting depth ({MAX_PARSE_DEPTH})");
        }
        self.depth += 1;
        let res = f(self);
        self.depth -= 1;
        res
    }

    fn peek(&self) -> Option<&'a Tok> {
        self.toks.get(self.pos)
    }

    fn next(&mut self) -> Option<&'a Tok> {
        let t = self.toks.get(self.pos)?;
        self.pos += 1;
        Some(t)
    }

    fn is_word_ci(&self, kw: &str) -> bool {
        matches!(self.peek(), Some(Tok::Word(w)) if w.eq_ignore_ascii_case(kw))
    }

    fn parse_or(&mut self) -> Result<FilterExpr> {
        let mut left = self.parse_and()?;
        let mut items = vec![left];
        while self.is_word_ci("OR") || matches!(self.peek(), Some(Tok::OrOr)) {
            self.next();
            items.push(self.parse_and()?);
        }
        left = if items.len() == 1 {
            items.pop().unwrap()
        } else {
            FilterExpr::Or(items)
        };
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<FilterExpr> {
        let mut items = vec![self.parse_not()?];
        loop {
            if self.is_word_ci("AND") || matches!(self.peek(), Some(Tok::AndAnd)) {
                self.next();
                items.push(self.parse_not()?);
            } else if matches!(
                self.peek(),
                None | Some(Tok::RParen) | Some(Tok::Comma) | Some(Tok::OrOr)
            ) || self.is_word_ci("OR")
            {
                break;
            } else {
                // Implicit whitespace AND (classic Splunk/nPL search syntax!)
                items.push(self.parse_not()?);
            }
        }
        Ok(if items.len() == 1 {
            items.pop().unwrap()
        } else {
            FilterExpr::And(items)
        })
    }

    fn parse_not(&mut self) -> Result<FilterExpr> {
        if self.is_word_ci("NOT") || matches!(self.peek(), Some(Tok::NotBang)) {
            self.next();
            let inner = self.with_depth(Self::parse_not)?;
            return Ok(FilterExpr::Not(Box::new(inner)));
        }
        self.parse_primary()
    }

    /// True when a double-quoted `Tok::Str` at `self.pos` with body `s` starts a
    /// field predicate in the current [`QuotedLhsMode`].
    ///
    /// - `QuotedLhsMode::Search`: accepts any `s` passing
    ///   [`is_valid_quoted_search_field_name`] followed by a field predicate.
    /// - `QuotedLhsMode::Where`: mirrors `nanosiem-query`'s `where_expr` parity:
    ///   allows `IN`/`NOT IN`, word comparators (`CONTAINS`/`LIKE`/`STARTSWITH`/
    ///   `ENDSWITH`/`MATCHES`), regex operators (`=~`/`!~`/`~=`/`=/pat/`/`!=/pat/`/
    ///   `<>/pat/`), and ordering/equality comparisons whose RHS is NOT a quoted
    ///   string (e.g. `| where "status_id" > 1`), plus `unmapped.*`/`ext.*` vendor
    ///   paths even with a quoted RHS — while keeping `| where "a" = "b"` on the
    ///   eval string-literal comparison path.
    fn quoted_lhs_starts_field_predicate(&self, s: &str) -> bool {
        if !self.next_token_starts_field_predicate() {
            return false;
        }
        match self.quoted_lhs_mode {
            QuotedLhsMode::Search => is_valid_quoted_search_field_name(s),
            QuotedLhsMode::Where => {
                if s.is_empty() {
                    return false;
                }
                // `IN (...)`, `NOT IN (...)`, `NOT <word_op>`
                if matches!(self.toks.get(self.pos + 1), Some(Tok::Word(ow)) if ow.eq_ignore_ascii_case("IN") || ow.eq_ignore_ascii_case("NOT"))
                {
                    return true;
                }
                match self.toks.get(self.pos + 1) {
                    // Word comparators (`CONTAINS`, `LIKE`, `STARTSWITH`, `ENDSWITH`, `MATCHES`)
                    // and regex operators (`=~`, `!~`, `~=`) are unambiguous field predicates.
                    Some(Tok::RegexEq | Tok::NotRegexEq | Tok::ContainsOp) => true,
                    Some(Tok::Word(ow)) if is_word_cmp_op(ow) => true,
                    // `=`, `!=`, `<>`, `>`, `>=`, `<`, `<=`:
                    // - regex RHS (`=/pat/`, `!=/pat/`, `<>/pat/`) -> field predicate
                    // - non-quoted RHS (`"status_id" > 1`, `"p95 latency" > 1`) -> field predicate
                    // - quoted RHS (`"a" = "b"`) -> field predicate ONLY for `unmapped.*`/`ext.*`,
                    //   preserving eval string-literal comparison semantics for `"a" = "b"`.
                    Some(Tok::Eq | Tok::Neq | Tok::Gt | Tok::Gte | Tok::Lt | Tok::Lte) => {
                        match self.toks.get(self.pos + 2) {
                            Some(Tok::Str { .. }) => {
                                (s.starts_with("unmapped.") || s.starts_with("ext."))
                                    && is_valid_quoted_search_field_name(s)
                            }
                            _ => true,
                        }
                    }
                    _ => false,
                }
            }
        }
    }

    /// `where "a b"=("/x")`: the spelling the nPL printer uses for a filter on a quoted
    /// name, because `"a b"="/x"` compares two strings there (NAN-6307). It is the filter
    /// `field="/x"`, wildcards included. As in `nanosiem-query`, the name may have either
    /// kind of quotes, and `search` does not take this form.
    fn where_value_in_parentheses(&self, field: &str) -> Option<FilterExpr> {
        if self.quoted_lhs_mode != QuotedLhsMode::Where || field.is_empty() {
            return None;
        }
        let [op, Tok::LParen, Tok::Str { value, .. }, Tok::RParen] =
            self.toks.get(self.pos + 1..self.pos + 5)?
        else {
            return None;
        };
        let op = match op {
            Tok::Eq => return Some(wildcard_to_filter(field.to_string(), value, false)),
            Tok::Neq => return Some(wildcard_to_filter(field.to_string(), value, true)),
            Tok::Gt => CmpOp::Gt,
            Tok::Gte => CmpOp::Gte,
            Tok::Lt => CmpOp::Lt,
            Tok::Lte => CmpOp::Lte,
            _ => return None,
        };
        Some(FilterExpr::Compare { field: field.to_string(), op, value: value.clone() })
    }

    /// `where 'a "b"'=x`: a value without quotes, so the quoted text before it is a name
    /// whichever quotes it has. A name that holds `"` can only be printed in `'…'`.
    fn where_value_is_bare(&self) -> bool {
        self.quoted_lhs_mode == QuotedLhsMode::Where
            && self.toks.get(self.pos + 1).is_some_and(is_comparison_tok)
            && matches!(self.toks.get(self.pos + 2), Some(Tok::Word(_)))
    }

    fn next_token_starts_field_predicate(&self) -> bool {
        if matches!(self.toks.get(self.pos + 1), Some(Tok::Word(ow)) if ow.eq_ignore_ascii_case("IN"))
            && matches!(self.toks.get(self.pos + 2), Some(Tok::LParen))
        {
            return true;
        }
        if matches!(self.toks.get(self.pos + 1), Some(Tok::Word(ow)) if ow.eq_ignore_ascii_case("NOT"))
            && matches!(self.toks.get(self.pos + 2), Some(Tok::Word(iw)) if iw.eq_ignore_ascii_case("IN"))
            && matches!(self.toks.get(self.pos + 3), Some(Tok::LParen))
        {
            return true;
        }
        if matches!(self.toks.get(self.pos + 1), Some(Tok::Word(ow)) if ow.eq_ignore_ascii_case("NOT"))
            && matches!(
                self.toks.get(self.pos + 2),
                Some(Tok::Word(wop)) if is_word_cmp_op(wop)
            )
        {
            return true;
        }
        match self.toks.get(self.pos + 1) {
            Some(
                Tok::Eq
                | Tok::Neq
                | Tok::RegexEq
                | Tok::NotRegexEq
                | Tok::ContainsOp
                | Tok::Gt
                | Tok::Gte
                | Tok::Lt
                | Tok::Lte,
            ) => true,
            Some(Tok::Word(ow)) if is_word_cmp_op(ow) => true,
            _ => false,
        }
    }

    /// Parse a field comparison/membership predicate starting at `self.pos`
    /// where `self.toks[self.pos]` is the field token (bare `Tok::Word` or
    /// validated double-quoted `Tok::Str`).
    fn parse_field_predicate(&mut self, field: String) -> Result<FilterExpr> {
        // Check for `field IN (v1, v2, ...)` or `field NOT IN (v1, v2, ...)`
        if matches!(self.toks.get(self.pos + 1), Some(Tok::Word(ow)) if ow.eq_ignore_ascii_case("IN"))
            && matches!(self.toks.get(self.pos + 2), Some(Tok::LParen))
        {
            self.next(); // consume field
            self.next(); // consume IN
            return self.parse_in_list(&field, false);
        }
        if matches!(self.toks.get(self.pos + 1), Some(Tok::Word(ow)) if ow.eq_ignore_ascii_case("NOT"))
            && matches!(self.toks.get(self.pos + 2), Some(Tok::Word(iw)) if iw.eq_ignore_ascii_case("IN"))
            && matches!(self.toks.get(self.pos + 3), Some(Tok::LParen))
        {
            self.next(); // consume field
            self.next(); // consume NOT
            self.next(); // consume IN
            return self.parse_in_list(&field, true);
        }

        // Check for `field NOT <word_op> value` (e.g. `field NOT CONTAINS "x"`).
        if matches!(self.toks.get(self.pos + 1), Some(Tok::Word(ow)) if ow.eq_ignore_ascii_case("NOT"))
            && matches!(
                self.toks.get(self.pos + 2),
                Some(Tok::Word(wop)) if is_word_cmp_op(wop)
            )
        {
            self.next(); // consume field
            self.next(); // consume NOT
            let (op, val) = self.parse_op_and_rhs()?;
            return Ok(FilterExpr::Not(Box::new(FilterExpr::Compare {
                field,
                op: ignoring_case(op),
                value: val,
            })));
        }

        // After a quoted name `>/x` and `>a*` are text, as in `nanosiem-query`.
        let quoted_name = matches!(self.peek(), Some(Tok::Str { .. }));
        self.next(); // consume field
        // R3-a4-6: `a > b` with an unquoted identifier compares two fields.
        let cmp_op = match self.peek() {
            Some(Tok::Gt) => Some(BinOp::Gt),
            Some(Tok::Gte) => Some(BinOp::Gte),
            Some(Tok::Lt) => Some(BinOp::Lt),
            Some(Tok::Lte) => Some(BinOp::Lte),
            _ => None,
        };
        if let (Some(bin), Some(Tok::Word(other))) = (cmp_op, self.toks.get(self.pos + 1)) {
            let followed_by_arith = matches!(
                self.toks.get(self.pos + 2),
                Some(Tok::Word(w)) if matches!(w.as_str(), "+" | "-" | "*" | "/" | "%")
            ) || (!quoted_name && other.contains(['+', '*', '/', '%']));
            if followed_by_arith {
                bail!("arithmetic right-hand expression requires eval parser");
            }
            if is_field_ref_word(other) {
                self.next(); // consume operator
                self.next(); // consume the other field
                let col = format!("__nano_where_{}", self.next_helper_idx);
                self.next_helper_idx += 1;
                self.field_cmps.push(PipeStage::Eval {
                    target: col.clone(),
                    expr: EvalExpr::FuncCall {
                        name: "if".to_string(),
                        args: vec![
                            EvalExpr::Binary {
                                op: bin,
                                left: Box::new(EvalExpr::Field(field)),
                                right: Box::new(EvalExpr::Field(other.clone())),
                            },
                            EvalExpr::StrLit("true".to_string()),
                            EvalExpr::StrLit("false".to_string()),
                        ],
                    },
                });
                return Ok(FilterExpr::Compare {
                    field: col,
                    op: CmpOp::Eq,
                    value: "true".to_string(),
                });
            }
        }
        if matches!(self.peek(), Some(Tok::NotRegexEq)) {
            self.next(); // consume !~
            let pat = match self.next() {
                Some(Tok::Regex(pat, _)) => pat.clone(),
                Some(Tok::Str { value: s, .. }) | Some(Tok::Word(s)) => s.clone(),
                other => bail!("expected regex after `!~`, got {:?}", other),
            };
            return Ok(FilterExpr::Not(Box::new(FilterExpr::Compare {
                field,
                op: CmpOp::RegexIgnoreCase,
                value: pat,
            })));
        }
        if matches!(self.peek(), Some(Tok::Neq)) {
            self.next(); // consume != / <>
            if let Some(Tok::Regex(pat, _)) = self.peek() {
                let pat = pat.clone();
                self.next();
                return Ok(FilterExpr::Not(Box::new(FilterExpr::Compare {
                    field,
                    op: CmpOp::RegexIgnoreCase,
                    value: pat,
                })));
            }
            let raw = self.expect_scalar_value()?;
            return Ok(wildcard_to_filter(field, &raw, true));
        }
        let (op, val) = self.parse_op_and_rhs()?;
        Ok(FilterExpr::Compare {
            field,
            op: ignoring_case(op),
            value: val,
        })
    }

    fn parse_primary(&mut self) -> Result<FilterExpr> {
        match self.peek() {
            Some(Tok::LParen) => {
                self.next();
                let inner = self.with_depth(Self::parse_or)?;
                match self.next() {
                    Some(Tok::RParen) => Ok(inner),
                    other => bail!("expected `)`, got {:?}", other),
                }
            }
            Some(Tok::Str {
                value: s,
                double_quoted,
            }) => {
                if let Some(filter) = self.where_value_in_parentheses(s) {
                    self.pos += 5;
                    return Ok(filter);
                }
                if (*double_quoted || self.where_value_is_bare())
                    && self.quoted_lhs_starts_field_predicate(s)
                {
                    let field = s.clone();
                    return self.parse_field_predicate(field);
                }
                let kw = s.clone();
                self.next();
                Ok(FilterExpr::Keyword(kw))
            }
            Some(Tok::Word(w)) => {
                // Check for `elem(array_path, sub1="v1" AND sub2="v2")`
                if w.eq_ignore_ascii_case("elem")
                    && matches!(self.toks.get(self.pos + 1), Some(Tok::LParen))
                {
                    return self.parse_elem_match();
                }

                let field = w.clone();
                if self.next_token_starts_field_predicate() {
                    return self.parse_field_predicate(field);
                }

                // Otherwise bare keyword (or `*` -> True)
                self.next();
                if field == "*" {
                    Ok(FilterExpr::True)
                } else {
                    Ok(FilterExpr::Keyword(field))
                }
            }
            other => bail!("unexpected token in filter expression: {:?}", other),
        }
    }

    fn parse_in_list(&mut self, field: &str, negated: bool) -> Result<FilterExpr> {
        match self.next() {
            Some(Tok::LParen) => {}
            other => bail!("expected `(` after IN, got {:?}", other),
        }
        let mut items = Vec::new();
        loop {
            if matches!(self.peek(), Some(Tok::RParen)) {
                self.next();
                break;
            }
            let val = self.expect_scalar_value()?;
            items.push(FilterExpr::Compare {
                field: field.to_string(),
                op: CmpOp::Eq,
                value: val,
            });
            match self.peek() {
                Some(Tok::Comma) => {
                    self.next();
                }
                Some(Tok::RParen) => {
                    self.next();
                    break;
                }
                other => bail!("expected `,` or `)` in IN (...), got {:?}", other),
            }
        }
        let expr = if items.is_empty() {
            FilterExpr::Or(Vec::new())
        } else if items.len() == 1 {
            items.pop().unwrap()
        } else {
            FilterExpr::Or(items)
        };
        if negated {
            Ok(FilterExpr::Not(Box::new(expr)))
        } else {
            Ok(expr)
        }
    }

    fn parse_elem_match(&mut self) -> Result<FilterExpr> {
        self.next(); // `elem`
        self.next(); // `(`
        let array_path = match self.next() {
            Some(Tok::Word(w)) | Some(Tok::Str { value: w, .. }) => w.clone(),
            other => bail!("expected array path in elem(...), got {:?}", other),
        };
        match self.next() {
            Some(Tok::Comma) => {}
            other => bail!("expected `,` after array path in elem(...), got {:?}", other),
        }
        let mut predicates = Vec::new();
        loop {
            let sub_field = match self.next() {
                Some(Tok::Word(w)) | Some(Tok::Str { value: w, .. }) => w.clone(),
                other => bail!("expected subfield in elem(...), got {:?}", other),
            };
            let (op, val) = self.parse_op_and_rhs()?;
            predicates.push((sub_field, op, val));
            if self.is_word_ci("AND") || matches!(self.peek(), Some(Tok::Comma)) {
                self.next();
                continue;
            }
            match self.next() {
                Some(Tok::RParen) => break,
                other => bail!("expected `)` or `AND` in elem(...), got {:?}", other),
            }
        }
        Ok(FilterExpr::ArrayElemMatch {
            array_path,
            predicates,
        })
    }

    fn parse_op_and_rhs(&mut self) -> Result<(CmpOp, String)> {
        let op_tok = self
            .next()
            .ok_or_else(|| anyhow!("expected comparison operator"))?;

        match op_tok {
            Tok::Eq => match self.next() {
                // Round 3 #8: regexes are case-insensitive by default in every gear; write
                // `(?-i)` in the pattern for a case-sensitive match (`/x/i` still works).
                Some(Tok::Regex(pat, _ci)) => Ok((CmpOp::RegexIgnoreCase, pat.clone())),
                Some(Tok::Str { value: s, .. }) => Ok(wildcard_or_eq(s)),
                Some(Tok::Word(w)) => Ok(wildcard_or_eq(w)),
                other => bail!("expected value after `=`, got {:?}", other),
            },
            Tok::Neq => match self.next() {
                Some(Tok::Str { value: s, .. }) | Some(Tok::Word(s)) => Ok((CmpOp::Neq, s.clone())),
                other => bail!("expected value after `!=`, got {:?}", other),
            },
            Tok::RegexEq => match self.next() {
                // Round 3 #8: regexes are case-insensitive by default in every gear; write
                // `(?-i)` in the pattern for a case-sensitive match (`/x/i` still works).
                Some(Tok::Regex(pat, _ci)) => Ok((CmpOp::RegexIgnoreCase, pat.clone())),
                Some(Tok::Str { value: s, .. }) | Some(Tok::Word(s)) => {
                    Ok((CmpOp::RegexIgnoreCase, s.clone()))
                }
                other => bail!("expected regex after `=~`, got {:?}", other),
            },
            Tok::ContainsOp => match self.next() {
                Some(Tok::Str { value: s, .. }) | Some(Tok::Word(s)) => {
                    Ok((CmpOp::ContainsIgnoreCase, s.clone()))
                }
                other => bail!("expected value after `~=`, got {:?}", other),
            },
            Tok::Word(w) if w.eq_ignore_ascii_case("contains") => match self.next() {
                Some(Tok::Str { value: s, .. }) | Some(Tok::Word(s)) => {
                    Ok((CmpOp::Contains, s.clone()))
                }
                other => bail!("expected value after `contains`, got {:?}", other),
            },
            Tok::Word(w) if w.eq_ignore_ascii_case("icontains") => match self.next() {
                Some(Tok::Str { value: s, .. }) | Some(Tok::Word(s)) => {
                    Ok((CmpOp::ContainsIgnoreCase, s.clone()))
                }
                other => bail!("expected value after `icontains`, got {:?}", other),
            },
            Tok::Word(w) if w.eq_ignore_ascii_case("startswith") => match self.next() {
                Some(Tok::Str { value: s, .. }) | Some(Tok::Word(s)) => {
                    Ok((CmpOp::Regex, format!("^{}", regex::escape(s))))
                }
                other => bail!("expected value after `startswith`, got {:?}", other),
            },
            Tok::Word(w) if w.eq_ignore_ascii_case("istartswith") => match self.next() {
                Some(Tok::Str { value: s, .. }) | Some(Tok::Word(s)) => {
                    Ok((CmpOp::RegexIgnoreCase, format!("^{}", regex::escape(s))))
                }
                other => bail!("expected value after `istartswith`, got {:?}", other),
            },
            Tok::Word(w) if w.eq_ignore_ascii_case("endswith") => match self.next() {
                Some(Tok::Str { value: s, .. }) | Some(Tok::Word(s)) => {
                    Ok((CmpOp::Regex, format!("{}$", regex::escape(s))))
                }
                other => bail!("expected value after `endswith`, got {:?}", other),
            },
            Tok::Word(w) if w.eq_ignore_ascii_case("iendswith") => match self.next() {
                Some(Tok::Str { value: s, .. }) | Some(Tok::Word(s)) => {
                    Ok((CmpOp::RegexIgnoreCase, format!("{}$", regex::escape(s))))
                }
                other => bail!("expected value after `iendswith`, got {:?}", other),
            },
            Tok::Word(w) if w.eq_ignore_ascii_case("like") || w.eq_ignore_ascii_case("ilike") => {
                match self.next() {
                    Some(Tok::Str { value: s, .. }) | Some(Tok::Word(s)) => {
                        Ok((CmpOp::RegexIgnoreCase, sql_like_to_regex(s)))
                    }
                    other => bail!("expected pattern after `like`, got {:?}", other),
                }
            }
            Tok::Word(w) if w.eq_ignore_ascii_case("matches") => match self.next() {
                // Round 3 #8: regexes are case-insensitive by default in every gear; write
                // `(?-i)` in the pattern for a case-sensitive match (`/x/i` still works).
                Some(Tok::Regex(pat, _ci)) => Ok((CmpOp::RegexIgnoreCase, pat.clone())),
                Some(Tok::Str { value: s, .. }) | Some(Tok::Word(s)) => {
                    Ok((CmpOp::RegexIgnoreCase, s.clone()))
                }
                other => bail!("expected regex after `matches`, got {:?}", other),
            },
            Tok::Gt => {
                let v = self.expect_scalar_value()?;
                Ok((CmpOp::Gt, v))
            }
            Tok::Gte => {
                let v = self.expect_scalar_value()?;
                Ok((CmpOp::Gte, v))
            }
            Tok::Lt => {
                let v = self.expect_scalar_value()?;
                Ok((CmpOp::Lt, v))
            }
            Tok::Lte => {
                let v = self.expect_scalar_value()?;
                Ok((CmpOp::Lte, v))
            }
            other => bail!("unsupported comparison operator: {:?}", other),
        }
    }

    fn expect_scalar_value(&mut self) -> Result<String> {
        match self.next() {
            Some(Tok::Str { value: s, .. }) | Some(Tok::Word(s)) => Ok(s.clone()),
            other => bail!("expected scalar value, got {:?}", other),
        }
    }
}

fn glob_pattern_to_regex(raw: &str) -> String {
    let mut re = String::with_capacity(raw.len() + 12);
    re.push_str("(?s)^");
    for ch in raw.chars() {
        match ch {
            '*' => re.push_str(".*"),
            '?' => re.push('.'),
            other => re.push_str(&regex::escape(&other.to_string())),
        }
    }
    re.push('$');
    re
}

fn wildcard_or_eq(raw: &str) -> (CmpOp, String) {
    if !raw.contains('*') && !raw.contains('?') {
        return (CmpOp::Eq, raw.to_string());
    }
    if raw == "*" {
        return (CmpOp::Neq, String::new());
    }
    if raw.len() >= 2
        && raw.starts_with('*')
        && raw.ends_with('*')
        && !raw[1..raw.len() - 1].contains('*')
        && !raw[1..raw.len() - 1].contains('?')
    {
        return (CmpOp::ContainsIgnoreCase, raw[1..raw.len() - 1].to_string());
    }
    (CmpOp::RegexIgnoreCase, glob_pattern_to_regex(raw))
}

fn wildcard_to_filter(field: String, raw: &str, negated: bool) -> FilterExpr {
    if !raw.contains('*') && !raw.contains('?') {
        return FilterExpr::Compare {
            field,
            op: if negated { CmpOp::Neq } else { CmpOp::Eq },
            value: raw.to_string(),
        };
    }
    if raw == "*" {
        return FilterExpr::Compare {
            field,
            op: if negated { CmpOp::Eq } else { CmpOp::Neq },
            value: String::new(),
        };
    }
    let (op, value) = wildcard_or_eq(raw);
    let positive = FilterExpr::Compare { field, op, value };
    if negated {
        FilterExpr::Not(Box::new(positive))
    } else {
        positive
    }
}

/// `CONTAINS`, `STARTSWITH` and `ENDSWITH` ignore case, as they do in a search
/// (`nanosiem-search` `adapter.rs`), so a real-time rule finds what the same search finds
/// (NAN-6343). [`FilterParser::parse_op_and_rhs`] gives `Contains` and `Regex` for these three only.
/// Inside `elem(...)` they still look at case, in rules and in searches.
fn ignoring_case(op: CmpOp) -> CmpOp {
    match op {
        CmpOp::Contains => CmpOp::ContainsIgnoreCase,
        CmpOp::Regex => CmpOp::RegexIgnoreCase,
        other => other,
    }
}

fn is_comparison_tok(tok: &Tok) -> bool {
    matches!(tok, Tok::Eq | Tok::Neq | Tok::Gt | Tok::Gte | Tok::Lt | Tok::Lte)
}

fn is_word_cmp_op(word: &str) -> bool {
    word.eq_ignore_ascii_case("contains")
        || word.eq_ignore_ascii_case("icontains")
        || word.eq_ignore_ascii_case("startswith")
        || word.eq_ignore_ascii_case("istartswith")
        || word.eq_ignore_ascii_case("endswith")
        || word.eq_ignore_ascii_case("iendswith")
        || word.eq_ignore_ascii_case("like")
        || word.eq_ignore_ascii_case("ilike")
        || word.eq_ignore_ascii_case("matches")
}

pub(crate) fn sql_like_to_regex(pattern: &str) -> String {
    let mut out = String::from("(?s)^");
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(&next) = chars.peek() {
                    if matches!(next, '%' | '_' | '\\') {
                        chars.next();
                        out.push_str(&regex::escape(&next.to_string()));
                    } else {
                        out.push_str(r"\\");
                    }
                } else {
                    out.push_str(r"\\");
                }
            }
            '%' => out.push_str(".*"),
            '_' => out.push('.'),
            other => out.push_str(&regex::escape(&other.to_string())),
        }
    }
    out.push('$');
    out
}

fn parse_stages_with_ctx(
    segment: &str,
    has_prior_risk: &mut bool,
    where_fallback_idx: &mut usize,
) -> Result<Vec<PipeStage>> {
    let (cmd, rest) = split_first_word(segment);
    if cmd.eq_ignore_ascii_case("eval") {
        return parse_eval_stages(rest);
    }
    if cmd.eq_ignore_ascii_case("risk") {
        let stages = parse_risk_stages(rest, *has_prior_risk)?;
        *has_prior_risk = true;
        return Ok(stages);
    }
    if cmd.eq_ignore_ascii_case("where") || cmd.eq_ignore_ascii_case("search") {
        let is_where = cmd.eq_ignore_ascii_case("where");
        let mode = if is_where {
            QuotedLhsMode::Where
        } else {
            QuotedLhsMode::Search
        };
        let mut helper_idx = *where_fallback_idx;
        let parsed = parse_filter_expr_with_field_cmps_mode(rest, &mut helper_idx, mode);
        if let Ok((expr, field_cmps)) = &parsed {
            if !field_cmps.is_empty()
                && !(is_where && (filter_needs_eval_expr(expr) || text_has_native_eval_call(rest)))
            {
                *where_fallback_idx = helper_idx;
                let mut out = field_cmps.clone();
                out.push(PipeStage::Where(expr.clone()));
                return Ok(out);
            }
        }
        match parsed.map(|(expr, _)| expr) {
            // R2 parity C2/C3: the filter grammar happily reads `isnull(x)` as a keyword and
            // `a/b > 5` as a field named `a/b`, which match nothing. In `| where`, send those to
            // the expression path instead.
            Ok(expr)
                if !(is_where
                    && (filter_needs_eval_expr(&expr) || text_has_native_eval_call(rest))) =>
            {
                return Ok(vec![PipeStage::Where(expr)])
            }
            Ok(expr) => {
                if let Ok(eval_expr) = parse_eval_expr(rest) {
                    if eval_expr_has_arithmetic_or_call(&eval_expr)
                        && eval_expr.validate_native_functions().is_ok()
                    {
                        let col = format!("__nano_where_{}", *where_fallback_idx);
                        *where_fallback_idx += 1;
                        let bool_str_expr = EvalExpr::FuncCall {
                            name: "if".to_string(),
                            args: vec![
                                eval_expr,
                                EvalExpr::StrLit("true".to_string()),
                                EvalExpr::StrLit("false".to_string()),
                            ],
                        };
                        return Ok(vec![
                            PipeStage::Eval {
                                target: col.clone(),
                                expr: bool_str_expr,
                            },
                            PipeStage::Where(FilterExpr::Compare {
                                field: col,
                                op: CmpOp::Eq,
                                value: "true".to_string(),
                            }),
                        ]);
                    }
                }
                return Ok(vec![PipeStage::Where(expr)]);
            }
            Err(filter_err) => {
                // Support function-based boolean `| where` expressions (e.g. `lower(process.name)="cmd.exe"`,
                // `len(process.cmd_line) > 500`, `isnotnull(user.name)`) by lowering cleanly to `Eval + Where`
                // so Tier-0, Gear-1, and Gear-2 DuckDB all share identical semantics (NAN-6073).
                let eval_parsed = parse_eval_expr(rest);
                if let Err(ref eval_err) = eval_parsed {
                    // Surface the size limit instead of the unrelated filter parse error.
                    if eval_err.to_string().contains("the maximum is") {
                        return Err(anyhow::anyhow!("{eval_err}"));
                    }
                }
                if let Ok(eval_expr) = eval_parsed {
                    eval_expr.validate_native_functions()?;
                    let col = format!("__nano_where_{}", *where_fallback_idx);
                    *where_fallback_idx += 1;
                    let bool_str_expr = EvalExpr::FuncCall {
                        name: "if".to_string(),
                        args: vec![
                            eval_expr,
                            EvalExpr::StrLit("true".to_string()),
                            EvalExpr::StrLit("false".to_string()),
                        ],
                    };
                    return Ok(vec![
                        PipeStage::Eval {
                            target: col.clone(),
                            expr: bool_str_expr,
                        },
                        PipeStage::Where(FilterExpr::Compare {
                            field: col,
                            op: CmpOp::Eq,
                            value: "true".to_string(),
                        }),
                    ]);
                }
                return Err(filter_err);
            }
        }
    }
    Ok(vec![parse_stage(segment)?])
}

/// True when `text` calls a native eval function (`isnull(x)`, `len(y)`) outside quotes and
/// regex literals. The filter grammar reads `isnull(val)` as the keywords `isnull` AND `val`
/// (R2 parity C2), so a `| where` like that must take the expression path.
fn text_has_native_eval_call(text: &str) -> bool {
    let b = text.as_bytes();
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    let mut in_regex = false;
    while i < b.len() {
        let c = b[i];
        if let Some(q) = quote {
            if c == b'\\' {
                i += 2;
                continue;
            }
            if c == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if in_regex {
            if c == b'\\' {
                i += 2;
                continue;
            }
            if c == b'/' {
                in_regex = false;
            }
            i += 1;
            continue;
        }
        match c {
            b'"' | b'\'' => quote = Some(c),
            b'/' if {
                let prefix = &b[..i];
                let trimmed_end = prefix
                    .iter()
                    .rposition(|x| !x.is_ascii_whitespace())
                    .map(|idx| &prefix[..=idx]);
                matches!(
                    trimmed_end.and_then(|s| s.last()),
                    Some(b'=' | b'~')
                ) || trimmed_end.is_some_and(|s| s.ends_with(b"<>"))
            } =>
            {
                in_regex = true
            }
            b'(' => {
                let mut j = i;
                while j > 0 && (b[j - 1].is_ascii_alphanumeric() || b[j - 1] == b'_') {
                    j -= 1;
                }
                if j < i {
                    let name = &text[j..i];
                    let lower = name.to_ascii_lowercase();
                    if !matches!(lower.as_str(), "in" | "not" | "and" | "or" | "elem")
                        && is_native_eval_function(&lower)
                    {
                        return true;
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}

/// True when `eval_expr` actually contains an arithmetic operator or a function call
/// (NAN-6244 Fable R2 P2-3). Prevents `parse_stages_with_ctx` from replacing an already-parsed
/// `FilterExpr::Compare` on a quoted slash-bearing vendor field (`| where "unmapped.k8s/replicas" > 1`
/// or `| where "unmapped.labels.k8s-pod/app" = 200`) with an `EvalExpr::StrLit` comparison while
/// still lowering real arithmetic (`bytes/div > 10`) and calls (`isnull(x)`).
fn eval_expr_has_arithmetic_or_call(expr: &EvalExpr) -> bool {
    match expr {
        EvalExpr::FuncCall { .. } => true,
        EvalExpr::Unary { expr, .. } => eval_expr_has_arithmetic_or_call(expr),
        EvalExpr::Binary { op, left, right } => {
            matches!(
                op,
                BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod
            ) || eval_expr_has_arithmetic_or_call(left)
                || eval_expr_has_arithmetic_or_call(right)
        }
        EvalExpr::Field(_) | EvalExpr::StrLit(_) | EvalExpr::NumLit(_) | EvalExpr::BoolLit(_) => {
            false
        }
    }
}

/// True when a `| where` filter parse is really an expression: a keyword that is a function
/// call (`isnull(x)`) or a field name with arithmetic in it (`a/b`, `a+b`) (R2 parity C2/C3).
fn filter_needs_eval_expr(expr: &FilterExpr) -> bool {
    match expr {
        FilterExpr::Keyword(k) => {
            let k = k.trim();
            k.contains('(') && k.ends_with(')')
        }
        // R2 review P1-7: dotted label paths such as `unmapped.kubernetes.io/hostname` contain
        // `/` too. Only read the field as arithmetic when the comparison is numeric.
        FilterExpr::Compare { field, op, value } => {
            let numeric = matches!(op, CmpOp::Gt | CmpOp::Gte | CmpOp::Lt | CmpOp::Lte)
                || value.trim().parse::<f64>().is_ok();
            field.contains('(') || (numeric && field.contains(['/', '+', '*', '%']))
        }
        FilterExpr::And(cs) | FilterExpr::Or(cs) => cs.iter().any(filter_needs_eval_expr),
        FilterExpr::Not(inner) => filter_needs_eval_expr(inner),
        FilterExpr::ArrayElemMatch { .. } | FilterExpr::InSet { .. } | FilterExpr::True => false,
    }
}

const RISK_PARAM_KEYS: &[&str] = &[
    "threat_object_type",
    "threat_object",
    "entity_type",
    "message",
    "entity",
    "factor",
    "reason",
    "weight",
    "score",
    "field",
    "type",
];

fn split_risk_params(rest: &str) -> Result<Vec<(String, String)>> {
    let bytes = rest.as_bytes();
    let mut markers: Vec<(String, usize, usize)> = Vec::new();
    let mut i = 0usize;
    let mut in_quote: Option<u8> = None;
    let mut paren_depth = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => {
                in_quote = Some(b);
                i += 1;
                continue;
            }
            b'(' => {
                paren_depth += 1;
                i += 1;
                continue;
            }
            b')' => {
                paren_depth = paren_depth.saturating_sub(1);
                i += 1;
                continue;
            }
            _ => {}
        }

        if paren_depth == 0 && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
            let rem = &rest[i..];
            let mut matched = None;
            for &key in RISK_PARAM_KEYS {
                let klen = key.len();
                if rem.len() > klen
                    && rem.is_char_boundary(klen)
                    && rem[..klen].eq_ignore_ascii_case(key)
                    && rem.as_bytes()[klen] == b'='
                    && rem.as_bytes().get(klen + 1) != Some(&b'=')
                {
                    matched = Some((key, i, i + klen + 1));
                    break;
                }
            }
            if let Some((key, key_start, val_start)) = matched {
                markers.push((key.to_string(), key_start, val_start));
                i = val_start;
                continue;
            }
        }
        i += 1;
    }

    if in_quote.is_some() {
        bail!("unterminated string literal in `risk` stage");
    }
    if paren_depth != 0 {
        bail!("unbalanced parentheses in `risk` stage");
    }
    if markers.is_empty() {
        bail!("`risk` requires `score=<expr>`");
    }
    if !rest[..markers[0].1].trim().is_empty() {
        bail!(
            "unexpected leading token `{}` in `risk` stage",
            rest[..markers[0].1].trim()
        );
    }

    let mut out = Vec::with_capacity(markers.len());
    for idx in 0..markers.len() {
        let (ref key, _, val_start) = markers[idx];
        let val_end = markers
            .get(idx + 1)
            .map(|(_, next_start, _)| *next_start)
            .unwrap_or(rest.len());
        let val = rest[val_start..val_end].trim();
        if val.is_empty() {
            bail!("missing value for `risk` parameter `{key}=`");
        }
        out.push((key.clone(), val.to_string()));
    }
    Ok(out)
}

fn parse_risk_stages(rest: &str, has_prior_risk: bool) -> Result<Vec<PipeStage>> {
    let params = split_risk_params(rest)?;
    let mut score_expr: Option<EvalExpr> = None;
    let mut entity_expr: Option<EvalExpr> = None;
    let mut entity_type_expr: Option<EvalExpr> = None;
    let mut factor_expr: Option<EvalExpr> = None;
    let mut weight_expr: Option<EvalExpr> = None;
    let mut threat_object_expr: Option<EvalExpr> = None;
    let mut threat_object_type_expr: Option<EvalExpr> = None;

    for (key, raw_val) in params {
        match key.as_str() {
            "score" => {
                if score_expr.is_some() {
                    bail!("duplicate `score=` parameter in `risk` stage");
                }
                score_expr = Some(parse_eval_expr(&raw_val)?);
            }
            "entity" | "field" => {
                if entity_expr.is_some() {
                    bail!("duplicate `entity=` parameter in `risk` stage");
                }
                entity_expr = Some(parse_eval_expr(&raw_val)?);
            }
            "entity_type" => {
                entity_type_expr = Some(parse_eval_expr(&raw_val)?);
            }
            "factor" | "type" | "reason" | "message" => {
                if factor_expr.is_some() {
                    bail!("duplicate `factor=` parameter in `risk` stage");
                }
                factor_expr = Some(parse_eval_expr(&raw_val)?);
            }
            "weight" => {
                let expr = parse_eval_expr(&raw_val)?;
                let literal_weight = match &expr {
                    EvalExpr::NumLit(w) => Some(*w),
                    EvalExpr::Unary {
                        op: UnaryOp::Neg,
                        expr: inner,
                    } => match inner.as_ref() {
                        EvalExpr::NumLit(w) => Some(-*w),
                        _ => None,
                    },
                    _ => None,
                };
                if let Some(w) = literal_weight {
                    if !(0.0..=1.0).contains(&w) {
                        bail!("`risk` weight must be between 0.0 and 1.0, got {w}");
                    }
                }
                weight_expr = Some(expr);
            }
            "threat_object" => {
                threat_object_expr = Some(parse_eval_expr(&raw_val)?);
            }
            "threat_object_type" => {
                threat_object_type_expr = Some(parse_eval_expr(&raw_val)?);
            }
            other => bail!("unsupported `risk` parameter `{other}`"),
        }
    }

    let score = score_expr.ok_or_else(|| anyhow!("`risk` requires `score=<expr>`"))?;
    let mut stages = Vec::with_capacity(6);

    let clamped_score = if has_prior_risk {
        let added = EvalExpr::Binary {
            op: BinOp::Add,
            left: Box::new(EvalExpr::FuncCall {
                name: "coalesce".to_string(),
                args: vec![
                    EvalExpr::Field("raw_risk_score".to_string()),
                    EvalExpr::NumLit(0.0),
                ],
            }),
            right: Box::new(EvalExpr::FuncCall {
                name: "tonumber".to_string(),
                args: vec![score.clone()],
            }),
        };
        EvalExpr::FuncCall {
            name: "if".to_string(),
            args: vec![
                EvalExpr::FuncCall {
                    name: "isnull".to_string(),
                    args: vec![score],
                },
                EvalExpr::Field("raw_risk_score".to_string()),
                EvalExpr::FuncCall {
                    name: "max".to_string(),
                    args: vec![
                        EvalExpr::NumLit(0.0),
                        EvalExpr::FuncCall {
                            name: "min".to_string(),
                            args: vec![EvalExpr::NumLit(100.0), added],
                        },
                    ],
                },
            ],
        }
    } else if let EvalExpr::NumLit(n) = score {
        EvalExpr::NumLit(n.clamp(0.0, 100.0))
    } else {
        EvalExpr::FuncCall {
            name: "if".to_string(),
            args: vec![
                EvalExpr::FuncCall {
                    name: "isnull".to_string(),
                    args: vec![score.clone()],
                },
                EvalExpr::FuncCall {
                    name: "null".to_string(),
                    args: Vec::new(),
                },
                EvalExpr::FuncCall {
                    name: "max".to_string(),
                    args: vec![
                        EvalExpr::NumLit(0.0),
                        EvalExpr::FuncCall {
                            name: "min".to_string(),
                            args: vec![
                                EvalExpr::NumLit(100.0),
                                EvalExpr::FuncCall {
                                    name: "tonumber".to_string(),
                                    args: vec![score],
                                },
                            ],
                        },
                    ],
                },
            ],
        }
    };

    stages.push(PipeStage::Eval {
        target: "raw_risk_score".to_string(),
        expr: clamped_score,
    });
    stages.push(PipeStage::Eval {
        target: "risk_score".to_string(),
        expr: EvalExpr::FuncCall {
            name: "if".to_string(),
            args: vec![
                EvalExpr::FuncCall {
                    name: "isnull".to_string(),
                    args: vec![EvalExpr::Field("raw_risk_score".to_string())],
                },
                EvalExpr::FuncCall {
                    name: "null".to_string(),
                    args: Vec::new(),
                },
                EvalExpr::FuncCall {
                    name: "tonumber".to_string(),
                    args: vec![EvalExpr::Field("raw_risk_score".to_string())],
                },
            ],
        },
    });

    if let Some(ent) = entity_expr {
        let field_hint = match &ent {
            EvalExpr::Field(f) => Some(f.clone()),
            _ => None,
        };
        stages.push(PipeStage::Eval {
            target: "risk_entity".to_string(),
            expr: EvalExpr::FuncCall {
                name: "coalesce".to_string(),
                args: vec![ent, EvalExpr::StrLit("unknown".to_string())],
            },
        });
        if let Some(field_name) = field_hint {
            stages.push(PipeStage::Eval {
                target: "risk_entity_field".to_string(),
                expr: EvalExpr::StrLit(field_name),
            });
        }
    } else if !has_prior_risk {
        stages.push(PipeStage::Eval {
            target: "risk_entity".to_string(),
            expr: EvalExpr::StrLit("unknown".to_string()),
        });
    }

    if let Some(et) = entity_type_expr {
        stages.push(PipeStage::Eval {
            target: "risk_entity_type".to_string(),
            expr: et,
        });
    }

    let factor = factor_expr.unwrap_or_else(|| EvalExpr::StrLit("risk_assigned".to_string()));
    let risk_factors_expr = if has_prior_risk {
        // Accumulate across chained `| risk` stages using ASCII Unit Separator (`\u{1f}`),
        // skipping empty/null prior or new factors so Tier-0, Gear-1, and Gear-2 DuckDB all
        // preserve every factor identically (NAN-6078 F-07).
        EvalExpr::FuncCall {
            name: "if".to_string(),
            args: vec![
                EvalExpr::FuncCall {
                    name: "isnull".to_string(),
                    args: vec![EvalExpr::Field("risk_factors".to_string())],
                },
                factor.clone(),
                EvalExpr::FuncCall {
                    name: "if".to_string(),
                    args: vec![
                        EvalExpr::FuncCall {
                            name: "isnull".to_string(),
                            args: vec![factor.clone()],
                        },
                        EvalExpr::Field("risk_factors".to_string()),
                        EvalExpr::FuncCall {
                            name: "concat".to_string(),
                            args: vec![
                                EvalExpr::Field("risk_factors".to_string()),
                                EvalExpr::StrLit("\u{1f}".to_string()),
                                factor,
                            ],
                        },
                    ],
                },
            ],
        }
    } else {
        factor
    };
    stages.push(PipeStage::Eval {
        target: "risk_factors".to_string(),
        expr: risk_factors_expr,
    });

    if let Some(w) = weight_expr {
        stages.push(PipeStage::Eval {
            target: "risk_weight".to_string(),
            expr: EvalExpr::FuncCall {
                name: "tonumber".to_string(),
                args: vec![w],
            },
        });
    }
    if let Some(to) = threat_object_expr {
        stages.push(PipeStage::Eval {
            target: "risk_threat_object".to_string(),
            expr: to,
        });
    }
    if let Some(tot) = threat_object_type_expr {
        stages.push(PipeStage::Eval {
            target: "risk_threat_object_type".to_string(),
            expr: tot,
        });
    }

    Ok(stages)
}

fn parse_stage(segment: &str) -> Result<PipeStage> {
    let (cmd, rest) = split_first_word(segment);
    match cmd.to_ascii_lowercase().as_str() {
        "where" => {
            let mut idx = 0usize;
            let (expr, field_cmps) =
                parse_filter_expr_with_field_cmps_mode(rest, &mut idx, QuotedLhsMode::Where)?;
            if !field_cmps.is_empty() {
                bail!(
                    "`field > other_field` compares two fields and needs the query pipeline; \
                     quote the right side to compare with text"
                );
            }
            Ok(PipeStage::Where(expr))
        }
        "search" => Ok(PipeStage::Where(parse_filter_expr(rest)?)),
        "rename" => parse_rename_stage(rest),
        "eval" => parse_eval_stage(rest),
        "stats" => parse_stats_stage(rest, false),
        "eventstats" => parse_stats_stage(rest, true),
        "timechart" => parse_timechart_stage(rest),
        "top" => parse_top_stage(rest),
        "rare" => parse_rare_stage(rest),
        "dedup" => parse_dedup_stage(rest),
        "prevalence" => parse_prevalence_stage(rest),
        "sort" => parse_sort_stage(rest),
        "head" | "limit" => {
            let n = rest
                .trim()
                .parse::<usize>()
                .map_err(|_| anyhow!("invalid head limit `{rest}`"))?;
            Ok(PipeStage::Head(n))
        }
        "table" => {
            let cols: Vec<String> = split_quoted_tokens(rest, true)
                .into_iter()
                .map(|s| unquote_double_quoted_field_arg(&s))
                .filter(|s| !s.is_empty())
                .collect();
            if cols.is_empty() {
                bail!("`table` requires at least one column");
            }
            Ok(PipeStage::Table(cols))
        }
        "fields" => {
            let trimmed = rest.trim();
            let (keep, body) = if let Some(after) = trimmed.strip_prefix('-') {
                (false, after.trim())
            } else if let Some(after) = trimmed.strip_prefix('+') {
                (true, after.trim())
            } else {
                (true, trimmed)
            };
            let cols: Vec<String> = split_quoted_tokens(body, true)
                .into_iter()
                .map(|s| unquote_double_quoted_field_arg(&s))
                .filter(|s| !s.is_empty())
                .collect();
            if cols.is_empty() {
                bail!("`fields` requires at least one column");
            }
            if keep {
                Ok(PipeStage::Table(cols))
            } else {
                Ok(PipeStage::DropColumns(cols))
            }
        }
        "fillnull" => parse_fillnull_stage(rest),
        "bin" => parse_bin_stage(rest),
        "rex" => parse_rex_stage(rest),
        "join" => parse_join_stage(rest),
        "asof_join" | "asofjoin" => parse_asof_join_stage(rest),
        other => bail!("unsupported nPL command `{other}`"),
    }
}

fn split_first_word(s: &str) -> (&str, &str) {
    let trimmed = s.trim();
    match trimmed.find(char::is_whitespace) {
        Some(idx) => (&trimmed[..idx], trimmed[idx..].trim()),
        None => (trimmed, ""),
    }
}

fn parse_rename_stage(rest: &str) -> Result<PipeStage> {
    let mut pairs = Vec::new();
    for item in rest.split(',') {
        let tokens: Vec<&str> = item.split_whitespace().collect();
        if tokens.len() != 3 || !tokens[1].eq_ignore_ascii_case("as") {
            bail!("invalid rename clause `{item}`; expected `old as new`");
        }
        pairs.push((
            strip_quotes(tokens[0]).to_string(),
            strip_quotes(tokens[2]).to_string(),
        ));
    }
    if pairs.is_empty() {
        bail!("`rename` requires at least one `old as new` pair");
    }
    Ok(PipeStage::Rename(pairs))
}

fn split_top_level_commas(input: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    let mut in_quote: Option<char> = None;
    let mut paren_depth = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if let Some(q) = in_quote {
            cur.push(ch);
            if ch == '\\' && i + 1 < chars.len() {
                i += 1;
                cur.push(chars[i]);
            } else if ch == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        match ch {
            '"' | '\'' => {
                in_quote = Some(ch);
                cur.push(ch);
            }
            '(' => {
                paren_depth += 1;
                cur.push(ch);
            }
            ')' => {
                paren_depth = paren_depth.saturating_sub(1);
                cur.push(ch);
            }
            ',' if paren_depth == 0 => {
                parts.push(std::mem::take(&mut cur));
            }
            _ => cur.push(ch),
        }
        i += 1;
    }
    parts.push(cur);
    parts
}

fn parse_eval_stages(rest: &str) -> Result<Vec<PipeStage>> {
    let mut out = Vec::new();
    for part in split_top_level_commas(rest) {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        // f019: refuse before parsing the excess assignments, not after.
        if out.len() >= MAX_EVAL_ASSIGNMENTS_PER_STAGE {
            bail!(
                "`eval` has more than {MAX_EVAL_ASSIGNMENTS_PER_STAGE} assignments; \
                 split them across eval stages"
            );
        }
        out.push(parse_eval_stage(trimmed)?);
    }
    if out.is_empty() {
        bail!("`eval` requires at least one `field = expr` assignment");
    }
    Ok(out)
}

fn parse_eval_stage(rest: &str) -> Result<PipeStage> {
    let eq_idx = rest
        .find('=')
        .ok_or_else(|| anyhow!("`eval` requires `field = expr`"))?;
    let target = rest[..eq_idx].trim().to_string();
    let expr_str = rest[eq_idx + 1..].trim();
    if target.is_empty() || expr_str.is_empty() {
        bail!("invalid eval stage `{rest}`");
    }
    let expr = parse_eval_expr(expr_str)?;
    expr.validate_native_functions()?;
    Ok(PipeStage::Eval { target, expr })
}

fn tokenize_eval(input: &str) -> Result<Vec<Tok>> {
    let mut toks = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch.is_whitespace() {
            i += 1;
            continue;
        }
        match ch {
            '(' => {
                toks.push(Tok::LParen);
                i += 1;
            }
            ')' => {
                toks.push(Tok::RParen);
                i += 1;
            }
            ',' => {
                toks.push(Tok::Comma);
                i += 1;
            }
            '+' => {
                toks.push(Tok::Plus);
                i += 1;
            }
            '-' => {
                toks.push(Tok::Minus);
                i += 1;
            }
            '*' => {
                toks.push(Tok::Star);
                i += 1;
            }
            '/' => {
                toks.push(Tok::Slash);
                i += 1;
            }
            '%' => {
                toks.push(Tok::Percent);
                i += 1;
            }
            '=' => {
                if chars.get(i + 1) == Some(&'=') {
                    toks.push(Tok::Eq);
                    i += 2;
                } else {
                    toks.push(Tok::Eq);
                    i += 1;
                }
            }
            '!' => {
                if chars.get(i + 1) == Some(&'=') {
                    toks.push(Tok::Neq);
                    i += 2;
                } else {
                    toks.push(Tok::NotBang);
                    i += 1;
                }
            }
            '<' => {
                if chars.get(i + 1) == Some(&'=') {
                    toks.push(Tok::Lte);
                    i += 2;
                } else if chars.get(i + 1) == Some(&'>') {
                    toks.push(Tok::Neq);
                    i += 2;
                } else {
                    toks.push(Tok::Lt);
                    i += 1;
                }
            }
            '>' => {
                if chars.get(i + 1) == Some(&'=') {
                    toks.push(Tok::Gte);
                    i += 2;
                } else {
                    toks.push(Tok::Gt);
                    i += 1;
                }
            }
            '&' => {
                if chars.get(i + 1) == Some(&'&') {
                    toks.push(Tok::AndAnd);
                    i += 2;
                } else {
                    bail!("unexpected `&` in eval expression (use `&&` or `AND`)");
                }
            }
            '|' => {
                if chars.get(i + 1) == Some(&'|') {
                    toks.push(Tok::OrOr);
                    i += 2;
                } else {
                    bail!("unexpected `|` in eval expression (use `||` or `OR`)");
                }
            }
            '.' if chars.get(i + 1).is_none_or(|c| !c.is_ascii_alphanumeric() && *c != '_') => {
                toks.push(Tok::Dot);
                i += 1;
            }
            '"' | '\'' => {
                let q = ch;
                let close = scan_npl_quoted_end_chars(&chars, i);
                if close >= chars.len() {
                    bail!("unterminated string in eval");
                }
                let s = decode_npl_quoted_chars(&chars[i + 1..close], q);
                i = close + 1;
                toks.push(Tok::Str {
                    value: s,
                    double_quoted: q == '"',
                });
            }
            _ => {
                let start = i;
                while i < chars.len()
                    && !chars[i].is_whitespace()
                    && !matches!(
                        chars[i],
                        '(' | ')'
                            | ','
                            | '+'
                            | '-'
                            | '*'
                            | '/'
                            | '%'
                            | '='
                            | '!'
                            | '<'
                            | '>'
                            | '&'
                            | '|'
                            | '"'
                            | '\''
                    )
                {
                    i += 1;
                }
                if i == start {
                    bail!("unexpected character `{}` in eval expression", chars[start]);
                }
                toks.push(Tok::Word(chars[start..i].iter().collect()));
            }
        }
    }
    Ok(toks)
}

fn parse_eval_expr(input: &str) -> Result<EvalExpr> {
    let toks = tokenize_eval(input)?;
    // Count operators before building the tree: every one adds a level to a left-deep chain,
    // and the tree is walked (and dropped) recursively.
    let operators = toks
        .iter()
        .filter(|t| match t {
            Tok::Eq
            | Tok::Neq
            | Tok::RegexEq
            | Tok::ContainsOp
            | Tok::Gt
            | Tok::Gte
            | Tok::Lt
            | Tok::Lte
            | Tok::NotBang
            | Tok::AndAnd
            | Tok::OrOr
            | Tok::Plus
            | Tok::Minus
            | Tok::Star
            | Tok::Slash
            | Tok::Percent
            | Tok::Dot => true,
            Tok::Word(w) => {
                w.eq_ignore_ascii_case("AND")
                    || w.eq_ignore_ascii_case("OR")
                    || w.eq_ignore_ascii_case("NOT")
                    || w.eq_ignore_ascii_case("XOR")
                    || w.eq_ignore_ascii_case("CONTAINS")
                    || w.eq_ignore_ascii_case("LIKE")
                    || w.eq_ignore_ascii_case("ILIKE")
                    || w.eq_ignore_ascii_case("IN")
            }
            _ => false,
        })
        .count();
    if operators > MAX_EVAL_OPERATORS {
        bail!(
            "expression has {operators} operators; the maximum is {MAX_EVAL_OPERATORS} (use IN (...) or split it across eval stages)"
        );
    }
    let mut pos = 0;
    let expr = parse_eval_or(&toks, &mut pos, 0)?;
    if pos < toks.len() {
        bail!("unexpected token in eval expression: {:?}", toks[pos]);
    }
    Ok(expr)
}

fn check_eval_depth(depth: usize) -> Result<()> {
    if depth >= MAX_PARSE_DEPTH {
        bail!("eval expression exceeds maximum nesting depth ({MAX_PARSE_DEPTH})");
    }
    Ok(())
}

fn parse_eval_or(toks: &[Tok], pos: &mut usize, depth: usize) -> Result<EvalExpr> {
    let mut left = parse_eval_and(toks, pos, depth)?;
    while let Some(tok) = toks.get(*pos) {
        let is_or = matches!(tok, Tok::OrOr)
            || matches!(tok, Tok::Word(w) if w.eq_ignore_ascii_case("OR"));
        if !is_or {
            break;
        }
        *pos += 1;
        let right = parse_eval_and(toks, pos, depth)?;
        left = EvalExpr::Binary {
            op: BinOp::Or,
            left: Box::new(left),
            right: Box::new(right),
        };
    }
    Ok(left)
}

fn parse_eval_and(toks: &[Tok], pos: &mut usize, depth: usize) -> Result<EvalExpr> {
    let mut left = parse_eval_not(toks, pos, depth)?;
    while let Some(tok) = toks.get(*pos) {
        let is_and = matches!(tok, Tok::AndAnd)
            || matches!(tok, Tok::Word(w) if w.eq_ignore_ascii_case("AND"));
        if !is_and {
            break;
        }
        *pos += 1;
        let right = parse_eval_not(toks, pos, depth)?;
        left = EvalExpr::Binary {
            op: BinOp::And,
            left: Box::new(left),
            right: Box::new(right),
        };
    }
    Ok(left)
}

fn parse_eval_not(toks: &[Tok], pos: &mut usize, depth: usize) -> Result<EvalExpr> {
    if matches!(toks.get(*pos), Some(Tok::NotBang))
        || matches!(toks.get(*pos), Some(Tok::Word(w)) if w.eq_ignore_ascii_case("NOT") && !matches!(toks.get(*pos + 1), Some(Tok::LParen)))
    {
        check_eval_depth(depth)?;
        *pos += 1;
        let inner = parse_eval_not(toks, pos, depth + 1)?;
        return Ok(EvalExpr::Unary {
            op: UnaryOp::Not,
            expr: Box::new(inner),
        });
    }
    parse_eval_cmp(toks, pos, depth)
}

fn parse_eval_cmp(toks: &[Tok], pos: &mut usize, depth: usize) -> Result<EvalExpr> {
    let mut left = parse_eval_add(toks, pos, depth)?;
    while let Some(tok) = toks.get(*pos) {
        let op = match tok {
            Tok::Eq => BinOp::Eq,
            Tok::Neq => BinOp::Neq,
            Tok::Lt => BinOp::Lt,
            Tok::Lte => BinOp::Lte,
            Tok::Gt => BinOp::Gt,
            Tok::Gte => BinOp::Gte,
            Tok::Word(w) if w.eq_ignore_ascii_case("CONTAINS") => BinOp::Contains,
            Tok::Word(w) if w.eq_ignore_ascii_case("LIKE") => BinOp::Like,
            _ => break,
        };
        *pos += 1;
        let right = parse_eval_add(toks, pos, depth)?;
        left = EvalExpr::Binary {
            op,
            left: Box::new(left),
            right: Box::new(right),
        };
    }
    Ok(left)
}

fn parse_eval_add(toks: &[Tok], pos: &mut usize, depth: usize) -> Result<EvalExpr> {
    let mut left = parse_eval_mul(toks, pos, depth)?;
    while let Some(tok) = toks.get(*pos) {
        let op = match tok {
            Tok::Plus => BinOp::Add,
            Tok::Minus => BinOp::Sub,
            _ => break,
        };
        *pos += 1;
        let right = parse_eval_mul(toks, pos, depth)?;
        left = EvalExpr::Binary {
            op,
            left: Box::new(left),
            right: Box::new(right),
        };
    }
    Ok(left)
}

fn parse_eval_mul(toks: &[Tok], pos: &mut usize, depth: usize) -> Result<EvalExpr> {
    let mut left = parse_eval_concat(toks, pos, depth)?;
    while let Some(tok) = toks.get(*pos) {
        let op = match tok {
            Tok::Star => BinOp::Mul,
            Tok::Slash => BinOp::Div,
            Tok::Percent => BinOp::Mod,
            _ => break,
        };
        *pos += 1;
        let right = parse_eval_concat(toks, pos, depth)?;
        left = EvalExpr::Binary {
            op,
            left: Box::new(left),
            right: Box::new(right),
        };
    }
    Ok(left)
}

fn parse_eval_concat(toks: &[Tok], pos: &mut usize, depth: usize) -> Result<EvalExpr> {
    let mut left = parse_eval_unary(toks, pos, depth)?;
    while matches!(toks.get(*pos), Some(Tok::Dot)) {
        *pos += 1;
        let right = parse_eval_unary(toks, pos, depth)?;
        left = EvalExpr::Binary {
            op: BinOp::Concat,
            left: Box::new(left),
            right: Box::new(right),
        };
    }
    Ok(left)
}

fn parse_eval_unary(toks: &[Tok], pos: &mut usize, depth: usize) -> Result<EvalExpr> {
    if matches!(toks.get(*pos), Some(Tok::Minus)) {
        check_eval_depth(depth)?;
        *pos += 1;
        let inner = parse_eval_unary(toks, pos, depth + 1)?;
        if let EvalExpr::NumLit(n) = inner {
            return Ok(EvalExpr::NumLit(-n));
        }
        return Ok(EvalExpr::Unary {
            op: UnaryOp::Neg,
            expr: Box::new(inner),
        });
    }
    parse_eval_atom(toks, pos, depth)
}

fn parse_eval_atom(toks: &[Tok], pos: &mut usize, depth: usize) -> Result<EvalExpr> {
    match toks.get(*pos) {
        Some(Tok::LParen) => {
            check_eval_depth(depth)?;
            *pos += 1;
            let e = parse_eval_or(toks, pos, depth + 1)?;
            if !matches!(toks.get(*pos), Some(Tok::RParen)) {
                bail!("expected `)` in eval");
            }
            *pos += 1;
            Ok(e)
        }
        Some(Tok::Str { value: s, .. }) => {
            *pos += 1;
            Ok(EvalExpr::StrLit(s.clone()))
        }
        Some(Tok::Word(w)) => {
            *pos += 1;
            if matches!(toks.get(*pos), Some(Tok::LParen)) {
                check_eval_depth(depth)?;
                *pos += 1;
                let mut args = Vec::new();
                if !matches!(toks.get(*pos), Some(Tok::RParen)) {
                    loop {
                        args.push(parse_eval_or(toks, pos, depth + 1)?);
                        if matches!(toks.get(*pos), Some(Tok::Comma)) {
                            *pos += 1;
                            continue;
                        }
                        break;
                    }
                }
                if !matches!(toks.get(*pos), Some(Tok::RParen)) {
                    bail!("expected `)` after function call `{w}`");
                }
                *pos += 1;
                Ok(EvalExpr::FuncCall {
                    name: w.clone(),
                    args,
                })
            } else if w.eq_ignore_ascii_case("true") {
                Ok(EvalExpr::BoolLit(true))
            } else if w.eq_ignore_ascii_case("false") {
                Ok(EvalExpr::BoolLit(false))
            } else if let Ok(n) = w.parse::<f64>() {
                Ok(EvalExpr::NumLit(n))
            } else {
                Ok(EvalExpr::Field(w.clone()))
            }
        }
        other => bail!("unexpected token in eval: {:?}", other),
    }
}

fn disambiguate_agg_aliases_against_by(aggs: &mut [AggSpec], by: &[String]) {
    if by.is_empty() {
        return;
    }
    let mut taken: HashSet<String> = by.iter().cloned().collect();
    for a in aggs.iter_mut() {
        if taken.contains(&a.alias) {
            let base = format!("{}()", a.alias);
            let mut candidate = base.clone();
            let mut n = 2usize;
            while !taken.insert(candidate.clone()) {
                candidate = format!("{base}_{n}");
                n += 1;
            }
            a.alias = candidate;
        } else {
            taken.insert(a.alias.clone());
        }
    }
}

fn parse_stats_stage(rest: &str, is_eventstats: bool) -> Result<PipeStage> {
    let (agg_part, by_part) = split_by_clause(rest);
    let mut aggs = parse_agg_list(agg_part)?;
    let by = parse_ident_list(by_part);
    if !is_eventstats {
        disambiguate_agg_aliases_against_by(&mut aggs, &by);
    }
    if is_eventstats {
        Ok(PipeStage::Eventstats { aggs, by })
    } else {
        Ok(PipeStage::Stats { aggs, by })
    }
}

fn parse_timechart_stage(rest: &str) -> Result<PipeStage> {
    let mut span_ms: i64 = 3_600_000; // default 1h
    let mut remaining = rest.trim();

    if let Some(after) = remaining
        .strip_prefix("span=")
        .or_else(|| remaining.strip_prefix("SPAN="))
    {
        let (dur_str, tail) = split_first_word(after);
        span_ms = parse_duration_ms(dur_str)?;
        remaining = tail;
    }

    let (agg_part, by_part) = split_by_clause(remaining);
    let mut aggs = parse_agg_list(agg_part)?;
    let by = parse_ident_list(by_part);
    disambiguate_agg_aliases_against_by(&mut aggs, &by);
    Ok(PipeStage::Timechart { span_ms, aggs, by })
}

fn parse_duration_ms(s: &str) -> Result<i64> {
    let s = s.trim();
    // R2 F4: checked multiply, so a huge span is a clean error instead of an overflow panic
    // (debug) or a wrapped, valid-looking span (release).
    let scaled = |v: &str, mult: i64| -> Result<i64> {
        let n = v.parse::<i64>()?;
        if n <= 0 {
            bail!("timechart span `{s}` must be positive");
        }
        n.checked_mul(mult)
            .ok_or_else(|| anyhow!("timechart span `{s}` is too large"))
    };
    if let Some(v) = s.strip_suffix("ms") {
        return scaled(v, 1);
    }
    if let Some(v) = s.strip_suffix('s') {
        return scaled(v, 1_000);
    }
    if let Some(v) = s.strip_suffix('m') {
        return scaled(v, 60_000);
    }
    if let Some(v) = s.strip_suffix('h') {
        return scaled(v, 3_600_000);
    }
    if let Some(v) = s.strip_suffix('d') {
        return scaled(v, 86_400_000);
    }
    bail!("unsupported timechart span `{s}` (expected e.g. 5m, 1h, 1d)")
}

fn split_by_clause(s: &str) -> (&str, &str) {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut i = 0;
    while i + 2 <= bytes.len() {
        match bytes[i] {
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            _ => {}
        }
        if depth == 0 && bytes[i..i + 2].eq_ignore_ascii_case(b"by") {
            let prev_ok = i == 0 || bytes[i - 1].is_ascii_whitespace();
            let next_ok = i + 2 == bytes.len() || bytes[i + 2].is_ascii_whitespace();
            if prev_ok && next_ok && s.is_char_boundary(i) && s.is_char_boundary(i + 2) {
                return (s[..i].trim(), s[i + 2..].trim());
            }
        }
        i += 1;
    }
    (s.trim(), "")
}

fn parse_agg_list(s: &str) -> Result<Vec<AggSpec>> {
    if s.is_empty() {
        bail!("expected at least one aggregation");
    }
    let mut specs = Vec::new();
    for raw_item in split_commas_top_level(s) {
        let item = raw_item.trim();
        if item.is_empty() {
            continue;
        }
        // Check for optional `as alias`
        let (fn_part, alias_opt) = split_as_alias(item);
        let func = parse_agg_func(fn_part.trim())?;
        let alias = alias_opt
            .map(|a| strip_quotes(a).to_string())
            .unwrap_or_else(|| AggSpec::default_alias(&func));
        specs.push(AggSpec { func, alias });
    }
    if specs.is_empty() {
        bail!("expected at least one aggregation");
    }
    Ok(specs)
}

fn split_commas_top_level(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut depth = 0usize;
    for (i, ch) in s.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                out.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&s[start..]);
    out
}

fn split_as_alias(s: &str) -> (&str, Option<&str>) {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut i = 0;
    while i + 2 <= bytes.len() {
        match bytes[i] {
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            _ => {}
        }
        if depth == 0 && bytes[i..i + 2].eq_ignore_ascii_case(b"as") {
            let prev_ok = i > 0 && bytes[i - 1].is_ascii_whitespace();
            let next_ok = i + 2 < bytes.len() && bytes[i + 2].is_ascii_whitespace();
            if prev_ok && next_ok && s.is_char_boundary(i) && s.is_char_boundary(i + 2) {
                return (s[..i].trim(), Some(s[i + 2..].trim()));
            }
        }
        i += 1;
    }
    (s, None)
}

fn parse_fillnull_stage(rest: &str) -> Result<PipeStage> {
    let mut value = "0".to_string();
    let mut fields = Vec::new();
    let mut chars = rest.trim().chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() || ch == ',' {
            chars.next();
            continue;
        }
        let mut tok = String::new();
        let mut in_q: Option<char> = None;
        while let Some(&c) = chars.peek() {
            if let Some(q) = in_q {
                chars.next();
                if c == '\\' {
                    if let Some(next_c) = chars.next() {
                        tok.push(next_c);
                    }
                } else if c == q {
                    in_q = None;
                } else {
                    tok.push(c);
                }
            } else if c == '"' || c == '\'' {
                chars.next();
                in_q = Some(c);
            } else if c.is_whitespace() || c == ',' {
                break;
            } else {
                chars.next();
                tok.push(c);
            }
        }
        if let Some(v) = tok
            .strip_prefix("value=")
            .or_else(|| tok.strip_prefix("VALUE="))
        {
            value = strip_quotes(v).to_string();
        } else if !tok.is_empty() {
            fields.push(strip_quotes(&tok).to_string());
        }
    }
    Ok(PipeStage::FillNull { value, fields })
}

fn parse_bin_stage(rest: &str) -> Result<PipeStage> {
    let mut span = BinSpec::TimeMs(3_600_000);
    let mut field: Option<String> = None;
    let mut alias: Option<String> = None;
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = tokens[i];
        if let Some(v) = tok
            .strip_prefix("span=")
            .or_else(|| tok.strip_prefix("SPAN="))
        {
            if let Ok(ms) = parse_duration_ms(v) {
                span = BinSpec::TimeMs(ms);
            } else if let Ok(num) = v.parse::<f64>() {
                if !num.is_finite() || num <= 0.0 {
                    bail!("`bin` numeric span `{v}` must be positive");
                }
                span = BinSpec::Numeric(num);
            } else {
                bail!("invalid bin span `{v}`");
            }
        } else if tok.eq_ignore_ascii_case("as") && i + 1 < tokens.len() {
            alias = Some(strip_quotes(tokens[i + 1]).to_string());
            i += 1;
        } else if field.is_none() {
            field = Some(strip_quotes(tok).to_string());
        }
        i += 1;
    }
    let field = field.unwrap_or_else(|| "event_time_ms".to_string());
    Ok(PipeStage::Bin { field, span, alias })
}

fn parse_rex_sed_expr(expr: &str) -> Option<(String, String)> {
    let rest = expr.strip_prefix('s')?;
    let mut chars = rest.chars();
    let delim = chars.next()?;
    let mut parts: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut escaped = false;
    for ch in chars {
        if escaped {
            if ch != delim {
                cur.push('\\');
            }
            cur.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == delim {
            parts.push(std::mem::take(&mut cur));
        } else {
            cur.push(ch);
        }
    }
    parts.push(cur);
    if parts.len() >= 2 {
        Some((parts[0].clone(), parts[1].clone()))
    } else {
        None
    }
}

fn parse_rex_stage(rest: &str) -> Result<PipeStage> {
    let mut field = "message".to_string();
    let mut mode_sed = false;
    let mut max_match = 1usize;
    let mut pattern_opt: Option<String> = None;
    let mut s = rest.trim();
    while !s.is_empty() {
        if s.starts_with('"') || s.starts_with('\'') {
            let quote = s.chars().next().unwrap();
            let mut out = String::new();
            let mut escaped = false;
            let mut end_idx = s.len();
            for (idx, ch) in s[1..].char_indices() {
                if escaped {
                    if ch != quote && ch != '\\' {
                        out.push('\\');
                    }
                    out.push(ch);
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == quote {
                    end_idx = 1 + idx + ch.len_utf8();
                    break;
                } else {
                    out.push(ch);
                }
            }
            pattern_opt = Some(out);
            s = s[end_idx..].trim();
        } else {
            let (tok, tail) = split_first_word(s);
            let lower = tok.to_ascii_lowercase();
            if let Some(v) = tok
                .strip_prefix("field=")
                .or_else(|| tok.strip_prefix("FIELD="))
            {
                field = strip_quotes(v).to_string();
            } else if lower == "mode=sed" {
                mode_sed = true;
            } else if let Some(v) = lower.strip_prefix("max_match=") {
                max_match = v
                    .parse::<usize>()
                    .map_err(|_| anyhow!("invalid rex max_match `{tok}`"))?;
            }
            s = tail;
        }
    }
    let raw_pat = pattern_opt.ok_or_else(|| anyhow!("`rex` requires a quoted regex pattern"))?;
    let (pattern, sed_replacement) = if mode_sed {
        let (p, r) = parse_rex_sed_expr(&raw_pat)
            .ok_or_else(|| anyhow!("invalid rex mode=sed expression `{raw_pat}`"))?;
        (p, Some(r))
    } else {
        (raw_pat, None)
    };
    Ok(PipeStage::Rex {
        field,
        pattern,
        sed_replacement,
        max_match,
    })
}

fn parse_agg_func(s: &str) -> Result<AggFunc> {
    if s.eq_ignore_ascii_case("count") || s.eq_ignore_ascii_case("count()") || s.eq_ignore_ascii_case("count(*)") {
        return Ok(AggFunc::Count);
    }
    let open = s
        .find('(')
        .ok_or_else(|| anyhow!("invalid aggregation `{s}`"))?;
    let close = s
        .rfind(')')
        .ok_or_else(|| anyhow!("missing `)` in aggregation `{s}`"))?;
    if close <= open {
        bail!("malformed aggregation `{s}`: closing `)` appears before opening `(`");
    }
    let fname = s[..open].trim().to_ascii_lowercase();
    let arg = s[open + 1..close].trim().to_string();

    // Check for `func(eval(<expr>))` wrapper!
    let eval_inner: Option<&str> = {
        let trimmed = arg.trim();
        if trimmed.len() >= 6
            && trimmed.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("eval"))
            && trimmed.get(4..).is_some_and(|rest| rest.trim_start().starts_with('('))
            && trimmed.ends_with(')')
        {
            let lp = trimmed.find('(').unwrap();
            Some(trimmed[lp + 1..trimmed.len() - 1].trim())
        } else {
            None
        }
    };

    if let Some(inner) = eval_inner {
        if fname == "count" {
            if let Ok(filter) = parse_filter_expr(inner) {
                return Ok(AggFunc::CountEval(Box::new(filter)));
            }
            let expr = parse_eval_expr(inner)?;
            return Ok(AggFunc::CountEvalExpr(Box::new(expr)));
        }
        let expr = parse_eval_expr(inner)?;
        let kind = match fname.as_str() {
            "sum" => EvalAggKind::Sum,
            "avg" | "mean" => EvalAggKind::Avg,
            "min" => EvalAggKind::Min,
            "max" => EvalAggKind::Max,
            "dc" | "distinct_count" => EvalAggKind::DistinctCount,
            "estdc" | "approx_dc" => EvalAggKind::EstDistinctCount,
            "earliest" => EvalAggKind::Earliest,
            "latest" => EvalAggKind::Latest,
            "first" => EvalAggKind::First,
            "last" => EvalAggKind::Last,
            "stdev" | "stddev" => EvalAggKind::Stdev,
            "var" => EvalAggKind::Var,
            "range" => EvalAggKind::Range,
            "values" => EvalAggKind::Values,
            "list" => EvalAggKind::List,
            "median" => EvalAggKind::Median,
            other => {
                if let Some(p_x100) = parse_perc_fn_name(other) {
                    EvalAggKind::Percentile(p_x100)
                } else {
                    bail!("unsupported eval aggregation `{other}`");
                }
            }
        };
        return Ok(AggFunc::EvalArg {
            kind,
            expr: Box::new(expr),
        });
    }

    let arg = unquote_double_quoted_field_arg(&arg);

    match fname.as_str() {
        "count" => {
            if arg.is_empty() || arg == "*" {
                Ok(AggFunc::Count)
            } else {
                Ok(AggFunc::CountField(arg))
            }
        }
        "sum" => Ok(AggFunc::Sum(arg)),
        "avg" | "mean" => Ok(AggFunc::Avg(arg)),
        "min" => Ok(AggFunc::Min(arg)),
        "max" => Ok(AggFunc::Max(arg)),
        "dc" | "distinct_count" => Ok(AggFunc::DistinctCount(arg)),
        "estdc" | "approx_dc" => Ok(AggFunc::EstDistinctCount(arg)),
        "earliest" => {
            if arg.is_empty() || matches!(arg.as_str(), "timestamp" | "_time" | "time" | "event_time_ms") {
                Ok(AggFunc::Min("event_time_ms".to_string()))
            } else {
                Ok(AggFunc::Earliest(arg))
            }
        }
        "latest" => {
            if arg.is_empty() || matches!(arg.as_str(), "timestamp" | "_time" | "time" | "event_time_ms") {
                Ok(AggFunc::Max("event_time_ms".to_string()))
            } else {
                Ok(AggFunc::Latest(arg))
            }
        }
        "first" => Ok(AggFunc::First(arg)),
        "last" => Ok(AggFunc::Last(arg)),
        "stdev" | "stddev" => Ok(AggFunc::Stdev(arg)),
        "var" => Ok(AggFunc::Var(arg)),
        "range" => Ok(AggFunc::Range(arg)),
        "values" => Ok(AggFunc::Values(arg)),
        "list" => Ok(AggFunc::List(arg)),
        "median" => Ok(AggFunc::Median(arg)),
        "percentile" => {
            let parts: Vec<&str> = arg.split(',').map(str::trim).collect();
            if parts.len() != 2 {
                bail!("percentile() requires (field, p)");
            }
            let p_f = parts[1]
                .parse::<f64>()
                .map_err(|_| anyhow!("invalid percentile `{}`", parts[1]))?;
            let p_x100 = (p_f.clamp(0.0, 100.0) * 100.0).round() as u16;
            Ok(AggFunc::Percentile(
                unquote_double_quoted_field_arg(parts[0]),
                p_x100,
            ))
        }
        other => {
            if let Some(p_x100) = parse_perc_fn_name(other) {
                Ok(AggFunc::Percentile(arg, p_x100))
            } else {
                bail!("unsupported aggregation `{other}`")
            }
        }
    }
}

fn parse_perc_fn_name(name: &str) -> Option<u16> {
    let suffix = name
        .strip_prefix("perc")
        .or_else(|| name.strip_prefix('p'))?;
    if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return None;
    }
    let p_f: f64 = suffix.parse().ok()?;
    if !(0.0..=100.0).contains(&p_f) {
        return None;
    }
    Some((p_f * 100.0).round() as u16)
}

fn parse_top_stage(rest: &str) -> Result<PipeStage> {
    let mut limit = 10usize;
    let mut show_percent = true;
    let mut fields = Vec::new();
    let mut seen_positional_limit = false;

    for raw in rest.split(|c: char| c == ',' || c.is_whitespace()) {
        let tok = raw.trim();
        if tok.is_empty() {
            continue;
        }
        let lower = tok.to_ascii_lowercase();
        if let Some(v) = lower.strip_prefix("limit=") {
            limit = v
                .parse::<usize>()
                .map_err(|_| anyhow!("invalid top limit `{tok}`"))?;
            continue;
        }
        if let Some(v) = lower
            .strip_prefix("showperc=")
            .or_else(|| lower.strip_prefix("show_percent="))
        {
            show_percent = matches!(v, "true" | "t" | "1" | "yes");
            continue;
        }
        if !seen_positional_limit && fields.is_empty() {
            if let Ok(n) = tok.parse::<usize>() {
                limit = n;
                seen_positional_limit = true;
                continue;
            }
        }
        fields.push(strip_quotes(tok).to_string());
    }
    if fields.is_empty() {
        bail!("`top` requires at least one field");
    }
    Ok(PipeStage::Top {
        limit,
        fields,
        show_percent,
    })
}

fn parse_rare_stage(rest: &str) -> Result<PipeStage> {
    let mut limit = 10usize;
    let mut fields = Vec::new();
    let mut seen_positional_limit = false;

    for raw in rest.split(|c: char| c == ',' || c.is_whitespace()) {
        let tok = raw.trim();
        if tok.is_empty() {
            continue;
        }
        let lower = tok.to_ascii_lowercase();
        if let Some(v) = lower.strip_prefix("limit=") {
            limit = v
                .parse::<usize>()
                .map_err(|_| anyhow!("invalid rare limit `{tok}`"))?;
            continue;
        }
        if !seen_positional_limit && fields.is_empty() {
            if let Ok(n) = tok.parse::<usize>() {
                limit = n;
                seen_positional_limit = true;
                continue;
            }
        }
        fields.push(strip_quotes(tok).to_string());
    }
    if fields.is_empty() {
        bail!("`rare` requires at least one field");
    }
    Ok(PipeStage::Rare { limit, fields })
}

fn parse_dedup_stage(rest: &str) -> Result<PipeStage> {
    let fields = parse_ident_list(rest);
    if fields.is_empty() {
        bail!("`dedup` requires at least one field");
    }
    Ok(PipeStage::Dedup { fields })
}

fn parse_prevalence_stage_field(name: &str) -> Option<PrevalenceStageField> {
    match name.trim().to_ascii_lowercase().as_str() {
        "hash_prevalence" => Some(PrevalenceStageField::HashPrevalence),
        "hash_first_seen" => Some(PrevalenceStageField::HashFirstSeen),
        "domain_prevalence" => Some(PrevalenceStageField::DomainPrevalence),
        "domain_first_seen" => Some(PrevalenceStageField::DomainFirstSeen),
        "registered_domain_prevalence" => Some(PrevalenceStageField::RegisteredDomainPrevalence),
        "registered_domain_first_seen" => Some(PrevalenceStageField::RegisteredDomainFirstSeen),
        "ip_prevalence" => Some(PrevalenceStageField::IpPrevalence),
        "ip_first_seen" => Some(PrevalenceStageField::IpFirstSeen),
        "src_ip_prevalence" => Some(PrevalenceStageField::SrcIpPrevalence),
        "src_ip_first_seen" => Some(PrevalenceStageField::SrcIpFirstSeen),
        "web_src_ip_prevalence" => Some(PrevalenceStageField::WebSrcIpPrevalence),
        "web_src_ip_first_seen" => Some(PrevalenceStageField::WebSrcIpFirstSeen),
        "process_prevalence" => Some(PrevalenceStageField::ProcessPrevalence),
        "process_first_seen" => Some(PrevalenceStageField::ProcessFirstSeen),
        "parent_child_prevalence" => Some(PrevalenceStageField::ParentChildPrevalence),
        "parent_child_first_seen" => Some(PrevalenceStageField::ParentChildFirstSeen),
        _ => None,
    }
}

fn parse_prevalence_duration_ms(raw: &str) -> Option<i64> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }
    let (num_str, mult_ms): (&str, i64) = if let Some(n) = s.strip_suffix("ms") {
        (n, 1)
    } else if let Some(n) = s.strip_suffix('s') {
        (n, 1_000)
    } else if let Some(n) = s.strip_suffix('m') {
        (n, 60_000)
    } else if let Some(n) = s.strip_suffix('h') {
        (n, 3_600_000)
    } else if let Some(n) = s.strip_suffix('d') {
        (n, 86_400_000)
    } else {
        return None;
    };
    let n = num_str.trim().parse::<i64>().ok()?;
    n.checked_mul(mult_ms)
}

fn parse_prevalence_condition_clause(clause: &str) -> Result<PrevalenceStageCondition> {
    let s = clause.trim();
    let ops = [
        ("<=", PrevalenceStageOp::Lte),
        (">=", PrevalenceStageOp::Gte),
        ("!=", PrevalenceStageOp::Ne),
        ("==", PrevalenceStageOp::Eq),
        ("<", PrevalenceStageOp::Lt),
        (">", PrevalenceStageOp::Gt),
        ("=", PrevalenceStageOp::Eq),
    ];
    for (tok, op) in ops {
        if let Some(pos) = s.find(tok) {
            let lhs = s[..pos].trim();
            let rhs = strip_quotes(s[pos + tok.len()..].trim());
            let field = parse_prevalence_stage_field(lhs)
                .ok_or_else(|| anyhow!("unknown prevalence condition field `{lhs}`"))?;
            let threshold = if field.is_first_seen() {
                if let Some(dur_ms) = parse_prevalence_duration_ms(rhs) {
                    PrevalenceStageThreshold::DurationMs(dur_ms)
                } else if let Ok(n) = rhs.parse::<i64>() {
                    PrevalenceStageThreshold::DurationMs(n)
                } else {
                    bail!("invalid prevalence duration threshold `{rhs}`");
                }
            } else {
                let n = rhs
                    .parse::<u64>()
                    .map_err(|_| anyhow!("invalid prevalence count threshold `{rhs}`"))?;
                PrevalenceStageThreshold::Count(n)
            };
            return Ok(PrevalenceStageCondition {
                field,
                op,
                threshold,
            });
        }
    }
    bail!("invalid prevalence condition `{s}`");
}

fn parse_prevalence_stage(rest: &str) -> Result<PipeStage> {
    let trimmed = rest.trim();
    if trimmed.is_empty() {
        return Ok(PipeStage::Prevalence {
            field: None,
            conditions: Vec::new(),
        });
    }
    if trimmed.contains(['<', '>', '=', '!']) {
        // Split on top-level `AND` / `&&` keywords (case-insensitive) for multi-condition stages.
        let mut conditions = Vec::new();
        let mut cur = String::new();
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        for tok in tokens {
            if tok.eq_ignore_ascii_case("and") || tok == "&&" {
                if !cur.trim().is_empty() {
                    conditions.push(parse_prevalence_condition_clause(&cur)?);
                    cur.clear();
                }
            } else {
                if !cur.is_empty() {
                    cur.push(' ');
                }
                cur.push_str(tok);
            }
        }
        if !cur.trim().is_empty() {
            conditions.push(parse_prevalence_condition_clause(&cur)?);
        }
        if conditions.is_empty() {
            bail!("`prevalence` condition list cannot be empty");
        }
        return Ok(PipeStage::Prevalence {
            field: None,
            conditions,
        });
    }
    let fields = parse_ident_list(trimmed);
    if fields.len() > 1 {
        bail!("`prevalence` accepts at most one optional target field, got `{trimmed}`");
    }
    Ok(PipeStage::Prevalence {
        field: fields.into_iter().next(),
        conditions: Vec::new(),
    })
}

/// Quote-aware token splitter for stage field lists (`table`, `fields`, `stats by`, `sort`).
/// Keeps spaces (and optional commas) inside `"..."` / `'...'` intact so vendor fields like
/// `"unmapped.User Agent"` survive intact without splitting on interior spaces (NAN-6244).
fn split_quoted_tokens(s: &str, split_commas: bool) -> Vec<String> {
    let chars: Vec<char> = s.chars().collect();
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '"' || ch == '\'' {
            let close = scan_npl_quoted_end_chars(&chars, i);
            let end = if close < chars.len() {
                close + 1
            } else {
                chars.len()
            };
            cur.extend(chars[i..end].iter());
            i = end;
            continue;
        }
        if ch.is_whitespace() || (split_commas && ch == ',') {
            let trimmed = cur.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
            cur.clear();
            i += 1;
            continue;
        }
        cur.push(ch);
        i += 1;
    }
    let trimmed = cur.trim();
    if !trimmed.is_empty() {
        out.push(trimmed.to_string());
    }
    out
}

/// Split `s` on commas outside `"..."` / `'...'` literals.
fn split_quoted_commas(s: &str) -> Vec<String> {
    let chars: Vec<char> = s.chars().collect();
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '"' || ch == '\'' {
            let close = scan_npl_quoted_end_chars(&chars, i);
            let end = if close < chars.len() {
                close + 1
            } else {
                chars.len()
            };
            cur.extend(chars[i..end].iter());
            i = end;
            continue;
        }
        if ch == ',' {
            out.push(std::mem::take(&mut cur));
            i += 1;
            continue;
        }
        cur.push(ch);
        i += 1;
    }
    out.push(cur);
    out
}

fn parse_ident_list(s: &str) -> Vec<String> {
    split_quoted_tokens(s, true)
        .into_iter()
        .map(|x| strip_quotes(&x).to_string())
        .filter(|x| !x.is_empty())
        .collect()
}

fn parse_sort_stage(rest: &str) -> Result<PipeStage> {
    let mut keys = Vec::new();
    for raw in split_quoted_commas(rest) {
        let item = raw.trim();
        if item.is_empty() {
            continue;
        }
        let parts = split_quoted_tokens(item, false);
        if parts.is_empty() {
            continue;
        }
        let (field, mut descending) = if let Some(f) = parts[0].strip_prefix('-') {
            (unquote_double_quoted_field_arg(f), true)
        } else if let Some(f) = parts[0].strip_prefix('+') {
            (unquote_double_quoted_field_arg(f), false)
        } else {
            (unquote_double_quoted_field_arg(&parts[0]), false)
        };
        if parts.len() >= 2 {
            if parts[1].eq_ignore_ascii_case("desc") {
                descending = true;
            } else if parts[1].eq_ignore_ascii_case("asc") {
                descending = false;
            }
        }
        keys.push(SortKey { field, descending });
    }
    if keys.is_empty() {
        bail!("`sort` requires at least one column");
    }
    Ok(PipeStage::Sort(keys))
}

fn parse_join_stage(rest: &str) -> Result<PipeStage> {
    let mut kind = JoinKind::Inner;
    let mut s = rest.trim();
    if let Some(after) = s.strip_prefix("type=") {
        let (t, tail) = split_first_word(after);
        kind = if t.eq_ignore_ascii_case("left") || t.eq_ignore_ascii_case("outer") {
            JoinKind::Left
        } else {
            JoinKind::Inner
        };
        s = tail;
    }
    let (right_table, after_table) = split_first_word(s);
    if right_table.is_empty() {
        bail!("`join` requires a right table name");
    }
    let on_part = after_table
        .strip_prefix("on ")
        .or_else(|| after_table.strip_prefix("ON "))
        .unwrap_or(after_table);
    let mut on_keys = Vec::new();
    for item in on_part.split(',') {
        let t = item.trim();
        if t.is_empty() {
            continue;
        }
        if let Some((l, r)) = t.split_once('=') {
            on_keys.push((l.trim().to_string(), r.trim().to_string()));
        } else {
            on_keys.push((t.to_string(), t.to_string()));
        }
    }
    if on_keys.is_empty() {
        bail!("`join` requires `on <key>`");
    }
    Ok(PipeStage::Join {
        kind,
        right_table: right_table.to_string(),
        on_keys,
    })
}

fn parse_asof_join_stage(rest: &str) -> Result<PipeStage> {
    let (right_table, after_table) = split_first_word(rest);
    if right_table.is_empty() {
        bail!("`asof_join` requires a right table name");
    }
    let on_part = after_table
        .strip_prefix("on ")
        .or_else(|| after_table.strip_prefix("ON "))
        .ok_or_else(|| anyhow!("`asof_join` requires `on <eq_key>, <time_key>`"))?;

    let parts: Vec<&str> = on_part.split(',').map(|x| x.trim()).filter(|x| !x.is_empty()).collect();
    if parts.len() != 2 {
        bail!("`asof_join` requires exactly two keys: `on <eq_key>, <time_key>`");
    }

    let eq_key = if let Some((l, r)) = parts[0].split_once('=') {
        (l.trim().to_string(), r.trim().to_string())
    } else {
        (parts[0].to_string(), parts[0].to_string())
    };

    let time_key = if let Some((l, r)) = parts[1].split_once(">=") {
        (l.trim().to_string(), r.trim().to_string())
    } else if let Some((l, r)) = parts[1].split_once('=') {
        (l.trim().to_string(), r.trim().to_string())
    } else {
        (parts[1].to_string(), parts[1].to_string())
    };

    Ok(PipeStage::AsofJoin {
        right_table: right_table.to_string(),
        eq_key,
        time_key,
    })
}

fn strip_quotes(s: &str) -> &str {
    s.trim().trim_matches('"').trim_matches('\'')
}

#[cfg(test)]
mod tests {
    #[test]
    fn r2_review_where_keeps_slash_label_paths_as_fields() {
        let p = parse_npl(r#"* | where unmapped.kubernetes.io/hostname="node-1""#).unwrap();
        assert!(
            matches!(&p.stages[..], [PipeStage::Where(FilterExpr::Compare { field, .. })] if field == "unmapped.kubernetes.io/hostname"),
            "{:?}",
            p.stages
        );
        let p = parse_npl("* | where bytes/div > 10").unwrap();
        assert!(matches!(p.stages.first(), Some(PipeStage::Eval { .. })), "{:?}", p.stages);
    }

    #[test]
    fn r2_f1_f3_f4_limits_and_overflow_are_clean_errors() {
        // F1: a flat chain over the operator limit is a clean error, not a stack overflow.
        let long_chain = format!("* | eval x={}", vec!["1"; 20_000].join("+"));
        let err = parse_npl(&long_chain).unwrap_err().to_string();
        assert!(err.contains("maximum"), "{err}");
        let ok_chain = format!("* | eval x={}", vec!["1"; MAX_EVAL_OPERATORS + 1].join("+"));
        assert!(parse_npl(&ok_chain).is_ok());
        let where_chain = format!("* | where {}", vec!["len(a)>1"; 200].join(" AND "));
        let err = parse_npl(&where_chain).unwrap_err().to_string();
        assert!(err.contains("operators"), "function-style where must report the limit: {err}");
        // F3: stage cap and byte cap.
        let stages = format!("*{}", " | head 5".repeat(MAX_NPL_PIPE_STAGES + 1));
        assert!(parse_npl(&stages).unwrap_err().to_string().contains("pipe stages"));
        let stages_ok = format!("*{}", " | head 5".repeat(MAX_NPL_PIPE_STAGES));
        assert!(parse_npl(&stages_ok).is_ok());
        let big = format!("a=\"{}\"", "x".repeat(MAX_NPL_QUERY_BYTES));
        assert!(parse_npl(&big).unwrap_err().to_string().contains("bytes"));
        // F4: overflow is an error or saturates, never a panic or a wrapped value.
        assert!(parse_npl("* | timechart span=2562047788016h count").is_err());
        assert!(parse_npl("* | timechart span=0m count").is_err());
        assert!(parse_npl("* | timechart span=5m count").is_ok());
        let p = parse_and_optimize("time<-9223372036854775808 | head 1");
        assert!(p.is_ok() || p.is_err());
        let p = parse_and_optimize("time>9223372036854775807 | head 1");
        assert!(p.is_ok() || p.is_err());
        let q = r#"* | eval a=substr("abcdef", -1e300), b=substr("abcdef", 2, 1e300), c=strftime(1700003661, "%")"#;
        let plan = parse_npl(q).unwrap();
        let empty = |_: &str| String::new();
        let vals: Vec<serde_json::Value> = plan
            .stages
            .iter()
            .map(|s| match s {
                PipeStage::Eval { expr, .. } => expr.eval_to_json_value(&empty),
                other => panic!("unexpected stage: {other:?}"),
            })
            .collect();
        assert_eq!(vals[0], serde_json::json!("abcdef"));
        assert_eq!(vals[1], serde_json::json!("bcdef"));
        assert_eq!(vals[2], serde_json::Value::Null, "invalid strftime format is Null (F2)");
    }

    use super::*;

    #[test]
    fn test_column_pruning_h4_never_reads_raw_data() {
        let q = r#"process.cmd_line=/(?i)powershell.*-enc/ | table device.hostname, actor.user.name, process.cmd_line | head 50"#;
        let opt = parse_and_optimize(q).unwrap();

        assert_eq!(opt.gear, ExecutionGear::Gear1PureRust);
        assert_eq!(opt.early_limit, Some(50));
        assert!(!opt.select_all_fields);
        assert!(!opt.scan_all_text);
        assert!(opt.required_columns.contains("process.cmd_line"));
        assert!(opt.required_columns.contains("device.hostname"));
        assert!(opt.required_columns.contains("actor.user.name"));
        assert!(!opt.required_columns.contains("raw_data"));
        assert!(!opt.required_columns.contains("message"));
        assert_eq!(opt.required_columns.len(), 3);
    }

    #[test]
    fn test_predicate_pushdown_through_rename_and_stats() {
        let q = r#"class_uid=4001 | rename dst_endpoint.ip as ip | stats count, dc(device.hostname) as hosts by ip | where ip = "10.0.0.1" AND count > 5 | sort -count | head 20"#;
        let opt = parse_and_optimize(q).unwrap();

        // T2.1: fused pre-agg `rename` prefix ahead of `stats` stays in Gear-1 Pure Rust!
        assert_eq!(opt.gear, ExecutionGear::Gear1PureRust);
        assert_eq!(opt.class_uid_hint, Some(4001));
        // `ip = "10.0.0.1"` MUST have been pushed down AND rewritten back to `dst_endpoint.ip`!
        assert_eq!(opt.pushed_down_predicates, 1);

        let compiled = CompiledFilter::compile(&opt.scan_filter).unwrap();
        let fields = compiled.referenced_scalar_fields();
        assert!(fields.contains("dst_endpoint.ip"));
        assert!(!fields.contains("ip"));

        // `count > 5` MUST stay post-stats!
        assert!(opt.stages.iter().any(|s| matches!(s, PipeStage::Where(_))));
    }

    #[test]
    fn test_parse_elem_timechart_eval_asof_join() {
        let q1 = r#"elem(enrichments, name="ioc" AND provider="misp") AND NOT status_id=1 | eval host=lower(device.hostname) | timechart span=1h count, sum(traffic.bytes_out) by host"#;
        let opt1 = parse_and_optimize(q1).unwrap();
        // T2.1: fused pre-agg `eval` prefix ahead of `timechart` stays in Gear-1 Pure Rust!
        assert_eq!(opt1.gear, ExecutionGear::Gear1PureRust);
        assert!(opt1.required_arrays.contains("enrichments"));
        assert!(opt1.required_columns.contains("device.hostname"));
        assert!(opt1.required_columns.contains("traffic.bytes_out"));
        assert!(opt1.required_columns.contains("event_time_ms"));

        let q2 = r#"class_uid=4001 | asof_join identity on src_endpoint.ip = ip, event_time_ms >= lease_start_ms | table src_endpoint.ip, host_name"#;
        let opt2 = parse_and_optimize(q2).unwrap();
        assert_eq!(opt2.gear, ExecutionGear::Gear2DuckDb);
        assert!(opt2.required_columns.contains("src_endpoint.ip"));
        assert!(opt2.required_columns.contains("event_time_ms"));
    }

    #[test]
    fn r3_8_regex_is_case_insensitive_by_default_with_inline_opt_out() {
        for q in [
            r#"process.name=/powershell/"#,
            r#"process.name=~"powershell""#,
            r#"process.name matches "powershell""#,
        ] {
            let plan = parse_npl(q).unwrap();
            assert!(
                matches!(&plan.search, FilterExpr::Compare { op: CmpOp::RegexIgnoreCase, .. }),
                "{q}: {:?}",
                plan.search
            );
        }
        let ci = CompiledOp::compile(&CmpOp::RegexIgnoreCase, "powershell").unwrap();
        assert!(ci.eval_str("PowerShell.exe"));
        let cs = CompiledOp::compile(&CmpOp::RegexIgnoreCase, "(?-i)PowerShell").unwrap();
        assert!(cs.eval_str("PowerShell.exe"));
        assert!(!cs.eval_str("powershell.exe"), "(?-i) makes it case-sensitive");
    }

    #[test]
    fn r3_8_legacy_alias_is_not_applied_to_names_the_query_defined() {
        // `host` is a legacy alias of device.hostname, but after the rename it is the column.
        let p = parse_and_optimize(r#"* | rename device.hostname as host | where host = "srv""#).unwrap();
        assert_eq!(p.pushed_down_predicates, 1);
        let p = parse_and_optimize(r#"src_ip="10.0.0.5""#).unwrap();
        assert!(p.required_columns.contains("src_endpoint.ip"), "{:?}", p.required_columns);
    }

    #[test]
    fn test_optimizer_never_pushes_across_table_or_pre_rename_name() {
        let q_table = r#"* | table device.hostname | where actor.user.name = """#;
        let opt_table = parse_and_optimize(q_table).unwrap();
        assert_eq!(opt_table.pushed_down_predicates, 0);

        let q_rename_old = r#"* | rename device.hostname as host | where device.hostname = "srv""#;
        let opt_rename_old = parse_and_optimize(q_rename_old).unwrap();
        assert_eq!(opt_rename_old.pushed_down_predicates, 0);

        // Post-rename name STILL pushes down safely!
        let q_rename_new = r#"* | rename device.hostname as host | where host = "srv""#;
        let opt_rename_new = parse_and_optimize(q_rename_new).unwrap();
        assert_eq!(opt_rename_new.pushed_down_predicates, 1);
    }

    #[test]
    fn test_parse_top_rare_dedup_and_gear1_fast_path_dispatch() {
        let top_opt = parse_and_optimize(r#"class_uid=4001 | top 5 dst_endpoint.ip"#).unwrap();
        assert_eq!(top_opt.gear, ExecutionGear::Gear1PureRust);
        assert!(matches!(
            &top_opt.stages[0],
            PipeStage::Top { limit: 5, fields, show_percent: true } if fields == &vec!["dst_endpoint.ip".to_string()]
        ));
        assert!(top_opt.required_columns.contains("dst_endpoint.ip"));
        assert!(!top_opt.select_all_fields);

        let top_noperc =
            parse_and_optimize(r#"* | top limit=20 showperc=false class_uid, source_type"#).unwrap();
        assert_eq!(top_noperc.gear, ExecutionGear::Gear1PureRust);
        assert!(matches!(
            &top_noperc.stages[0],
            PipeStage::Top { limit: 20, fields, show_percent: false } if fields.len() == 2
        ));

        let rare_opt = parse_and_optimize(r#"* | rare 3 device.hostname"#).unwrap();
        assert_eq!(rare_opt.gear, ExecutionGear::Gear1PureRust);
        assert!(matches!(
            &rare_opt.stages[0],
            PipeStage::Rare { limit: 3, fields } if fields == &vec!["device.hostname".to_string()]
        ));

        let dedup_opt =
            parse_and_optimize(r#"* | dedup src_endpoint.ip, dst_endpoint.ip | head 25"#).unwrap();
        assert_eq!(dedup_opt.gear, ExecutionGear::Gear1PureRust);
        assert!(matches!(&dedup_opt.stages[0], PipeStage::Dedup { fields } if fields.len() == 2));

        // Single-stage stats / timechart / bounded sort+head -> Gear-1 Pure Rust!
        assert_eq!(
            parse_and_optimize(r#"* | stats count, dc(device.hostname) by dst_endpoint.ip | sort -count | head 50"#)
                .unwrap()
                .gear,
            ExecutionGear::Gear1PureRust
        );
        assert_eq!(
            parse_and_optimize(r#"* | timechart span=1h count by class_uid"#)
                .unwrap()
                .gear,
            ExecutionGear::Gear1PureRust
        );
        assert_eq!(
            parse_and_optimize(r#"* | sort -traffic.bytes_out | head 50 | table device.hostname, traffic.bytes_out"#)
                .unwrap()
                .gear,
            ExecutionGear::Gear1PureRust
        );

        // CP-6: implicit-limit `sort` and `> 3` stats group-by keys now stay in Gear-1 Pure Rust!
        assert_eq!(
            parse_and_optimize(r#"* | sort -traffic.bytes_out | table device.hostname"#)
                .unwrap()
                .gear,
            ExecutionGear::Gear1PureRust
        );
        // `> 10_000` explicit `sort | head` still escalates cleanly to Gear-2 DuckDB!
        assert_eq!(
            parse_and_optimize(r#"* | sort -traffic.bytes_out | head 10001"#)
                .unwrap()
                .gear,
            ExecutionGear::Gear2DuckDb
        );
        assert_eq!(
            parse_and_optimize(r#"* | stats count by a, b, c, d"#)
                .unwrap()
                .gear,
            ExecutionGear::Gear1PureRust
        );
        // Post-agg `where` after `stats` now stays in Gear-1 Pure Rust!
        assert_eq!(
            parse_and_optimize(r#"* | stats count by dst_endpoint.ip | where count > 10"#)
                .unwrap()
                .gear,
            ExecutionGear::Gear1PureRust
        );
        // T2.1: two-pass bounded raw `eventstats` and post-agg relational chaining (`stats | stats`)
        // now stay in Gear-1 Pure Rust (escalating cleanly to Gear-2 if >65,536 groups / >64 MiB)!
        assert_eq!(
            parse_and_optimize(r#"* | eventstats count by dst_endpoint.ip"#)
                .unwrap()
                .gear,
            ExecutionGear::Gear1PureRust
        );
        assert_eq!(
            parse_and_optimize(r#"* | stats count as n by dst_endpoint.ip | stats sum(n) as total"#)
                .unwrap()
                .gear,
            ExecutionGear::Gear1PureRust
        );
        // Joins still escalate cleanly to Gear-2 DuckDB.
        assert_eq!(
            parse_and_optimize(r#"* | join dst_endpoint.ip type=inner [ * | stats count by dst_endpoint.ip ]"#)
                .map(|o| o.gear)
                .unwrap_or(ExecutionGear::Gear2DuckDb),
            ExecutionGear::Gear2DuckDb
        );
    }

    #[test]
    fn test_parse_prevalence_stage_and_optimizer() {
        let p_auto = parse_and_optimize(r#"class_uid=4001 | prevalence | table dst_endpoint.ip, prevalence_rarity"#).unwrap();
        assert_eq!(p_auto.gear, ExecutionGear::Gear1PureRust);
        assert!(matches!(
            &p_auto.stages[0],
            PipeStage::Prevalence {
                field: None,
                conditions,
            } if conditions.is_empty()
        ));
        assert!(p_auto.required_columns.contains("dst_endpoint.ip"));
        assert!(!p_auto.required_columns.contains("prevalence_rarity"));
        assert!(p_auto.required_arrays.contains("file.hashes"));

        let p_ip = parse_and_optimize(
            r#"* | prevalence dst_endpoint.ip | where class_uid = 4001 AND prevalence_rarity = "novel""#,
        )
        .unwrap();
        assert_eq!(p_ip.gear, ExecutionGear::Gear1PureRust);
        assert!(matches!(
            &p_ip.stages[0],
            PipeStage::Prevalence {
                field: Some(f),
                conditions,
            } if f == "dst_endpoint.ip" && conditions.is_empty()
        ));
        // `class_uid = 4001` pushes before `prevalence`, while `prevalence_rarity = "novel"` stays after!
        assert_eq!(p_ip.pushed_down_predicates, 1);
        assert_eq!(p_ip.class_uid_hint, Some(4001));
        assert!(p_ip.stages.iter().any(|s| matches!(s, PipeStage::Where(_))));

        let p_hash = parse_and_optimize(r#"class_uid=1007 | prevalence process.file.hashes.value"#).unwrap();
        assert_eq!(p_hash.gear, ExecutionGear::Gear1PureRust);
        assert!(p_hash.required_arrays.contains("process.file.hashes"));

        let p_top = parse_and_optimize(r#"class_uid=4001 | top 10 dst_endpoint.ip | prevalence dst_endpoint.ip"#).unwrap();
        assert_eq!(p_top.gear, ExecutionGear::Gear1PureRust);
    }

    #[test]
    fn test_eval_expr_full_parity_parser_and_rust_eval() {
        let eval_map_row = |expr: &EvalExpr, row: &BTreeMap<String, String>| {
            expr.eval_row(&|k| row.get(k).cloned().unwrap_or_default())
        };

        // 1. Rarity nested `if(...)` with `!=` + pipe splitting with `||` inside eval
        let q = r#"http_request.url.hostname="example.com" | eval __h=if(src_endpoint.hostname!="", src_endpoint.hostname, if(src_endpoint.ip!="", src_endpoint.ip, if(device.hostname!="", device.hostname, "unknown"))), is_local=(src_endpoint.ip=="10.0.0.1" || src_endpoint.ip=="10.0.0.2") | stats dc(__h) as hosts by http_request.url.hostname"#;
        let plan = parse_npl(q).expect("parse rarity eval query");
        assert_eq!(plan.stages.len(), 3);
        let PipeStage::Eval {
            target: t0,
            expr: e0,
        } = &plan.stages[0]
        else {
            panic!("expected Eval stage 0");
        };
        let PipeStage::Eval {
            target: t1,
            expr: e1,
        } = &plan.stages[1]
        else {
            panic!("expected Eval stage 1");
        };
        assert_eq!(t0, "__h");
        assert_eq!(t1, "is_local");

        let mut row1: BTreeMap<String, String> = BTreeMap::new();
        row1.insert("src_endpoint.hostname".into(), "".into());
        row1.insert("src_endpoint.ip".into(), "10.0.0.2".into());
        row1.insert("device.hostname".into(), "dev-1".into());
        assert_eq!(eval_map_row(e0, &row1), "10.0.0.2");
        assert_eq!(eval_map_row(e1, &row1), "true");

        let mut row2: BTreeMap<String, String> = BTreeMap::new();
        row2.insert("src_endpoint.hostname".into(), "".into());
        row2.insert("src_endpoint.ip".into(), "".into());
        row2.insert("device.hostname".into(), "".into());
        assert_eq!(eval_map_row(e0, &row2), "unknown");
        assert_eq!(eval_map_row(e1, &row2), "false");

        // 2. `case()`, `isnull()`, `isnotnull()`, `coalesce()`, `replace()`, `round()`, `abs()`,
        //    `tostring()`, `tonumber()`, comparisons, `AND`, `OR`, `NOT`, `%`
        let q_funcs = r#"* | eval tier=case(bytes >= 1000, "high", bytes > 0 AND NOT (bytes == 50), "mid", "low"), miss=isnull(host), present=isnotnull(ip), picked=coalesce(host, ip, "none"), clean=replace(msg, "err", "ok"), rounded=round(ratio, 2), mag=abs(delta), s_num=tostring(bytes), n_str=tonumber(code) + 1, rem=bytes % 7"#;
        let plan_f = parse_npl(q_funcs).expect("parse full eval functions");
        let eval_stages: Vec<(&str, &EvalExpr)> = plan_f
            .stages
            .iter()
            .map(|s| match s {
                PipeStage::Eval { target, expr } => (target.as_str(), expr),
                other => panic!("expected Eval stage, got {other:?}"),
            })
            .collect();
        assert_eq!(eval_stages.len(), 10);

        let mut r: BTreeMap<String, String> = BTreeMap::new();
        r.insert("bytes".into(), "500".into());
        r.insert("host".into(), "".into());
        r.insert("ip".into(), "10.1.2.3".into());
        r.insert("msg".into(), "err: err!".into());
        r.insert("ratio".into(), "3.14159".into());
        r.insert("delta".into(), "-42.5".into());
        r.insert("code".into(), "403".into());

        let eval_map: BTreeMap<&str, String> = eval_stages
            .iter()
            .map(|(t, e)| (*t, eval_map_row(e, &r)))
            .collect();
        assert_eq!(eval_map["tier"], "mid");
        assert_eq!(eval_map["miss"], "true");
        assert_eq!(eval_map["present"], "true");
        assert_eq!(eval_map["picked"], "10.1.2.3");
        assert_eq!(eval_map["clean"], "ok: ok!");
        assert_eq!(eval_map["rounded"], "3.14");
        assert_eq!(eval_map["mag"], "42.5");
        assert_eq!(eval_map["s_num"], "500");
        assert_eq!(eval_map["n_str"], "404");
        assert_eq!(eval_map["rem"], "3");

        // Verify `NOT (bytes == 50)` branch in `case()`
        r.insert("bytes".into(), "50".into());
        assert_eq!(eval_map_row(eval_stages[0].1, &r), "low");
        r.insert("bytes".into(), "1500".into());
        assert_eq!(eval_map_row(eval_stages[0].1, &r), "high");
    }

    #[test]
    fn parses_risk_stage_and_rba_eval_functions() {
        let cs_query = r#"class_uid=1007
| where metadata.log_source="windows_sysmon" OR metadata.log_source="endpoint_edr"
| where process.cmd_line CONTAINS "\\MSSE-" OR process.cmd_line CONTAINS "\\postex_" OR process.cmd_line CONTAINS "\\status_" OR process.cmd_line CONTAINS "\\msagent_" OR process.cmd_line CONTAINS "\\postex_ssh_"
| eval esc_default_cs_named_pipe=(lower(process.cmd_line) CONTAINS "\\msse-" AND lower(process.cmd_line) CONTAINS "\\pipe\\")
| risk score=min(100, 90 + if(esc_default_cs_named_pipe, 5, 0)) entity=device.hostname factor=concat("Cobalt Strike indicators", if(esc_default_cs_named_pipe, "; Default CS named pipe", ""))
| table time, device.hostname, actor.user.name, process.name, process.cmd_line, risk_score, risk_factors"#;

        let opt = parse_and_optimize(cs_query).expect("cobalt_strike_indicators must parse cleanly");
        assert_eq!(opt.class_uid_hint, Some(1007));
        assert_eq!(
            opt.pushed_down_predicates, 2,
            "both leading `| where` filters must push down into scan_filter"
        );
        assert_eq!(opt.gear, ExecutionGear::Gear1PureRust);

        // Verify scalar eval functions (`min`, `max`, `concat`, `contains`, `icontains`, `startswith`, `endswith`, `match`, `like`)
        let fn_q = r#"* | eval lo=min(100, 95, 120), hi=max(10, 42, 7), msg=concat("a", "-", "b"), c1=contains("Hello", "ell"), c2=icontains("Hello", "ELL"), sw=startswith("cmd.exe", "cmd"), ew=endswith("cmd.exe", ".exe"), re=match("MSSE-1234", "MSSE-[0-9]+"), lk=like("BeaconPipe", "%pipe")"#;
        let p = parse_npl(fn_q).unwrap();
        let empty = |_: &str| String::new();
        let vals: BTreeMap<&str, serde_json::Value> = p
            .stages
            .iter()
            .map(|s| match s {
                PipeStage::Eval { target, expr } => (target.as_str(), expr.eval_to_json_value(&empty)),
                other => panic!("unexpected stage: {other:?}"),
            })
            .collect();
        assert_eq!(vals["lo"], serde_json::json!(95));
        assert_eq!(vals["hi"], serde_json::json!(42));
        assert_eq!(vals["msg"], serde_json::json!("a-b"));
        assert_eq!(vals["c1"], serde_json::json!(true));
        assert_eq!(vals["c2"], serde_json::json!(true));
        assert_eq!(vals["sw"], serde_json::json!(true));
        assert_eq!(vals["ew"], serde_json::json!(true));
        assert_eq!(vals["re"], serde_json::json!(true));
        assert_eq!(vals["lk"], serde_json::json!(true));

        // Verify `NOT CONTAINS`, `STARTSWITH`, `ENDSWITH`, and expression-based `| where` fallback
        assert!(parse_and_optimize(r#"class_uid=1007 | where process.name STARTSWITH "pow" AND process.cmd_line NOT CONTAINS "benign""#).is_ok());
        assert!(parse_and_optimize(r#"class_uid=1007 | where lower(process.name) = "cmd.exe" AND len(process.cmd_line) > 20"#).is_ok());
    }

    #[test]
    fn f07_f10_f12_chained_risk_factors_regex_cache_and_negative_weight_guard() {
        // F-07: chained `| risk` accumulates `risk_factors` with `\u{1f}` and skips empty/null factors
        let chained = r#"class_uid=1007
| risk score=40 entity=device.hostname factor="Encoded command"
| risk score=25 factor="Escalated"
| risk score=10 factor=if(flag=="yes", "Third", "")"#;
        let plan = parse_npl(chained).unwrap();
        let mut row: BTreeMap<String, String> = BTreeMap::new();
        row.insert("device.hostname".into(), "WIN-01".into());
        row.insert("flag".into(), "no".into());
        for stage in &plan.stages {
            if let PipeStage::Eval { target, expr } = stage {
                let v = expr.eval_row(&|k| row.get(k).cloned().unwrap_or_default());
                row.insert(target.clone(), v);
            }
        }
        assert_eq!(row["raw_risk_score"], "75");
        assert_eq!(row["risk_factors"], "Encoded command\u{1f}Escalated");

        row.clear();
        row.insert("device.hostname".into(), "WIN-01".into());
        row.insert("flag".into(), "yes".into());
        for stage in &plan.stages {
            if let PipeStage::Eval { target, expr } = stage {
                let v = expr.eval_row(&|k| row.get(k).cloned().unwrap_or_default());
                row.insert(target.clone(), v);
            }
        }
        assert_eq!(
            row["risk_factors"],
            "Encoded command\u{1f}Escalated\u{1f}Third"
        );

        // F-10: bounded thread-local regex cache for `match`/`regex_match`
        EVAL_REGEX_CACHE.with(|c| c.borrow_mut().clear());
        assert!(eval_cached_regex_match("MSSE-1234", "MSSE-[0-9]+"));
        assert!(eval_cached_regex_match("MSSE-9999", "MSSE-[0-9]+"));
        assert!(!eval_cached_regex_match("bad", "[unclosed"));
        let len_after_two = EVAL_REGEX_CACHE.with(|c| c.borrow().len());
        assert_eq!(len_after_two, 2, "duplicate pattern must hit cache");

        // Overflowing past 256 entries clears and bounds cache size
        for i in 0..300usize {
            let pat = format!("^pat_{i}$");
            assert!(eval_cached_regex_match(&format!("pat_{i}"), &pat));
        }
        let len_after_overflow = EVAL_REGEX_CACHE.with(|c| c.borrow().len());
        assert!(
            len_after_overflow <= EVAL_REGEX_CACHE_MAX_ENTRIES,
            "regex cache exceeded cap: {len_after_overflow}"
        );

        // F-12: reject negative weight literals (`UnaryOp::Neg(NumLit)`) and >1.0 at parse time
        assert!(parse_npl(r#"class_uid=1007 | risk score=50 weight=-0.5"#).is_err());
        assert!(parse_npl(r#"class_uid=1007 | risk score=50 weight=-1"#).is_err());
        assert!(parse_npl(r#"class_uid=1007 | risk score=50 weight=1.5"#).is_err());
        assert!(parse_npl(r#"class_uid=1007 | risk score=50 weight=0.0"#).is_ok());
        assert!(parse_npl(r#"class_uid=1007 | risk score=50 weight=0.75"#).is_ok());
        assert!(parse_npl(r#"class_uid=1007 | risk score=50 weight=1.0"#).is_ok());
    }

    #[test]
    fn wave_a_eval_allowlist_and_new_functions() {
        // Unknown eval functions MUST fail cleanly instead of silently passing through arg[0]!
        assert!(!is_native_eval_function("bogus_nonexistent_fn"));
        assert!(parse_npl(r#"* | eval x=bogus_nonexistent_fn(device.hostname)"#).is_err());
        assert!(parse_npl(r#"* | where bogus_nonexistent_fn(device.hostname) == "a""#).is_err());

        // Manually constructed EvalExpr with unknown function fails validate_native_functions
        // and NEVER returns arg[0] even if called directly.
        let bad = EvalExpr::FuncCall {
            name: "totally_unknown".to_string(),
            args: vec![EvalExpr::StrLit("secret_passthrough".to_string())],
        };
        assert!(bad.validate_native_functions().is_err());
        assert_eq!(bad.eval_row(&|_| String::new()), "");

        // Test all newly added security, encoding, math, and time eval functions
        let q = r#"* | eval
            ent_zero=entropy("aaaa"),
            ent_high=round(entropy("abcd"), 4),
            b64e=base64_encode("hello world"),
            b64d=base64_decode("aGVsbG8gd29ybGQ="),
            hexd=hex_decode("0x68656c6c6f"),
            rev=reverse("stressed"),
            tld=extract_tld("https://sub.evil.example.org:8443/path?x=1"),
            dom=extract_domain("https://sub.evil.example.org:8443/path"),
            priv_10=is_rfc1918("10.1.2.3"),
            priv_172=is_rfc1918("172.16.0.1"),
            priv_172_out=is_rfc1918("172.32.0.1"),
            priv_192=is_rfc1918("192.168.1.1"),
            priv_127=is_rfc1918("127.0.0.1"),
            priv_pub=is_rfc1918("8.8.8.8"),
            priv_ll=is_rfc1918("169.254.1.1"),
            ipv4=ip_version("10.0.0.1"),
            ipv6=ip_version("2001:db8::1"),
            ipbad=ip_version("not-an-ip"),
            sq=sqrt(81),
            pw=pow(2, 10),
            ln_e=round(log(2.718281828459045), 6),
            l10=round(log10(1000), 6),
            tl=tolong("42.9"),
            df=defang("http://evil.com/a.exe"),
            ue=urlencode("a b/c&d"),
            ud=urldecode("a%20b%2Fc%26d"),
            dt_hr=date_trunc("hour", 1700003661),
            dp_hr=date_part("hour", 1700003661),
            dp_yr=date_part("year", 1700003661),
            sf=strftime(1700003661, "%Y-%m-%d %H:%M"),
            sp=strptime("2023-11-14 23:14:21", "%Y-%m-%d %H:%M:%S"),
            sub1=substr("abcdef", 2, 3),
            sub0=substr("abcdef", 0, 2),
            subneg=substr("abcdef", -2),
            ci_eq=("WMIC.exe" == "wmic.exe"),
            ci_in=in("WMIC.EXE", "cmd.exe", "wmic.exe")"#;
        let plan = parse_npl(q).expect("all new native eval functions must parse");
        plan.validate_eval_functions().unwrap();
        let empty = |_: &str| String::new();
        let vals: BTreeMap<&str, serde_json::Value> = plan
            .stages
            .iter()
            .map(|s| match s {
                PipeStage::Eval { target, expr } => (target.as_str(), expr.eval_to_json_value(&empty)),
                other => panic!("unexpected stage: {other:?}"),
            })
            .collect();
        assert_eq!(vals["ent_zero"], serde_json::json!(0));
        assert_eq!(vals["ent_high"], serde_json::json!(2));
        assert_eq!(vals["b64e"], serde_json::json!("aGVsbG8gd29ybGQ="));
        assert_eq!(vals["b64d"], serde_json::json!("hello world"));
        assert_eq!(vals["hexd"], serde_json::json!("hello"));
        assert_eq!(vals["rev"], serde_json::json!("desserts"));
        assert_eq!(vals["tld"], serde_json::json!("org"));
        assert_eq!(vals["dom"], serde_json::json!("sub.evil.example.org"));
        assert_eq!(vals["priv_10"], serde_json::json!(true));
        assert_eq!(vals["priv_172"], serde_json::json!(true));
        assert_eq!(vals["priv_172_out"], serde_json::json!(false));
        assert_eq!(vals["priv_192"], serde_json::json!(true));
        assert_eq!(vals["priv_127"], serde_json::json!(true));
        assert_eq!(vals["priv_pub"], serde_json::json!(false));
        assert_eq!(vals["priv_ll"], serde_json::json!(false));
        assert_eq!(vals["ipv4"], serde_json::json!(4));
        assert_eq!(vals["ipv6"], serde_json::json!(6));
        assert_eq!(vals["ipbad"], serde_json::json!(0));
        assert_eq!(vals["sq"], serde_json::json!(9));
        assert_eq!(vals["pw"], serde_json::json!(1024));
        assert_eq!(vals["ln_e"], serde_json::json!(1));
        assert_eq!(vals["l10"], serde_json::json!(3));
        assert_eq!(vals["tl"], serde_json::json!(42));
        assert_eq!(vals["df"], serde_json::json!("hxxp://evil[.]com/a[.]exe"));
        assert_eq!(vals["ue"], serde_json::json!("a%20b%2Fc%26d"));
        assert_eq!(vals["ud"], serde_json::json!("a b/c&d"));
        assert_eq!(vals["dt_hr"], serde_json::json!("2023-11-14T23:00:00Z"));
        assert_eq!(vals["dp_hr"], serde_json::json!(23));
        assert_eq!(vals["dp_yr"], serde_json::json!(2023));
        assert_eq!(vals["sf"], serde_json::json!("2023-11-14 23:14"));
        assert_eq!(vals["sp"], serde_json::json!(1700003661));
        assert_eq!(vals["sub1"], serde_json::json!("bcd"));
        assert_eq!(vals["sub0"], serde_json::json!("ab"));
        assert_eq!(vals["subneg"], serde_json::json!("ef"));
        assert_eq!(vals["ci_eq"], serde_json::json!(true));
        assert_eq!(vals["ci_in"], serde_json::json!(true));
    }

    #[test]
    fn wave_a_ci_cidr_wildcards_and_and_or_precedence() {
        // 1. Case-insensitive = / != / IN
        let doc = serde_json::json!({
            "process": { "name": "WMIC.exe" },
            "device": { "hostname": "web-prod-01" },
            "src_endpoint": { "ip": "10.42.7.9" },
            "dst_endpoint": { "ip": "2001:db8:abcd::42" }
        });
        let f_ci_eq = CiCompiledFilter::compile(&parse_filter_expr(r#"process.name="wmic.exe""#).unwrap()).unwrap();
        assert!(f_ci_eq.eval_json(&doc));
        let f_ci_neq = CiCompiledFilter::compile(&parse_filter_expr(r#"process.name!="wmic.exe""#).unwrap()).unwrap();
        assert!(!f_ci_neq.eval_json(&doc));
        let f_ci_in = CiCompiledFilter::compile(&parse_filter_expr(r#"process.name IN ("cmd.exe", "wmic.exe")"#).unwrap()).unwrap();
        assert!(f_ci_in.eval_json(&doc));

        // 2. Implicit IPv4 & IPv6 CIDR filters + sound pruning plan (no false negatives)
        let f_v4 = CiCompiledFilter::compile(&parse_filter_expr(r#"src_endpoint.ip="10.0.0.0/8""#).unwrap()).unwrap();
        assert!(f_v4.eval_json(&doc));
        assert!(f_v4.may_match_stripe_full(|_| false, |_| false, |_| false));
        let f_v4_miss = CiCompiledFilter::compile(&parse_filter_expr(r#"src_endpoint.ip="192.168.0.0/16""#).unwrap()).unwrap();
        assert!(!f_v4_miss.eval_json(&doc));
        let f_v4_neq = CiCompiledFilter::compile(&parse_filter_expr(r#"src_endpoint.ip!="10.0.0.0/8""#).unwrap()).unwrap();
        assert!(!f_v4_neq.eval_json(&doc));
        let f_v6 = CiCompiledFilter::compile(&parse_filter_expr(r#"dst_endpoint.ip="2001:db8::/32""#).unwrap()).unwrap();
        assert!(f_v6.eval_json(&doc));
        let f_v6_miss = CiCompiledFilter::compile(&parse_filter_expr(r#"dst_endpoint.ip="2001:db9::/32""#).unwrap()).unwrap();
        assert!(!f_v6_miss.eval_json(&doc));

        // 3. Prefix, suffix, contains, single-char, and negated wildcards
        assert!(CiCompiledFilter::compile(&parse_filter_expr(r#"device.hostname="web*""#).unwrap()).unwrap().eval_json(&doc));
        assert!(!CiCompiledFilter::compile(&parse_filter_expr(r#"device.hostname="db*""#).unwrap()).unwrap().eval_json(&doc));
        assert!(CiCompiledFilter::compile(&parse_filter_expr(r#"process.name="*.exe""#).unwrap()).unwrap().eval_json(&doc));
        assert!(CiCompiledFilter::compile(&parse_filter_expr(r#"process.name="*.EXE""#).unwrap()).unwrap().eval_json(&doc));
        assert!(!CiCompiledFilter::compile(&parse_filter_expr(r#"process.name!="*.exe""#).unwrap()).unwrap().eval_json(&doc));
        assert!(CiCompiledFilter::compile(&parse_filter_expr(r#"device.hostname="web-*-0?""#).unwrap()).unwrap().eval_json(&doc));

        // 4. AND binds tighter than OR (including && and ||)
        let prec = parse_filter_expr(r#"a="1" OR b="2" AND c="3""#).unwrap();
        let f_prec = CiCompiledFilter::compile(&prec).unwrap();
        // a="1", b="x", c="x" => TRUE (because a="1" OR (b="2" AND c="3"))
        assert!(f_prec.eval_json(&serde_json::json!({"a": "1", "b": "x", "c": "x"})));
        // a="x", b="2", c="x" => FALSE (would be TRUE if OR bound tighter!)
        assert!(!f_prec.eval_json(&serde_json::json!({"a": "x", "b": "2", "c": "x"})));
        // Same with `||` and `&&`
        let f_sym = CiCompiledFilter::compile(&parse_filter_expr(r#"a="1" || b="2" && c="3""#).unwrap()).unwrap();
        assert!(f_sym.eval_json(&serde_json::json!({"a": "1", "b": "x", "c": "x"})));
        assert!(!f_sym.eval_json(&serde_json::json!({"a": "x", "b": "2", "c": "x"})));
    }

    #[test]
    fn a3_3_parser_safety_non_ascii_malformed_agg_and_depth_limit() {
        // 1. Non-ASCII aliases & group-by keys MUST NEVER panic on UTF-8 char boundaries.
        let p_utf8 = parse_npl(r#"* | stats count as número"#).expect("non-ASCII alias must parse");
        assert!(matches!(
            p_utf8.stages.first(),
            Some(PipeStage::Stats { aggs, by })
                if aggs.len() == 1 && aggs[0].alias == "número" && by.is_empty()
        ));
        let p_utf8_by =
            parse_npl(r#"* | stats count as café by código"#).expect("non-ASCII by must parse");
        assert!(matches!(
            p_utf8_by.stages.first(),
            Some(PipeStage::Stats { aggs, by })
                if aggs.len() == 1 && aggs[0].alias == "café" && by == &vec!["código".to_string()]
        ));

        // 2. Malformed reversed parentheses in aggregation MUST return Err instead of panicking on `2..0`.
        assert!(parse_npl(r#"* | stats )("#).is_err());
        assert!(parse_npl(r#"* | stats sum)("#).is_err());

        // 3. Deeply nested filter & eval expressions MUST return Err instead of stack-overflowing.
        let deep_parens = format!("{}a=1{}", "(".repeat(200), ")".repeat(200));
        let err_parens = parse_filter_expr(&deep_parens).expect_err("200 nested parens must fail");
        assert!(
            err_parens.to_string().contains("maximum nesting depth"),
            "unexpected error: {err_parens}"
        );

        let deep_not = format!("{}a=1", "NOT ".repeat(200));
        let err_not = parse_filter_expr(&deep_not).expect_err("200 nested NOTs must fail");
        assert!(
            err_not.to_string().contains("maximum nesting depth"),
            "unexpected error: {err_not}"
        );

        let deep_eval_parens = format!("* | eval x = {}1{}", "(".repeat(200), ")".repeat(200));
        let err_eval_p = parse_npl(&deep_eval_parens).expect_err("200 nested eval parens must fail");
        assert!(
            err_eval_p.to_string().contains("maximum nesting depth"),
            "unexpected error: {err_eval_p}"
        );

        let deep_eval_not = format!("* | eval x = {}true", "NOT ".repeat(200));
        assert!(parse_npl(&deep_eval_not).is_err());

        let deep_eval_neg = format!("* | eval x = {}1", "-".repeat(200));
        assert!(parse_npl(&deep_eval_neg).is_err());

        let deep_eval_fn = format!("* | eval x = {}a{}", "lower(".repeat(200), ")".repeat(200));
        assert!(parse_npl(&deep_eval_fn).is_err());

        // Moderate nesting still parses cleanly.
        let ok_parens = format!("{}a=1{}", "(".repeat(16), ")".repeat(16));
        assert!(parse_filter_expr(&ok_parens).is_ok());
    }

    #[test]
    fn a3_6_head_before_where_blocks_early_limit_hoist_and_chained_heads_take_min() {
        // `head 10 | where ...` MUST NOT hoist `early_limit` past `where` and MUST route to Gear-2
        // so `head 10` limits FIRST and `where` filters those 10 rows.
        let opt = parse_and_optimize(r#"* | head 10 | where device.hostname = "web-01""#).unwrap();
        assert_eq!(opt.early_limit, None);
        assert_eq!(opt.gear, ExecutionGear::Gear2DuckDb);

        // Chained `head` commands with no subsequent `where` stay Gear-1 and take `.min()`.
        let opt_min = parse_and_optimize(r#"* | head 25 | head 7 | head 12"#).unwrap();
        assert_eq!(opt_min.early_limit, Some(7));
        assert_eq!(opt_min.gear, ExecutionGear::Gear1PureRust);
    }

    #[test]
    fn a3_3_tokenize_eval_rejects_lone_ampersand_pipe_and_never_loops() {
        // Regression test for Fable R2 OOM DoS: lone `&` or `|` inside `| eval ...`
        // previously failed to advance `i` in `tokenize_eval`, pushing empty words forever.
        for bad in [
            "* | eval x = a & b",
            "* | eval x = (a | b)",
            "* | eval x = &",
            "* | eval x = (&)",
            "* | eval x = (|)",
            "* | eval x = a &",
            "* | eval x = (a |)",
            "* | eval x = a && b & c",
        ] {
            let err = parse_npl(bad).expect_err(&format!("must reject `{bad}` cleanly"));
            let msg = err.to_string();
            assert!(
                msg.contains("unexpected `&`") || msg.contains("unexpected `|`"),
                "expected clear operator error for `{bad}`, got: {msg}"
            );
        }

        // Valid `&&` and `||` still parse cleanly.
        assert!(parse_npl("* | eval x = (a == 1 && b == 2) || c == 3").is_ok());

        // Exhaustive single-ASCII & parenthesized character termination sweep across both
        // `tokenize_eval` and `tokenize_filter` (must terminate in microseconds with zero hangs).
        for b in 0x20u8..=0x7eu8 {
            let ch = b as char;
            let _ = parse_npl(&format!("* | eval x = ({ch})"));
            let _ = parse_npl(&format!("* | eval x = a {ch} b"));
            let _ = parse_filter_expr(&format!("a {ch} b"));
            let _ = parse_filter_expr(&format!("({ch})"));
        }
    }

    #[test]
    fn cp5_numeric_prepared_eval_matches_int_uint_float_bool_without_string_fallback() {
        use crate::storage::dremel::PresenceBitmap;
        struct TypedMockView {
            ints: Vec<i64>,
            int_p: PresenceBitmap,
            uints: Vec<u64>,
            uint_p: PresenceBitmap,
            floats: Vec<f64>,
            float_p: PresenceBitmap,
            bools: Vec<bool>,
            bool_p: PresenceBitmap,
        }
        impl StripeColumnView for TypedMockView {
            fn scalar_value(&self, _field: &str, _row_idx: usize) -> String {
                panic!("CP-5 numeric prepared eval must NOT fall back to scalar_value formatting")
            }
            fn array_len(&self, _: &str, _: usize) -> usize {
                0
            }
            fn array_elem_value(&self, _: &str, _: usize, _: usize, _: &str) -> String {
                String::new()
            }
            fn row_matches_keyword(&self, _: usize, _: &dyn Fn(&str) -> bool) -> bool {
                false
            }
            fn int64_column(&self, field: &str) -> Option<(&[i64], &PresenceBitmap)> {
                (field == "status_id").then_some((&self.ints, &self.int_p))
            }
            fn uint64_column(&self, field: &str) -> Option<(&[u64], &PresenceBitmap)> {
                (field == "dst_port").then_some((&self.uints, &self.uint_p))
            }
            fn float64_column(&self, field: &str) -> Option<(&[f64], &PresenceBitmap)> {
                (field == "risk_score").then_some((&self.floats, &self.float_p))
            }
            fn bool_column(&self, field: &str) -> Option<(&[bool], &PresenceBitmap)> {
                (field == "is_alert").then_some((&self.bools, &self.bool_p))
            }
        }
        impl CiStripeColumnView for TypedMockView {}

        let mut int_p = PresenceBitmap::new_all_false(4);
        int_p.set(0, true);
        int_p.set(1, true);
        int_p.set(2, true);
        // row 3 absent
        let mut uint_p = PresenceBitmap::new_all_false(4);
        for i in 0..4 {
            uint_p.set(i, true);
        }
        let mut float_p = PresenceBitmap::new_all_false(4);
        for i in 0..4 {
            float_p.set(i, true);
        }
        let mut bool_p = PresenceBitmap::new_all_false(4);
        bool_p.set(0, true);
        bool_p.set(1, true);
        bool_p.set(2, true);

        let view = TypedMockView {
            ints: vec![1, 2, 2, 0],
            int_p,
            uints: vec![80, 443, 445, 22],
            uint_p,
            floats: vec![1.5, 5.0, 9.5, f64::NAN],
            float_p,
            bools: vec![false, true, true, false],
            bool_p,
        };

        let f_int = CiCompiledFilter::compile(&parse_filter_expr("status_id=2").unwrap()).unwrap();
        assert_eq!(f_int.eval_stripe(&view, 4, None), vec![1, 2]);

        let f_int_neq =
            CiCompiledFilter::compile(&parse_filter_expr("status_id!=2").unwrap()).unwrap();
        assert_eq!(f_int_neq.eval_stripe(&view, 4, None), vec![0, 3]);

        let f_uint =
            CiCompiledFilter::compile(&parse_filter_expr("dst_port>=443").unwrap()).unwrap();
        assert_eq!(f_uint.eval_stripe(&view, 4, None), vec![1, 2]);

        let f_float =
            CiCompiledFilter::compile(&parse_filter_expr("risk_score>4.5").unwrap()).unwrap();
        assert_eq!(f_float.eval_stripe(&view, 4, None), vec![1, 2]);

        let f_bool =
            CiCompiledFilter::compile(&parse_filter_expr("is_alert=true").unwrap()).unwrap();
        assert_eq!(f_bool.eval_stripe(&view, 4, None), vec![1, 2]);
    }

    #[test]
    fn large_filter_expr_inset_precomputes_ipv4_once_and_evaluates_fast() {
        let mut ips: Vec<String> = (0..10_000u32)
            .map(|i| format!("198.51.{}.{}", (i >> 8) & 0xff, i & 0xff))
            .collect();
        ips.push("100.42.29.161".to_string());
        let shared = Arc::new(ips);
        let expr = FilterExpr::Or(vec![
            FilterExpr::InSet {
                field: "src_endpoint.ip".to_string(),
                values: Arc::clone(&shared),
            },
            FilterExpr::InSet {
                field: "dst_endpoint.ip".to_string(),
                values: Arc::clone(&shared),
            },
        ]);
        let compiled = CiCompiledFilter::compile(&expr).expect("compile large InSet");
        assert!(
            matches!(compiled.pruning, PruningPlan::AlwaysScan),
            "large InSet must degrade cleanly to AlwaysScan without re-widening"
        );
        // Verify pre-computed PreparedIpv4Op exists inside CiOp::InSetCi so per-stripe prepare is O(1).
        if let CiFilterNode::Or(children) = &compiled.root {
            assert_eq!(children.len(), 2);
            for c in children {
                match c {
                    CiFilterNode::Compare {
                        op: CiOp::InSetCi { ipv4_prepared, .. },
                        ..
                    } => {
                        assert!(
                            matches!(ipv4_prepared, Some(PreparedIpv4Op::InSet { .. })),
                            "expected pre-computed PreparedIpv4Op::InSet"
                        );
                    }
                    other => panic!("unexpected node: {other:?}"),
                }
            }
        } else {
            panic!("expected CiFilterNode::Or");
        }

        let hit_doc = serde_json::json!({
            "src_endpoint": { "ip": "100.42.29.161" },
            "dst_endpoint": { "ip": "8.8.8.8" }
        });
        let miss_doc = serde_json::json!({
            "src_endpoint": { "ip": "192.0.2.1" },
            "dst_endpoint": { "ip": "8.8.8.8" }
        });
        assert!(compiled.eval_json(&hit_doc));
        assert!(!compiled.eval_json(&miss_doc));

        // Opus 5.5 H1 + H2 + M2: large hash set on array-leaf `file.hashes.value` must share ONE
        // `Arc<CompiledInSet>` across columns AND match uppercase hashes in O(1) via both
        // `CompiledFilter::eval_json` and `eval_compiled_op_ci_cidr`!
        let mut hashes: Vec<String> = (0..5_000u32)
            .map(|i| format!("{i:064x}"))
            .collect();
        let target_lower = "a3f5e8c2019b4d7e6f0123456789abcdef0123456789abcdef0123456789abcd";
        hashes.push(target_lower.to_string());
        let shared_hashes = Arc::new(hashes);
        let hash_expr = FilterExpr::Or(vec![
            FilterExpr::InSet {
                field: "file.hashes.value".to_string(),
                values: Arc::clone(&shared_hashes),
            },
            FilterExpr::InSet {
                field: "process.file.hashes.value".to_string(),
                values: Arc::clone(&shared_hashes),
            },
        ]);
        let plain_compiled = CompiledFilter::compile(&hash_expr).expect("compile hash InSet");
        if let CompiledFilterNode::Or(nodes) = &plain_compiled.root {
            assert_eq!(nodes.len(), 2);
            if let (
                CompiledFilterNode::Compare { op: CompiledOp::InSet(a), .. },
                CompiledFilterNode::Compare { op: CompiledOp::InSet(b), .. },
            ) = (&nodes[0], &nodes[1])
            {
                assert!(
                    Arc::ptr_eq(a, b),
                    "shared Arc<Vec<String>> across non-enum columns must reuse ONE Arc<CompiledInSet>"
                );
                assert!(
                    eval_compiled_op_ci_cidr(
                        "file.hashes.value",
                        &CompiledOp::InSet(Arc::clone(a)),
                        &target_lower.to_ascii_uppercase(),
                    ),
                    "uppercase hash must match lowercase InSet via eval_compiled_op_ci_cidr in O(1)"
                );
                assert!(
                    !eval_compiled_op_ci_cidr(
                        "file.hashes.value",
                        &CompiledOp::InSet(Arc::clone(a)),
                        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                    )
                );
            } else {
                panic!("expected two CompiledOp::InSet nodes");
            }
        }
        // Also verify same-field OR case-insensitive matching via plain CompiledFilter (H2)!
        let host_or = FilterExpr::Or(vec![
            FilterExpr::Compare {
                field: "device.hostname".to_string(),
                op: CmpOp::Eq,
                value: "WS01".to_string(),
            },
            FilterExpr::Compare {
                field: "device.hostname".to_string(),
                op: CmpOp::Eq,
                value: "WS02".to_string(),
            },
        ]);
        let host_compiled = CompiledFilter::compile(&host_or).unwrap();
        assert!(host_compiled.eval_json(&serde_json::json!({ "device": { "hostname": "ws01" } })));
        assert!(!host_compiled.eval_json(&serde_json::json!({ "device": { "hostname": "ws03" } })));

        // Opus 5.5 L2: whitespace-padded numeric values match numeric InSet members.
        let num_set = FilterExpr::InSet {
            field: "dst_endpoint.port".to_string(),
            values: Arc::new(vec!["80".to_string(), "443".to_string()]),
        };
        let num_compiled = CiCompiledFilter::compile(&num_set).unwrap();
        assert!(num_compiled.eval_json(&serde_json::json!({ "dst_endpoint": { "port": " 80" } })));
        assert!(num_compiled.eval_json(&serde_json::json!({ "dst_endpoint": { "port": "080" } })));
        assert!(num_compiled.eval_json(&serde_json::json!({ "dst_endpoint": { "port": "80.0" } })));

        // Opus 5.5 M1 + H3: Gear-2 DuckDB SQL preserves numeric parity > 256 values, handles
        // mixed CIDR + IP InSet without expanding all plain IPs into ORs, and bounds oversized sets!
        let mut big_nums: Vec<String> = (1000..1300).map(|n| n.to_string()).collect();
        big_nums.push("80".to_string());
        let big_num_sql = crate::query::gear2_duckdb::filter_expr_to_duckdb_sql(&FilterExpr::InSet {
            field: "dst_endpoint.port".to_string(),
            values: Arc::new(big_nums),
        })
        .expect("301 numeric InSet must compile to numeric-aware DuckDB SQL");
        assert!(
            big_num_sql.contains("TRY_CAST") || big_num_sql.contains("HUGEINT"),
            ">256 numeric InSet must preserve numeric equality in Gear-2 SQL: {}",
            &big_num_sql[..big_num_sql.len().min(200)]
        );

        let cidr_mix_sql = crate::query::gear2_duckdb::filter_expr_to_duckdb_sql(&FilterExpr::InSet {
            field: "src_endpoint.ip".to_string(),
            values: Arc::new(vec![
                "10.0.0.0/24".to_string(),
                "198.51.100.1".to_string(),
                "198.51.100.2".to_string(),
            ]),
        })
        .expect("mixed CIDR + plain IP InSet must compile cleanly");
        assert!(
            cidr_mix_sql.contains("IN ('198.51.100.1', '198.51.100.2')")
                || cidr_mix_sql.contains("IN ('198.51.100.2', '198.51.100.1')"),
            "plain IPs alongside a CIDR must stay batched in IN (...), got: {cidr_mix_sql}"
        );

        let huge_set: Vec<String> = (0..3_000).map(|i| format!("host-{i}.example")).collect();
        assert!(
            crate::query::gear2_duckdb::filter_expr_to_duckdb_sql(&FilterExpr::InSet {
                field: "dst_endpoint.hostname".to_string(),
                values: Arc::new(huge_set),
            })
            .is_err(),
            "oversized InSet (>2,048) must fail closed in inline DuckDB SQL"
        );
    }

    #[test]
    fn f019_eval_assignments_per_stage_are_capped() {
        let assigns = |n: usize| (0..n).map(|i| format!("a{i}={i}")).collect::<Vec<_>>().join(", ");
        let ok = parse_npl(&format!("* | eval {}", assigns(MAX_EVAL_ASSIGNMENTS_PER_STAGE))).unwrap();
        assert_eq!(ok.stages.len(), MAX_EVAL_ASSIGNMENTS_PER_STAGE);
        let t = std::time::Instant::now();
        // Thousands of comma assignments in ONE pipe stage used to become thousands of stages.
        let err = parse_npl(&format!("* | eval {}", assigns(5_000))).unwrap_err().to_string();
        assert!(err.contains("assignments"), "{err}");
        assert!(t.elapsed() < std::time::Duration::from_millis(200), "{:?}", t.elapsed());
        let err = parse_npl(&format!("* | eval {}", assigns(MAX_EVAL_ASSIGNMENTS_PER_STAGE + 1)))
            .unwrap_err()
            .to_string();
        assert!(err.contains("assignments"), "{err}");
    }

    #[test]
    fn f019_aggregate_expanded_stages_are_capped_across_the_query() {
        let stage = |s: usize| {
            let a: Vec<String> =
                (0..MAX_EVAL_ASSIGNMENTS_PER_STAGE).map(|i| format!("v{s}_{i}=1")).collect();
            format!(" | eval {}", a.join(", "))
        };
        let fits = MAX_NPL_EXPANDED_STAGES / MAX_EVAL_ASSIGNMENTS_PER_STAGE;
        let ok: String = std::iter::once("*".to_string()).chain((0..fits).map(stage)).collect();
        assert_eq!(parse_npl(&ok).unwrap().stages.len(), MAX_NPL_EXPANDED_STAGES);
        // Well under the 64-pipe cap, but each pipe expands to 64 stages.
        let over: String = std::iter::once("*".to_string()).chain((0..fits + 1).map(stage)).collect();
        let err = parse_npl(&over).unwrap_err().to_string();
        assert!(err.contains("pipeline stages") && err.contains(&MAX_NPL_EXPANDED_STAGES.to_string()), "{err}");
        // The full 64-pipe budget, each pipe at the per-stage cap, is refused quickly.
        let t = std::time::Instant::now();
        let worst: String = std::iter::once("*".to_string()).chain((0..MAX_NPL_PIPE_STAGES).map(stage)).collect();
        assert!(parse_npl(&worst).is_err());
        assert!(t.elapsed() < std::time::Duration::from_millis(500), "{:?}", t.elapsed());
        // Ordinary multi-assignment evals keep working.
        assert_eq!(parse_npl("* | eval a=1, b=a+1 | eval c=b*2").unwrap().stages.len(), 3);
    }

    fn f020_eval(expr: &str, vars: &HashMap<String, String>) -> serde_json::Value {
        parse_eval_expr(expr)
            .unwrap()
            .eval_to_json_value(&|f| vars.get(f).cloned().unwrap_or_default())
    }

    #[test]
    fn f020_chained_doubling_concat_is_bounded() {
        // `eval s=s.s, s=s.s, ...` 64 times: each stage feeds the next, exactly like Gear-1 rows.
        let t = std::time::Instant::now();
        let mut vars = HashMap::from([("s".to_string(), "x".repeat(1_000))]);
        let mut peak = 0usize;
        for _ in 0..64 {
            let v = f020_eval("s . s", &vars);
            let s = v.as_str().map(str::to_string).unwrap_or_default();
            peak = peak.max(s.len());
            vars.insert("s".into(), s);
        }
        assert!(peak <= 2 * MAX_EVAL_STRING_GROWTH_BYTES, "peak {peak}");
        assert!(t.elapsed() < std::time::Duration::from_millis(200), "{:?}", t.elapsed());
        // Same through `concat(...)` with many large arguments.
        let big = HashMap::from([("b".to_string(), "y".repeat(40_000))]);
        let args = vec!["b"; 200].join(", ");
        assert_eq!(f020_eval(&format!("concat({args})"), &big), serde_json::Value::Null);
        assert_eq!(f020_eval("concat(b, \"-\", b)", &big).as_str().map(str::len), Some(80_001));
    }

    #[test]
    fn f020_replace_and_encoders_are_sized_before_allocating() {
        let vars = HashMap::from([
            ("a".to_string(), "a".repeat(60_000)),
            ("big".to_string(), "Z".repeat(10_240)),
        ]);
        let t = std::time::Instant::now();
        // 60,000 hits x 10 KiB would be ~600 MB.
        assert_eq!(f020_eval("replace(a, \"a\", big)", &vars), serde_json::Value::Null);
        // Empty `from` inserts `to` between every character.
        assert_eq!(f020_eval("replace(a, \"\", big)", &vars), serde_json::Value::Null);
        assert!(t.elapsed() < std::time::Duration::from_millis(200), "{:?}", t.elapsed());
        // Bounded growth still works.
        assert_eq!(
            f020_eval("replace(a, \"a\", \"bb\")", &vars).as_str().map(str::len),
            Some(120_000)
        );
        assert_eq!(f020_eval("replace(\"a.b\", \".\", \"[.]\")", &vars), serde_json::json!("a[.]b"));
        // Encoders and case mapping on an already-maximal value stay within the limit or go null.
        let wide = HashMap::from([("w".to_string(), "\u{00df}".repeat(MAX_EVAL_STRING_GROWTH_BYTES))]);
        assert_eq!(f020_eval("urlencode(w)", &wide), serde_json::Value::Null);
        // base64 grows by 1/3: 128 KiB of input adds ~43 KiB (allowed), 256 KiB adds ~85 KiB (refused).
        assert!(f020_eval("base64_encode(w)", &wide).is_string());
        let long = HashMap::from([("l".to_string(), "x".repeat(256 * 1024))]);
        assert_eq!(f020_eval("base64_encode(l)", &long), serde_json::Value::Null);
        assert!(f020_eval("upper(w)", &wide).is_string());
    }

    #[test]
    fn f020_large_field_values_are_never_cut() {
        // A field or literal is already in memory; only growth is limited.
        let vars = HashMap::from([("m".to_string(), "q".repeat(1 << 20))]);
        assert_eq!(f020_eval("m", &vars).as_str().map(str::len), Some(1 << 20));
        assert_eq!(f020_eval("m . \"!\"", &vars).as_str().map(str::len), Some((1 << 20) + 1));
        assert_eq!(f020_eval("lower(m)", &vars).as_str().map(str::len), Some(1 << 20));
        assert_eq!(f020_eval("m . m", &vars), serde_json::Value::Null);
    }

    #[test]
    fn f020_chained_concat_staircasing_in_one_expr_is_bounded() {
        // Staircasing `s . pad . pad . pad . pad` where each single `.` adds < 64 KiB
        // must still hit the cumulative 64 KiB per-expression growth cap.
        let vars = HashMap::from([
            ("s".to_string(), "a".repeat(1_000)),
            ("pad".to_string(), "b".repeat(30_000)),
        ]);
        // First `.` grows the 30 KB `pad` by 1 KB; 2nd and 3rd add 30 KB each (+61 KB <= 64 KiB);
        // 4th would add +91 KB > 64 KiB and must return Null before allocating.
        assert_eq!(
            f020_eval("s . pad . pad . pad", &vars).as_str().map(str::len),
            Some(91_000)
        );
        assert_eq!(
            f020_eval("s . pad . pad . pad . pad", &vars),
            serde_json::Value::Null
        );
        assert_eq!(
            f020_eval("s . pad . pad . pad . pad . pad", &vars),
            serde_json::Value::Null
        );
        // `eval_row` must also stay poisoned rather than recovering via `Null.into_string() -> ""`.
        assert_eq!(
            parse_eval_expr("s . pad . pad . pad . pad . pad")
                .unwrap()
                .eval_row(&|f| vars.get(f).cloned().unwrap_or_default()),
            ""
        );
    }

    #[test]
    fn f020_zero_growth_expressions_pass_when_budget_is_exhausted() {
        let vars = HashMap::from([("m".to_string(), "HELLO_WORLD".to_string())]);
        let lookup = |f: &str| vars.get(f).cloned().unwrap_or_default();
        let mut exhausted = EvalStringBudget::with_limit(0);
        assert_eq!(exhausted.remaining(), 0);
        assert_eq!(
            parse_eval_expr("m")
                .unwrap()
                .eval_to_json_value_with_budget(&lookup, &mut exhausted),
            serde_json::json!("HELLO_WORLD")
        );
        assert_eq!(
            parse_eval_expr("lower(m)")
                .unwrap()
                .eval_to_json_value_with_budget(&lookup, &mut exhausted),
            serde_json::json!("hello_world")
        );
        assert_eq!(
            parse_eval_expr("m . \"!\"")
                .unwrap()
                .eval_to_json_value_with_budget(&lookup, &mut exhausted),
            serde_json::Value::Null
        );
    }

    #[test]
    fn f020_multi_stage_eval_staircasing_is_bounded_per_row() {
        // Across sequential `PipeStage::Eval` stages on one row, cumulative string growth
        // above the largest input (`pad`) must stop at MAX_EVAL_ROW_GROWTH_BYTES (256 KiB)
        // rather than 128 * 64 KiB.
        let plan = parse_npl("* | eval s = s . pad").unwrap();
        let expr = match &plan.stages[0] {
            PipeStage::Eval { expr, .. } => expr.clone(),
            other => panic!("expected Eval, got {other:?}"),
        };
        let pad = "p".repeat(48 * 1024);
        let mut s = "x".to_string();
        let mut budget = EvalStringBudget::per_row();
        let mut peak = 0usize;
        let mut hit_null = false;
        for _ in 0..16 {
            let v = expr.eval_to_json_value_with_budget(
                &|f| match f {
                    "s" => s.clone(),
                    "pad" => pad.clone(),
                    _ => String::new(),
                },
                &mut budget,
            );
            if let Some(next) = v.as_str() {
                peak = peak.max(next.len());
                s = next.to_string();
            } else {
                hit_null = true;
                break;
            }
        }
        assert!(hit_null, "expected cumulative row budget to reject staircasing");
        assert!(
            peak <= pad.len() + MAX_EVAL_ROW_GROWTH_BYTES,
            "peak {peak} exceeded largest_input + per-row budget {}",
            pad.len() + MAX_EVAL_ROW_GROWTH_BYTES
        );
    }

    #[test]
    fn cf4_eval_expr_depth_above_128_returns_null_without_stack_overflow() {
        // Build a 160-deep nested `EvalExpr::Unary(Neg, ...)` tree iteratively so neither
        // construction nor drop risks stack overflow, then verify `eval_val` fails closed
        // (`EvalVal::Null`) above `EvalExpr::MAX_EVAL_DEPTH` (128) while shallow trees evaluate.
        let mut shallow = EvalExpr::NumLit(42.0);
        for _ in 0..10 {
            shallow = EvalExpr::Unary {
                op: UnaryOp::Neg,
                expr: Box::new(shallow),
            };
        }
        assert!(
            matches!(shallow.eval_val(&|_| String::new()), EvalVal::Num(n) if (n - 42.0).abs() < 1e-9),
            "depth-10 nested negation of 42.0 must evaluate to 42.0"
        );

        let mut deep = EvalExpr::NumLit(42.0);
        for _ in 0..160 {
            deep = EvalExpr::Unary {
                op: UnaryOp::Neg,
                expr: Box::new(deep),
            };
        }
        assert!(
            matches!(deep.eval_val(&|_| String::new()), EvalVal::Null),
            "EvalExpr deeper than MAX_EVAL_DEPTH (128) must fail closed as Null"
        );
        // Tear down iteratively to avoid recursive Drop on very deep trees in test threads.
        while let EvalExpr::Unary { expr: inner, .. } = deep {
            deep = *inner;
        }

        // The deepest tree that is allowed evaluates on a small thread, with function calls too.
        std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(|| {
                let mut calls = EvalExpr::StrLit("Ab".to_string());
                for i in 0..EvalExpr::MAX_EVAL_DEPTH {
                    calls = EvalExpr::FuncCall {
                        name: if i % 2 == 0 { "lower" } else { "upper" }.to_string(),
                        args: vec![calls],
                    };
                }
                assert!(
                    matches!(calls.eval_val(&|_| String::new()), EvalVal::Str(s) if s == "AB"),
                    "a tree of MAX_EVAL_DEPTH function calls must evaluate"
                );
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn t1_2_rename_table_sort_swap_and_dedup_sort_where_eval_eligibility() {
        // 1. `[Rename, Table, Sort]` commutes `Sort` to stage 0 while rewriting alias back!
        let p1 = optimize_plan(
            parse_npl(
                "class_uid=4001 | rename src_endpoint.ip as src_ip | table src_ip, message | sort -src_ip | head 50",
            )
            .unwrap(),
        );
        assert_eq!(p1.gear, ExecutionGear::Gear1PureRust);
        match &p1.stages[0] {
            PipeStage::Sort(keys) => {
                assert_eq!(keys.len(), 1);
                assert_eq!(keys[0].field, "src_endpoint.ip");
                assert!(keys[0].descending);
            }
            other => panic!("expected Sort(-src_endpoint.ip) at stages[0], got {other:?}"),
        }
        assert!(matches!(p1.stages[1], PipeStage::Rename(_)));
        assert!(matches!(p1.stages[2], PipeStage::Table(_)));
        assert!(matches!(p1.stages[3], PipeStage::Head(50)));

        // 2. Negative case: `Table` drops the sort key -> must NOT illegally commute `Sort`.
        let p_drop = optimize_plan(
            parse_npl(
                "class_uid=4001 | rename src_endpoint.ip as src_ip | table message | sort -src_ip | head 50",
            )
            .unwrap(),
        );
        assert!(
            !matches!(p_drop.stages[0], PipeStage::Sort(_)),
            "Sort on a column dropped by Table must not commute past Table: {:?}",
            p_drop.stages
        );

        // 3. `Dedup | Sort/Where/Eval` stays in Gear-1 Pure Rust!
        let p_dedup_sort = optimize_plan(
            parse_npl("class_uid=4001 | dedup user.name | sort -event_time_ms | head 10").unwrap(),
        );
        assert_eq!(p_dedup_sort.gear, ExecutionGear::Gear1PureRust);

        let p_dedup_eval_where = optimize_plan(
            parse_npl(
                "class_uid=4001 | dedup user.name | eval tag=lower(device.hostname) | where tag=\"srv01\" | sort -event_time_ms | head 5",
            )
            .unwrap(),
        );
        assert_eq!(p_dedup_eval_where.gear, ExecutionGear::Gear1PureRust);

        // 4. `Sort | Head | Eval | Where | Sort | Head` stays Gear-1, while `Where` BEFORE
        //    `Head` (`Sort | Where | Head`) stays Gear-2 so Top-K never truncates before Where.
        let p_sort_post = optimize_plan(
            parse_npl(
                "class_uid=4001 | sort -event_time_ms | head 100 | eval tag=lower(device.hostname) | where tag=\"srv01\" | sort device.hostname | head 10",
            )
            .unwrap(),
        );
        assert_eq!(p_sort_post.gear, ExecutionGear::Gear1PureRust);

        let p_sort_where_before_head = optimize_plan(
            parse_npl("class_uid=4001 | sort -event_time_ms | where severity=\"high\" | head 10")
                .unwrap(),
        );
        assert_eq!(p_sort_where_before_head.gear, ExecutionGear::Gear2DuckDb);
    }

    #[test]
    fn t1_3_class_uid_set_sound_inference_and_boolean_algebra() {
        // 1. Unambiguous OCSF `activity_name` values infer exact single-class sets while
        //    leaving literal `class_uid_hint` untouched (`None`).
        // 1. P1-02: `activity_name` predicates MUST NOT hard-prune segments via `plan.class_uid_set`
        //    (direct OCSF ingest can legally retain `class_uid=4001` with `activity_name="dns_query"`).
        //    Advisory hints stay available via `extract_advisory_class_uid_set`.
        for (act, expected) in [
            ("network_connection", 4001u32),
            ("dns_query", 4003),
            ("http_activity", 4002),
            ("process_create", 1007),
            ("process_launch", 1007),
            ("process_terminate", 1007),
            ("file_create", 1001),
            ("file_delete", 1001),
            ("file_modify", 1001),
            ("logon_success", 3002),
            ("logon_failure", 3002),
            ("authentication", 3002),
            ("api_activity", 6003),
        ] {
            let plan = optimize_plan(parse_npl(&format!("activity_name=\"{act}\"")).unwrap());
            assert_eq!(plan.class_uid_hint, None);
            assert!(
                plan.class_uid_set.is_none(),
                "activity_name={act} must not hard-prune class_uid_set"
            );
            let adv = extract_advisory_class_uid_set(&plan.scan_filter)
                .unwrap_or_else(|| panic!("expected advisory ClassUidSet for activity_name={act}"));
            assert_eq!(adv.as_slice(), &[expected], "activity_name={act}");
            assert!(adv.matches(expected));
            assert!(!adv.matches(9999));
        }

        // P1-02 exact counterexample: `class_uid=4001 activity_name="dns_query"` must keep `{4001}`
        // instead of intersecting `{4001}` with `{4003}` into an empty set!
        let act_on_4001 =
            optimize_plan(parse_npl("class_uid=4001 activity_name=\"dns_query\"").unwrap());
        assert_eq!(
            act_on_4001.class_uid_set.as_ref().map(|s| s.as_slice()),
            Some(&[4001u32][..]),
            "explicit class_uid=4001 must not collapse to empty set with activity_name=dns_query"
        );

        // 2. P1-02: Positive field predicates MUST NOT hard-prune segments via `plan.class_uid_set`
        //    (direct OCSF / vendor extensions can legally emit `http_request.user_agent` etc. on
        //    classes like Network Activity 4001). Advisory hints stay available via
        //    `extract_advisory_class_uid_set`.
        let dns_q = optimize_plan(parse_npl("query.hostname=\"evil.example.com\"").unwrap());
        assert!(
            dns_q.class_uid_set.is_none(),
            "field-only predicate must not hard-prune class_uid_set"
        );
        assert_eq!(
            extract_advisory_class_uid_set(&dns_q.scan_filter)
                .as_ref()
                .map(|s| s.as_slice()),
            Some(&[4003u32][..])
        );
        let logon_t = optimize_plan(parse_npl("logon_type_id=10").unwrap());
        assert!(
            logon_t.class_uid_set.is_none(),
            "field-only predicate must not hard-prune class_uid_set"
        );
        assert_eq!(
            extract_advisory_class_uid_set(&logon_t.scan_filter)
                .as_ref()
                .map(|s| s.as_slice()),
            Some(&[3002u32][..])
        );
        let http_p = optimize_plan(parse_npl("http_request.http_method=\"POST\"").unwrap());
        assert!(
            http_p.class_uid_set.is_none(),
            "http_request.* must not hard-prune class_uid_set"
        );
        let http_adv = extract_advisory_class_uid_set(&http_p.scan_filter)
            .expect("advisory http_request class set");
        assert!(http_adv.matches(4002), "must include HTTP Activity (4002)");
        assert!(http_adv.matches(6003), "must include API Activity (6003)");
        assert!(!http_adv.matches(1007));
        assert!(!http_adv.matches(4003));

        // P1-02 exact scenario: `http_request.user_agent=*` alone AND conjoined with `class_uid=4001`
        // must NEVER exclude class 4001 or collapse to an empty ClassUidSet!
        let ua_only = optimize_plan(parse_npl("http_request.user_agent=*").unwrap());
        assert!(
            ua_only.class_uid_set.is_none(),
            "http_request.user_agent=* must not exclude class 4001"
        );
        let ua_on_4001 =
            optimize_plan(parse_npl("class_uid=4001 http_request.user_agent=*").unwrap());
        assert_eq!(
            ua_on_4001.class_uid_set.as_ref().map(|s| s.as_slice()),
            Some(&[4001u32][..]),
            "explicit class_uid=4001 must be preserved without empty-set intersection"
        );

        // 3. Unknown, ambiguous, multi-class, cross-class compat (`http_request.url.*`), or
        //    negated predicates MUST return `None` (0% FN).
        for q in [
            "activity_name=\"create\"",
            "activity_name=\"open\"",
            "activity_name=\"custom_unknown\"",
            "api.operation=\"SignIn\"",
            "http_request.url.hostname=\"evil.example.com\"",
            "http_request.url.url_string=\"https://evil.example.com/a\"",
            "http_request.url.full_url=\"https://evil.example.com/a\"",
            "http_request.url.path=\"/login\"",
            "NOT activity_name=\"dns_query\"",
            "activity_name=\"dns_query\" OR device.hostname=\"srv01\"",
            "query.hostname!=\"ok.com\"",
        ] {
            let plan = optimize_plan(parse_npl(q).unwrap());
            assert!(
                plan.class_uid_set.is_none(),
                "must NOT over-prune for `{q}`, got {:?}",
                plan.class_uid_set
            );
        }

        // 4. `Or` union and `And` intersection / explicit contradiction strictly on explicit `class_uid`.
        let union_p =
            optimize_plan(parse_npl("class_uid=4001 OR class_uid=4003").unwrap());
        assert_eq!(
            union_p.class_uid_set.as_ref().map(|s| s.as_slice()),
            Some(&[4001u32, 4003][..])
        );
        let union_act_p = optimize_plan(
            parse_npl("activity_name=\"network_connection\" OR activity_name=\"dns_query\"")
                .unwrap(),
        );
        assert!(union_act_p.class_uid_set.is_none());
        assert_eq!(
            extract_advisory_class_uid_set(&union_act_p.scan_filter)
                .as_ref()
                .map(|s| s.as_slice()),
            Some(&[4001u32, 4003][..])
        );

        // Field / activity predicates do NOT contradict explicit class_uid predicates (P1-02).
        let mixed_p = optimize_plan(
            parse_npl("class_uid=4001 AND activity_name=\"dns_query\" AND query.hostname=\"a.com\"")
                .unwrap(),
        );
        assert_eq!(
            mixed_p.class_uid_set.as_ref().map(|s| s.as_slice()),
            Some(&[4001u32][..])
        );

        // Explicit class_uid contradiction still produces an empty ClassUidSet.
        let contra_p = optimize_plan(
            parse_npl("class_uid=4001 AND class_uid=4003").unwrap(),
        );
        let contra = contra_p.class_uid_set.as_ref().expect("contradiction set");
        assert!(contra.is_empty());
        assert!(!contra.matches(4001));
        assert!(!contra.matches(4003));
    }

    #[test]
    fn t1_6_prefix_suffix_byte_len_rfc1918_eval_folding_and_typed_row_eval() {
        // 1. `PrefixCi` / `SuffixCi` lowering + newline parity!
        let pref_glob = CiCompiledFilter::compile(&FilterExpr::Compare {
            field: "process.name".to_string(),
            op: CmpOp::RegexIgnoreCase,
            value: "^power.*$".to_string(),
        })
        .unwrap();
        assert!(matches!(
            pref_glob.root,
            CiFilterNode::Compare {
                op: CiOp::PrefixCi {
                    reject_newline: true,
                    ..
                },
                ..
            }
        ));
        assert!(pref_glob.eval_json(&serde_json::json!({"process.name": "PowerShell.exe"})));
        assert!(!pref_glob.eval_json(&serde_json::json!({"process.name": "power\nshell"})));
        assert!(!pref_glob.eval_json(&serde_json::json!({"process.name": "cmd.exe"})));

        let pref_sw = CiCompiledFilter::compile(&FilterExpr::Compare {
            field: "process.name".to_string(),
            op: CmpOp::RegexIgnoreCase,
            value: "^power".to_string(),
        })
        .unwrap();
        assert!(matches!(
            pref_sw.root,
            CiFilterNode::Compare {
                op: CiOp::PrefixCi {
                    reject_newline: false,
                    ..
                },
                ..
            }
        ));
        assert!(pref_sw.eval_json(&serde_json::json!({"process.name": "power\nshell"})));

        let suf_glob = CiCompiledFilter::compile(&FilterExpr::Compare {
            field: "process.name".to_string(),
            op: CmpOp::RegexIgnoreCase,
            value: r"^.*\.exe$".to_string(),
        })
        .unwrap();
        assert!(matches!(
            suf_glob.root,
            CiFilterNode::Compare {
                op: CiOp::SuffixCi {
                    reject_newline: true,
                    ..
                },
                ..
            }
        ));
        assert!(suf_glob.eval_json(&serde_json::json!({"process.name": "CMD.EXE"})));
        assert!(!suf_glob.eval_json(&serde_json::json!({"process.name": "cmd\n.exe"})));

        // 2. `ByteLenRange` lowering + UTF-8 character counting + `PreparedColOp::DictLut`!
        let len_expr = compile_len_cmp_filter("query.hostname", &CmpOp::Gte, 30.0).unwrap();
        let len_cf = CiCompiledFilter::compile(&len_expr).unwrap();
        assert!(matches!(
            len_cf.root,
            CiFilterNode::Compare {
                op: CiOp::ByteLenRange { min: 30, max: None },
                ..
            }
        ));
        assert!(len_cf.eval_json(&serde_json::json!({"query.hostname": "a".repeat(30)})));
        assert!(!len_cf.eval_json(&serde_json::json!({"query.hostname": "a".repeat(29)})));
        assert!(len_cf.eval_json(&serde_json::json!({"query.hostname": "é".repeat(30)})));
        assert!(!len_cf.eval_json(&serde_json::json!({"query.hostname": "é".repeat(29)})));

        // 3. `PreparedIpv4Op::Rfc1918Mask` on `ColumnValues::Ipv4` for `is_private_ip` vs `is_public_ip`!
        let priv_expr = FilterExpr::Or(vec![
            FilterExpr::Compare {
                field: "dst_endpoint.ip".to_string(),
                op: CmpOp::Eq,
                value: "10.0.0.0/8".to_string(),
            },
            FilterExpr::Compare {
                field: "dst_endpoint.ip".to_string(),
                op: CmpOp::Eq,
                value: "172.16.0.0/12".to_string(),
            },
            FilterExpr::Compare {
                field: "dst_endpoint.ip".to_string(),
                op: CmpOp::Eq,
                value: "192.168.0.0/16".to_string(),
            },
            FilterExpr::Compare {
                field: "dst_endpoint.ip".to_string(),
                op: CmpOp::Eq,
                value: "127.0.0.0/8".to_string(),
            },
        ]);
        let not_priv_cf =
            CiCompiledFilter::compile(&FilterExpr::Not(Box::new(priv_expr))).unwrap();
        let pub_expr = FilterExpr::And(vec![
            FilterExpr::Compare {
                field: "dst_endpoint.ip".to_string(),
                op: CmpOp::Neq,
                value: String::new(),
            },
            FilterExpr::Not(Box::new(FilterExpr::Or(vec![
                FilterExpr::Compare {
                    field: "dst_endpoint.ip".to_string(),
                    op: CmpOp::Eq,
                    value: "10.0.0.0/8".to_string(),
                },
                FilterExpr::Compare {
                    field: "dst_endpoint.ip".to_string(),
                    op: CmpOp::Eq,
                    value: "172.16.0.0/12".to_string(),
                },
                FilterExpr::Compare {
                    field: "dst_endpoint.ip".to_string(),
                    op: CmpOp::Eq,
                    value: "192.168.0.0/16".to_string(),
                },
                FilterExpr::Compare {
                    field: "dst_endpoint.ip".to_string(),
                    op: CmpOp::Eq,
                    value: "127.0.0.0/8".to_string(),
                },
                FilterExpr::Compare {
                    field: "dst_endpoint.ip".to_string(),
                    op: CmpOp::Eq,
                    value: "169.254.0.0/16".to_string(),
                },
                FilterExpr::Compare {
                    field: "dst_endpoint.ip".to_string(),
                    op: CmpOp::Eq,
                    value: "0.0.0.0/8".to_string(),
                },
            ]))),
        ]);
        let pub_cf = CiCompiledFilter::compile(&pub_expr).unwrap();

        use crate::storage::dremel::PresenceBitmap;
        struct Ipv4MockView {
            ips: Vec<u32>,
            presence: PresenceBitmap,
        }
        impl StripeColumnView for Ipv4MockView {
            fn scalar_value(&self, _field: &str, _row_idx: usize) -> String {
                panic!("T1.6 PreparedIpv4Op::Rfc1918Mask must NOT fall back to string formatting")
            }
            fn array_len(&self, _: &str, _: usize) -> usize {
                0
            }
            fn array_elem_value(&self, _: &str, _: usize, _: usize, _: &str) -> String {
                String::new()
            }
            fn row_matches_keyword(&self, _: usize, _: &dyn Fn(&str) -> bool) -> bool {
                false
            }
            fn ipv4_column(&self, field: &str) -> Option<(&[u32], &PresenceBitmap)> {
                (field == "dst_endpoint.ip").then_some((&self.ips, &self.presence))
            }
        }
        impl CiStripeColumnView for Ipv4MockView {}

        let ips_u32 = vec![
            u32::from(std::net::Ipv4Addr::new(10, 1, 2, 3)),      // 0: private
            u32::from(std::net::Ipv4Addr::new(172, 20, 0, 1)),    // 1: private
            u32::from(std::net::Ipv4Addr::new(192, 168, 1, 9)),   // 2: private
            u32::from(std::net::Ipv4Addr::new(127, 0, 0, 1)),     // 3: loopback
            u32::from(std::net::Ipv4Addr::new(169, 254, 1, 1)),   // 4: link-local (NOT private, NOT public!)
            u32::from(std::net::Ipv4Addr::new(0, 0, 0, 0)),       // 5: zero net (NOT public)
            u32::from(std::net::Ipv4Addr::new(8, 8, 8, 8)),       // 6: public
            0u32,                                                 // 7: null
        ];
        let mut presence = PresenceBitmap::new_all_false(8);
        for i in 0..7 {
            presence.set(i, true);
        }
        let view = Ipv4MockView {
            ips: ips_u32,
            presence,
        };
        let prep_not_priv = CiStripePreparedEval::prepare(&not_priv_cf.root, &view);
        assert!(matches!(
            prep_not_priv,
            CiStripePreparedEval::Ipv4Op {
                op: PreparedIpv4Op::Rfc1918Mask {
                    include_link_local: false,
                    include_zero: false,
                    negated: true
                },
                ..
            }
        ));
        let got_not_priv: Vec<bool> = (0..8).map(|r| prep_not_priv.eval_row(&view, r)).collect();
        // Rows 0..=3 are private -> false; 169.254.1.1, 0.0.0.0, 8.8.8.8, and null -> true
        assert_eq!(
            got_not_priv,
            vec![false, false, false, false, true, true, true, true]
        );

        let prep_pub = CiStripePreparedEval::prepare(&pub_cf.root, &view);
        let got_pub: Vec<bool> = (0..8).map(|r| prep_pub.eval_row(&view, r)).collect();
        // ONLY 8.8.8.8 (row 6) is public (169.254.1.1, 0.0.0.0, and null are excluded)!
        assert_eq!(
            got_pub,
            vec![false, false, false, false, false, false, true, false]
        );

        // 4. Pass 0.5 + Pass 1.2 + Pass 1.25 unlock Q68/Q84/Q85/Q87/Q88/Q89 shapes into Gear-1!
        for q in [
            r#"activity_name="network_connection" | eval ext=if(is_private_ip(dst_endpoint.ip),"internal","external") | where ext="external" | stats count as ext_dns, dc(dst_endpoint.ip) as resolvers by device.hostname | sort -resolvers | head 50"#,
            r#"activity_name="network_connection" | eval priv=is_private_ip(dst_endpoint.ip) | where priv=false | where dst_endpoint.port=4444 OR dst_endpoint.port=8443 | stats count by device.hostname, dst_endpoint.ip | sort -count | head 20"#,
            r#"activity_name="network_connection" | eval priv=is_private_ip(dst_endpoint.ip) | where priv=false | timechart span=1h count by dst_endpoint.port"#,
            r#"activity_name="dns_query" | eval qlen=len(query.hostname) | where qlen >= 30 | stats count by device.hostname, query.hostname, qlen | sort -qlen | head 20"#,
        ] {
            let plan = optimize_plan(parse_npl(q).unwrap());
            assert_eq!(
                plan.gear,
                ExecutionGear::Gear1PureRust,
                "expected Gear1PureRust for `{q}`, stages={:?}",
                plan.stages
            );
            assert!(
                !matches!(plan.stages.first(), Some(PipeStage::Eval { .. })),
                "pre-agg Eval must be folded/commuted for `{q}`, stages={:?}",
                plan.stages
            );
        }

        // 5. Zero-allocation `eval_typed_row` matches `eval_json` across all typed cell kinds!
        let f_typed = CiCompiledFilter::compile(&FilterExpr::And(vec![
            FilterExpr::Compare {
                field: "count".to_string(),
                op: CmpOp::Gte,
                value: "10".to_string(),
            },
            FilterExpr::Compare {
                field: "host".to_string(),
                op: CmpOp::Eq,
                value: "SRV-01".to_string(),
            },
            FilterExpr::Compare {
                field: "ratio".to_string(),
                op: CmpOp::Gt,
                value: "0.5".to_string(),
            },
            FilterExpr::Compare {
                field: "ok".to_string(),
                op: CmpOp::Eq,
                value: "true".to_string(),
            },
        ]))
        .unwrap();
        let col_map: HashMap<&str, usize> =
            [("count", 0), ("host", 1), ("ratio", 2), ("ok", 3)]
                .into_iter()
                .collect();
        let row_hit = [
            TypedCellRef::U64(12),
            TypedCellRef::Str("srv-01"),
            TypedCellRef::F64(0.75),
            TypedCellRef::Bool(true),
        ];
        let row_miss = [
            TypedCellRef::U64(9),
            TypedCellRef::Str("srv-01"),
            TypedCellRef::F64(0.75),
            TypedCellRef::Bool(true),
        ];
        assert!(f_typed.eval_typed_row(&col_map, row_hit.len(), &|i| row_hit[i]));
        assert!(!f_typed.eval_typed_row(&col_map, row_miss.len(), &|i| row_miss[i]));
    }

    #[test]
    fn fable_p1_8_and_p2_http_url_class_uid_and_is_public_ip_false_soundness() {
        // 1. P1 #8: `http_request.url.*` has cross-class compat aliases (`query.hostname` in 4003,
        //    `url.hostname`/`url.url_string` in 4001/0) -> MUST NOT infer a narrow `ClassUidSet`!
        for field in [
            "http_request.url",
            "http_request.url.hostname",
            "http_request.url.url_string",
            "http_request.url.full_url",
            "http_request.url.path",
        ] {
            assert!(
                infer_class_uid_from_positive_field(field).is_none(),
                "{field} must return None to prevent false-negative class pruning"
            );
        }
        // Non-url `http_request.*` and `http_response.*` have zero cross-class compat aliases -> kept!
        for field in [
            "http_request.http_method",
            "http_request.user_agent",
            "http_response.code",
        ] {
            let set = infer_class_uid_from_positive_field(field)
                .unwrap_or_else(|| panic!("expected ClassUidSet for {field}"));
            assert!(set.matches(4002));
            assert!(!set.matches(4003));
        }

        // 2. P2 `is_public_ip(...)=false`: MUST NOT be rewritten into IPv4-only CIDR checks
        //    (must keep Eval+Where intact so IPv6 & malformed IPs are NOT dropped!).
        let false_plan = optimize_plan(
            parse_npl(
                r#"* | eval is_pub = is_public_ip(dst_endpoint.ip) | where is_pub = false | stats count"#,
            )
            .unwrap(),
        );
        assert!(
            matches!(false_plan.scan_filter, FilterExpr::True),
            "is_public_ip=false must NOT be rewritten into scan_filter, got {:?}",
            false_plan.scan_filter
        );
        assert!(
            false_plan
                .stages
                .iter()
                .any(|s| matches!(s, PipeStage::Eval { target, .. } if target == "is_pub")),
            "eval is_pub must be retained for is_public_ip=false"
        );

        let false_if_plan = optimize_plan(
            parse_npl(
                r#"* | eval zone = if(is_public_ip(dst_endpoint.ip), "pub", "nonpub") | where zone = "nonpub" | stats count"#,
            )
            .unwrap(),
        );
        assert!(
            matches!(false_if_plan.scan_filter, FilterExpr::True),
            "if(is_public_ip(...))=false branch must NOT rewrite into IPv4-only scan_filter"
        );

        // 3. Positive `is_public_ip(...)=true` DOES fold cleanly into `scan_filter` AND still
        //    rejects IPv6, malformed IPs, empty strings, and private/loopback/link-local/0/8!
        let true_plan = optimize_plan(
            parse_npl(
                r#"* | eval is_pub = is_public_ip(dst_endpoint.ip) | where is_pub = true | stats count"#,
            )
            .unwrap(),
        );
        let pub_cf = CiCompiledFilter::compile(&true_plan.scan_filter).unwrap();
        assert!(pub_cf.eval_json(&serde_json::json!({"dst_endpoint.ip": "8.8.8.8"})));
        assert!(pub_cf.eval_json(&serde_json::json!({"dst_endpoint.ip": "::ffff:8.8.8.8"})));
        assert!(!pub_cf.eval_json(&serde_json::json!({"dst_endpoint.ip": "10.0.0.1"})));
        assert!(!pub_cf.eval_json(&serde_json::json!({"dst_endpoint.ip": "169.254.1.1"})));
        assert!(!pub_cf.eval_json(&serde_json::json!({"dst_endpoint.ip": "0.0.0.1"})));
        assert!(!pub_cf.eval_json(&serde_json::json!({"dst_endpoint.ip": "2001:db8::1"})));
        assert!(!pub_cf.eval_json(&serde_json::json!({"dst_endpoint.ip": "not-an-ip"})));
        assert!(!pub_cf.eval_json(&serde_json::json!({"dst_endpoint.ip": ""})));
    }

    #[test]
    fn rc4_fix4_pure_meta_filter_excluded_class_uids_and_contradictions() {
        // 1. `class_uid != 2004`
        let p1 = optimize_plan(parse_npl("class_uid != 2004 | stats count by class_uid").unwrap());
        let pmf1 = analyze_pure_meta_filter(&p1.scan_filter)
            .expect("class_uid != 2004 must be recognized as PureMetaFilter");
        assert_eq!(pmf1.class_uid, None);
        assert_eq!(pmf1.excluded_class_uids, vec![2004]);
        assert!(!pmf1.matches_class_uid(2004));
        assert!(pmf1.matches_class_uid(1007));
        assert!(pmf1.matches_class_uid(3002));

        // 2. `NOT (class_uid = 2004)`
        let p2 = optimize_plan(
            parse_npl("NOT (class_uid = 2004) | stats count by source_type").unwrap(),
        );
        let pmf2 = analyze_pure_meta_filter(&p2.scan_filter)
            .expect("NOT (class_uid = 2004) must be recognized as PureMetaFilter");
        assert_eq!(pmf2.excluded_class_uids, vec![2004]);
        assert!(!pmf2.matches_class_uid(2004));
        assert!(pmf2.matches_class_uid(4001));

        // 3. `NOT (class_uid = 2004 OR class_uid = 3002)` + time bounds
        let p3 = optimize_plan(
            parse_npl(
                "event_time_ms >= 1000 AND event_time_ms <= 5000 AND NOT (class_uid = 2004 OR class_uid = 3002) | stats count by class_uid",
            )
            .unwrap(),
        );
        let pmf3 = analyze_pure_meta_filter(&p3.scan_filter)
            .expect("time bounds + NOT (class_uid OR ...) must be PureMetaFilter");
        assert_eq!(pmf3.min_time_ms, Some(1000));
        assert_eq!(pmf3.max_time_ms, Some(5000));
        assert_eq!(pmf3.excluded_class_uids, vec![2004, 3002]);
        assert!(!pmf3.matches_class_uid(2004));
        assert!(!pmf3.matches_class_uid(3002));
        assert!(pmf3.matches_class_uid(1007));

        // 4. `NOT (class_uid IN (2004, 4001))` constructed directly as `FilterExpr`
        let f_in = FilterExpr::Not(Box::new(FilterExpr::InSet {
            field: "class_uid".to_string(),
            values: std::sync::Arc::new(vec!["2004".to_string(), "4001".to_string()]),
        }));
        let pmf4 = analyze_pure_meta_filter(&f_in)
            .expect("NOT (class_uid IN (...)) must be PureMetaFilter");
        assert_eq!(pmf4.excluded_class_uids, vec![2004, 4001]);
        assert!(!pmf4.matches_class_uid(2004));
        assert!(!pmf4.matches_class_uid(4001));
        assert!(pmf4.matches_class_uid(3002));

        // 5. Contradiction `class_uid = 2004 AND class_uid != 2004` must return None (safe fallback)
        let f_contra = FilterExpr::And(vec![
            FilterExpr::Compare {
                field: "class_uid".to_string(),
                op: CmpOp::Eq,
                value: "2004".to_string(),
            },
            FilterExpr::Compare {
                field: "class_uid".to_string(),
                op: CmpOp::Neq,
                value: "2004".to_string(),
            },
        ]);
        assert!(
            analyze_pure_meta_filter(&f_contra).is_none(),
            "contradictory class_uid filter must not produce a PureMetaFilter"
        );
    }

    #[test]
    fn configured_gear1_max_groups_respects_budget_and_explicit_overrides() {
        assert_eq!(parse_gear1_max_groups(None, 524_288), 524_288);
        assert_eq!(parse_gear1_max_groups(Some(""), 524_288), 524_288);
        assert_eq!(parse_gear1_max_groups(Some("auto"), 524_288), 524_288);
        assert_eq!(parse_gear1_max_groups(Some(" AUTO "), 131_072), 131_072);
        assert_eq!(parse_gear1_max_groups(Some("bad"), 131_072), 131_072);
        assert_eq!(
            parse_gear1_max_groups(Some("1024"), 524_288),
            GEAR1_MAX_GROUPS
        );
        assert_eq!(parse_gear1_max_groups(Some("250000"), 524_288), 250_000);
        assert_eq!(
            parse_gear1_max_groups(Some("99999999"), 524_288),
            GEAR1_MAX_GROUPS_CEILING
        );
        let live = configured_gear1_max_groups();
        assert!((GEAR1_MAX_GROUPS..=GEAR1_MAX_GROUPS_CEILING).contains(&live));
    }

    #[test]
    fn regression_p1_10_and_typed_btree_json_string_array_parity() {
        // 1. P1-10: `arr[].sub != "false"` must use negated-existential (`!any`) semantics on
        //    `[{"granted":true},{"granted":false}]` -> FALSE (NOT true!) across JSON, TypedRow,
        //    and BTreeRow evaluators!
        let auth_json = r#"[{"granted":true,"permission":"p1"},{"granted":false,"permission":"p2"}]"#;
        let neq_filter = CiCompiledFilter::compile(&FilterExpr::Compare {
            field: "unmapped.authorization_info[].granted".to_string(),
            op: CmpOp::Neq,
            value: "false".to_string(),
        })
        .unwrap();
        let all_true_json = r#"[{"granted":true},{"granted":true}]"#;

        // JSON evaluator
        let doc_mixed = serde_json::json!({
            "unmapped": { "authorization_info": auth_json }
        });
        let doc_all_true = serde_json::json!({
            "unmapped": { "authorization_info": all_true_json }
        });
        assert!(
            !neq_filter.eval_json_with_compat(&doc_mixed, OcsfVersion::V1_10, 6003, None),
            "eval_ci_node_json: arr[].sub != 'false' must be FALSE when any element is false"
        );
        assert!(
            neq_filter.eval_json_with_compat(&doc_all_true, OcsfVersion::V1_10, 6003, None),
            "eval_ci_node_json: arr[].sub != 'false' must be TRUE when no element is false"
        );

        // TypedRow evaluator
        let mut col_idx = HashMap::new();
        col_idx.insert("unmapped.authorization_info", 0usize);
        assert!(
            !neq_filter.eval_typed_row(&col_idx, 1, &|_| TypedCellRef::Str(auth_json)),
            "eval_typed_row: arr[].sub != 'false' must be FALSE when any element is false"
        );
        assert!(
            neq_filter.eval_typed_row(&col_idx, 1, &|_| TypedCellRef::Str(all_true_json)),
            "eval_typed_row: arr[].sub != 'false' must be TRUE when no element is false"
        );

        // BTreeMap evaluator
        let mut row_mixed: BTreeMap<String, Value> = BTreeMap::new();
        row_mixed.insert(
            "unmapped.authorization_info".to_string(),
            Value::String(auth_json.to_string()),
        );
        let mut row_all_true: BTreeMap<String, Value> = BTreeMap::new();
        row_all_true.insert(
            "unmapped.authorization_info".to_string(),
            Value::String(all_true_json.to_string()),
        );
        assert!(
            !neq_filter.eval_btree_row(&row_mixed),
            "eval_ci_node_btree: arr[].sub != 'false' must be FALSE when any element is false"
        );
        assert!(
            neq_filter.eval_btree_row(&row_all_true),
            "eval_ci_node_btree: arr[].sub != 'false' must be TRUE when no element is false"
        );

        // 2. 1.8: `eval_typed_row` and `btree_extract_array_elems` resolve arrays nested inside
        //    JSON-encoded parent columns AND JSON-encoded `"unmapped"` root!
        let props_json = r#"{"targetResources":[{"type":"User","name":"alice"}]}"#;
        let elem_filter = CiCompiledFilter::compile(&FilterExpr::ArrayElemMatch {
            array_path: "unmapped.properties.targetResources".to_string(),
            predicates: vec![("type".to_string(), CmpOp::Eq, "User".to_string())],
        })
        .unwrap();
        let bracket_filter = CiCompiledFilter::compile(&FilterExpr::Compare {
            field: "unmapped.properties.targetResources[].type".to_string(),
            op: CmpOp::Eq,
            value: "User".to_string(),
        })
        .unwrap();

        let mut props_idx = HashMap::new();
        props_idx.insert("unmapped.properties", 0usize);
        assert!(elem_filter.eval_typed_row(&props_idx, 1, &|_| TypedCellRef::Str(props_json)));
        assert!(bracket_filter.eval_typed_row(&props_idx, 1, &|_| TypedCellRef::Str(props_json)));

        let mut props_row: BTreeMap<String, Value> = BTreeMap::new();
        props_row.insert(
            "unmapped.properties".to_string(),
            Value::String(props_json.to_string()),
        );
        assert!(elem_filter.eval_btree_row(&props_row));
        assert!(bracket_filter.eval_btree_row(&props_row));

        let unmapped_root_json = r#"{"properties":{"targetResources":[{"type":"User","name":"bob"}]}}"#;
        let mut root_idx = HashMap::new();
        root_idx.insert("unmapped", 0usize);
        assert!(elem_filter.eval_typed_row(&root_idx, 1, &|_| TypedCellRef::Str(unmapped_root_json)));
        assert!(bracket_filter.eval_typed_row(&root_idx, 1, &|_| TypedCellRef::Str(unmapped_root_json)));

        let mut root_row: BTreeMap<String, Value> = BTreeMap::new();
        root_row.insert(
            "unmapped".to_string(),
            Value::String(unmapped_root_json.to_string()),
        );
        assert!(elem_filter.eval_btree_row(&root_row));
        assert!(bracket_filter.eval_btree_row(&root_row));
    }

    #[test]
    fn rc3_ws2_spool_npl_lexer_in_list_dotall_like_ipv6_and_stats_count_by_count() {
        // 1. `tokenize_filter` & `split_pipes`: Windows paths without C-escape corruption,
        //    trailing backslash before pipe, UNC paths, single-quoted verbatim, and unquoted
        //    `/admin | prevalence` path (NOT falsely consumed as regex).
        let plan_win = parse_npl(r#"file.path="C:\Windows\System32\net.exe""#).unwrap();
        let cf_win = CiCompiledFilter::compile(&plan_win.search).unwrap();
        assert!(cf_win.eval_json(&serde_json::json!({"file.path": r"C:\Windows\System32\net.exe"})));
        assert!(!cf_win.eval_json(&serde_json::json!({"file.path": "C:WindowsSystem32\net.exe"})));

        let plan_trail = parse_npl(r#"file.path="C:\Windows\System32\" | stats count"#).unwrap();
        assert_eq!(plan_trail.stages.len(), 1);
        let cf_trail = CiCompiledFilter::compile(&plan_trail.search).unwrap();
        assert!(cf_trail.eval_json(&serde_json::json!({"file.path": r"C:\Windows\System32\"})));

        let plan_unc = parse_npl(r#"file.path="\\fileserver\share\payload.dll""#).unwrap();
        let cf_unc = CiCompiledFilter::compile(&plan_unc.search).unwrap();
        assert!(cf_unc.eval_json(&serde_json::json!({"file.path": r"\\fileserver\share\payload.dll"})));

        let plan_sq_raw = parse_npl(r#"file.path='C:\Windows\a'"#).unwrap();
        let cf_sq_raw = CiCompiledFilter::compile(&plan_sq_raw.search).unwrap();
        assert!(cf_sq_raw.eval_json(&serde_json::json!({"file.path": r"C:\Windows\a"})));

        let plan_sq_unc = parse_npl(r#"file.path='\\fileserver\share\a.dll'"#).unwrap();
        let cf_sq_unc = CiCompiledFilter::compile(&plan_sq_unc.search).unwrap();
        assert!(cf_sq_unc.eval_json(&serde_json::json!({"file.path": r"\\fileserver\share\a.dll"})));

        let parts = split_pipes("http_request.url.path=/admin | stats count").unwrap();
        assert_eq!(parts.len(), 2, "unquoted /admin must not swallow pipe: {parts:?}");

        // 2. `/pat/m` & `/pat/s` regex flags preserved in `nano-spool` parser.
        let plan_flags = parse_npl(r#"message=/^line2$/m AND raw=/a.*b/s"#).unwrap();
        let cf_flags = CiCompiledFilter::compile(&plan_flags.search).unwrap();
        assert!(cf_flags.eval_json(&serde_json::json!({
            "message": "line1\nline2\nline3",
            "raw": "a\nb"
        })));
        assert!(!cf_flags.eval_json(&serde_json::json!({
            "message": "line1 line2",
            "raw": "a\nb"
        })));

        // 3. P0-4: `IN ("*", "a*b")` matches ONLY exact literals (no wildcard/existence expansion).
        let plan_in = parse_npl(r#"process.cmd_line IN ("*", "a*b")"#).unwrap();
        let cf_in = CiCompiledFilter::compile(&plan_in.search).unwrap();
        assert!(cf_in.eval_json(&serde_json::json!({"process.cmd_line": "*"})));
        assert!(cf_in.eval_json(&serde_json::json!({"process.cmd_line": "a*b"})));
        assert!(!cf_in.eval_json(&serde_json::json!({"process.cmd_line": "powershell.exe"})));
        assert!(!cf_in.eval_json(&serde_json::json!({"process.cmd_line": "axxxb"})));

        // 4. P0-3: Multiline `(?s)` dotall for globs (`foo*`, `*bar`, `a?b`) and `LIKE`.
        for npl in [
            r#"message="foo*""#,
            r#"message="*bar""#,
            r#"message="a?b""#,
            r#"message LIKE "foo%bar""#,
        ] {
            let p = parse_npl(npl).unwrap();
            let cf = CiCompiledFilter::compile(&p.search).unwrap();
            let val = if npl.contains("a?b") { "a\nb" } else { "foo\nmiddle\nbar" };
            assert!(
                cf.eval_json(&serde_json::json!({"message": val})),
                "`{npl}` must match multiline `{val:?}`"
            );
        }

        // 5. P0-6: `LIKE` backslash parity (`\%`, `\_`, `\\` escape; lone Windows `\` literal).
        let p_esc = parse_npl(r#"service LIKE "svc\_%""#).unwrap();
        let cf_esc = CiCompiledFilter::compile(&p_esc.search).unwrap();
        assert!(cf_esc.eval_json(&serde_json::json!({"service": "svc_prod"})));
        assert!(!cf_esc.eval_json(&serde_json::json!({"service": "svcxprod"})));

        let p_pct = parse_npl(r#"note LIKE "100\%""#).unwrap();
        let cf_pct = CiCompiledFilter::compile(&p_pct.search).unwrap();
        assert!(cf_pct.eval_json(&serde_json::json!({"note": "100%"})));
        assert!(!cf_pct.eval_json(&serde_json::json!({"note": "1000"})));

        let p_win_like = parse_npl(r#"file.path LIKE "C:\Windows\cmd%""#).unwrap();
        let cf_win_like = CiCompiledFilter::compile(&p_win_like.search).unwrap();
        assert!(cf_win_like.eval_json(&serde_json::json!({"file.path": r"C:\Windows\cmd.exe"})));
        assert!(!cf_win_like.eval_json(&serde_json::json!({"file.path": r"C:Windowscmd.exe"})));

        let p_win_dir = parse_npl(r#"file.path LIKE "C:\Windows\\%""#).unwrap();
        let cf_win_dir = CiCompiledFilter::compile(&p_win_dir.search).unwrap();
        assert!(cf_win_dir.eval_json(&serde_json::json!({"file.path": r"C:\Windows\cmd.exe"})));

        // 6. `match()` is case-sensitive by default (matching ClickHouse + docs) and honors `(?i)`.
        assert!(!eval_cached_regex_match("PowerShell.EXE", "powershell\\.exe"));
        assert!(eval_cached_regex_match("PowerShell.EXE", "(?i)powershell\\.exe"));

        // 6b. Unquoted Unix/URL paths (`/admin | stats count`, later `https://...`) parse cleanly
        //     without triggering `unterminated regex literal` or swallowing pipes.
        let p_path = parse_npl("http_request.url.path=/admin | stats count").unwrap();
        assert_eq!(p_path.stages.len(), 1);
        assert!(matches!(
            &p_path.search,
            FilterExpr::Compare { field, op: CmpOp::Eq, value }
                if field == "http_request.url.path" && value == "/admin"
        ));
        let p_path_url =
            parse_npl(r#"http_request.url.path=/admin | where url="https://example.com""#).unwrap();
        assert_eq!(p_path_url.stages.len(), 1);
        // Valid regexes containing ` | ` or trailing `:` must NOT be split or turned into plain words!
        let p_re_alt = parse_npl("message=/error | warning/").unwrap();
        assert!(p_re_alt.stages.is_empty());
        assert!(matches!(
            &p_re_alt.search,
            FilterExpr::Compare { op: CmpOp::RegexIgnoreCase, value, .. } if value == "error | warning"
        ));
        let p_re_colon = parse_npl("message=/user:|pass:/").unwrap();
        assert!(p_re_colon.stages.is_empty());
        assert!(matches!(
            &p_re_colon.search,
            FilterExpr::Compare { op: CmpOp::RegexIgnoreCase, value, .. } if value == "user:|pass:"
        ));
        let p_re_end_colon = parse_npl("message=/error:/").unwrap();
        assert!(matches!(
            &p_re_end_colon.search,
            FilterExpr::Compare { op: CmpOp::RegexIgnoreCase, value, .. } if value == "error:"
        ));

        // 6c. Single-quoted web/SOAR doubled literal round-trips while regex RHS stays raw.
        let p_sq_rt = parse_npl(r#"command_line='"C:\\Program Files\\a.exe" -k'"#).unwrap();
        assert!(matches!(
            &p_sq_rt.search,
            FilterExpr::Compare { value, .. } if value == r#""C:\Program Files\a.exe" -k"#
        ));
        let p_sq_re = parse_npl(r#"command_line =~ 'C:\\Windows\\System32'"#).unwrap();
        assert!(matches!(
            &p_sq_re.search,
            FilterExpr::Compare { value, .. } if value == r"C:\\Windows\\System32"
        ));

        // 7. `parse_ip_cidr` IPv4-mapped IPv6 `/96..=128` folding & IPv6 private/public checks.
        let cidr = parse_ip_cidr("::ffff:10.0.0.0/104").expect("IPv4-mapped IPv6 /104 must parse");
        assert!(ip_str_in_cidr("10.42.1.2", cidr));
        assert!(ip_str_in_cidr("::ffff:10.42.1.2", cidr));
        assert!(!ip_str_in_cidr("11.0.0.1", cidr));

        assert!(is_rfc1918_ip("::1"));
        assert!(is_rfc1918_ip("fc00::1"));
        assert!(is_rfc1918_ip("fe80::1"));
        assert!(!is_rfc1918_ip("2001:4860:4860::8888"));
        assert!(is_public_ip_str("2001:4860:4860::8888"));
        assert!(!is_public_ip_str("2001:db8::1"));
        assert!(!is_public_ip_str("fe80::1"));
        assert!(!is_public_ip_str("ff02::1"));
        assert!(!is_public_ip_str("::"));

        // 8. `ArrayElemMatch` on primitive IP array (`device.ips`).
        let ip_arr_expr = FilterExpr::ArrayElemMatch {
            array_path: "device.ips".into(),
            predicates: vec![(String::new(), CmpOp::Eq, "10.0.0.0/8".into())],
        };
        let cf_ip_arr = CiCompiledFilter::compile(&ip_arr_expr).unwrap();
        assert!(cf_ip_arr.eval_json(&serde_json::json!({"device.ips": ["10.9.8.7", "8.8.8.8"]})));
        assert!(!cf_ip_arr.eval_json(&serde_json::json!({"device.ips": ["8.8.8.8", "1.1.1.1"]})));

        // 9. Empirical RC-10: `stats count by count` disambiguates default aggregate to `count()`.
        let p_cnt = parse_npl("* | stats count by count").unwrap();
        match &p_cnt.stages[0] {
            PipeStage::Stats { aggs, by } => {
                assert_eq!(by, &vec!["count".to_string()]);
                assert_eq!(aggs[0].alias, "count()");
            }
            other => panic!("expected Stats, got {other:?}"),
        }

        // 10. Bare interior wildcard keyword (`powershell*.exe`, `cmd?exe`).
        let p_kw = parse_npl("powershell*.exe").unwrap();
        let cf_kw = CiCompiledFilter::compile(&p_kw.search).unwrap();
        assert!(cf_kw.eval_json(&serde_json::json!({"process.cmd_line": "PowerShell_ise.exe"})));
        assert!(!cf_kw.eval_json(&serde_json::json!({"process.cmd_line": "notepad.exe"})));
    }

    #[test]
    fn parse_agg_func_handles_multibyte_utf8_arg_without_panicking() {
        // Regression: `trimmed[..4]` panicked when byte index 4 landed inside a multi-byte UTF-8 char.
        let agg = parse_agg_func("sum(日本語フィールド)").expect("non-ASCII field arg must not panic");
        assert!(matches!(agg, AggFunc::Sum(ref f) if f == "日本語フィールド"));

        let agg_short = parse_agg_func("count(日本語)").expect("9-byte non-ASCII arg must not panic");
        assert!(matches!(agg_short, AggFunc::CountField(ref f) if f == "日本語"));

        // `func(eval(<expr>))` wrapper must still parse cleanly.
        let eval_agg = parse_agg_func("sum(EVAL(a + b))").expect("eval wrapper must still parse");
        assert!(matches!(eval_agg, AggFunc::EvalArg { kind: EvalAggKind::Sum, .. }));
    }

    /// NAN-6179: arithmetic on typed numbers equals arithmetic on their text, for each kind of
    /// value a field can hold, and only arithmetic takes that path.
    #[test]
    fn eval_arithmetic_matches_the_text_path() {
        let texts = [
            "0", "-0", "7", "-7", " 42 ", "2.5", "1e300", "-1e-300", "9007199254740993",
            "18446744073709551615", "-9223372036854775808", "0.1", "true", "FALSE", "", "abc",
            "NaN", "inf", "1e400",
        ];
        let exprs = [
            "a+b", "a-b", "a*b", "a/b", "a%b", "-a", "-(a-b)", "(a+b)*2/(b-1)", "a/0", "a%0",
            "a*1e308*10-b", "a+0.1+0.2",
        ];
        for text in exprs {
            let plan = parse_and_optimize(&format!("* | eval t={text}")).unwrap();
            let Some(PipeStage::Eval { expr, .. }) = plan.stages.first() else {
                panic!("{text}: {:?}", plan.stages);
            };
            for a in texts {
                for b in texts {
                    let field = |f: &str| if f == "a" { a } else { b };
                    assert_eq!(
                        expr.eval_arithmetic(&|f| parse_eval_num(field(f))),
                        Some(expr.eval_to_json_value(&|f| field(f).to_string())),
                        "{text} with a={a:?} b={b:?}"
                    );
                }
            }
        }
        for text in ["a", "1", "a.b", "if(a>b,a,b)", "len(a)+1", "a>b", "abs(a)*2"] {
            let plan = parse_and_optimize(&format!("* | eval t={text}")).unwrap();
            let Some(PipeStage::Eval { expr, .. }) = plan.stages.first() else {
                panic!("{text}: {:?}", plan.stages);
            };
            assert_eq!(expr.eval_arithmetic(&|_| 1.0), None, "{text}");
        }
    }

    #[test]
    fn nan6244_double_quoted_lhs_field_names_parse_identically_to_unquoted() {
        // Exact production failure repro + all supported comparison/membership operators.
        for (quoted, unquoted) in [
            (
                r#"source_type=gcp_audit "actor.user.email_addr"="alice@example.com""#,
                r#"source_type=gcp_audit actor.user.email_addr="alice@example.com""#,
            ),
            (
                r#"class_uid=6003 source_type=gcp_audit "actor.user.name" = "managed-provisioner@nano-rs.iam.gserviceaccount.com" | stats count, dc("api.operation") by "actor.user.name""#,
                r#"class_uid=6003 source_type=gcp_audit actor.user.name = "managed-provisioner@nano-rs.iam.gserviceaccount.com" | stats count, dc(api.operation) by actor.user.name"#,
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
                r#"* | table "actor.user.email_addr", "api.operation" | sort -"actor.user.email_addr""#,
                r#"* | table actor.user.email_addr, api.operation | sort -actor.user.email_addr"#,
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
            (
                r#"* | where "actor.user.name" <> /admin|root/"#,
                r#"* | where actor.user.name != /admin|root/"#,
            ),
        ] {
            let p_quoted = parse_npl(quoted)
                .unwrap_or_else(|e| panic!("quoted query must parse: `{quoted}` -> {e:#}"));
            let p_unquoted = parse_npl(unquoted)
                .unwrap_or_else(|e| panic!("unquoted query must parse: `{unquoted}` -> {e:#}"));
            assert_eq!(
                p_quoted.search, p_unquoted.search,
                "quoted LHS `{quoted}` search filter must parse identically to `{unquoted}`"
            );
            assert_eq!(
                format!("{:?}", p_quoted.stages),
                format!("{:?}", p_unquoted.stages),
                "quoted LHS `{quoted}` stages must parse identically to `{unquoted}`"
            );
        }

        // Vendor dotted label paths under `unmapped.` parse as field comparisons.
        let label = parse_npl(r#""unmapped.labels.k8s-pod/app"="web""#).unwrap();
        assert_eq!(
            label.search,
            FilterExpr::Compare {
                field: "unmapped.labels.k8s-pod/app".to_string(),
                op: CmpOp::Eq,
                value: "web".to_string(),
            }
        );

        // Quote-aware splitting preserves spaces inside vendor field names across
        // `table`, `fields`, `sort`, and `stats ... by`.
        let p_spaced = parse_npl(
            r#"* | table "unmapped.User Agent", "actor.user.email_addr" | fields "unmapped.User Agent", "actor.user.email_addr" | sort -"unmapped.User Agent", "actor.user.email_addr" desc | stats count by "unmapped.User Agent", "actor.user.email_addr""#,
        )
        .unwrap();
        assert_eq!(p_spaced.stages.len(), 4);
        assert!(matches!(
            &p_spaced.stages[0],
            PipeStage::Table(cols) if cols == &vec!["unmapped.User Agent".to_string(), "actor.user.email_addr".to_string()]
        ));
        assert!(matches!(
            &p_spaced.stages[1],
            PipeStage::Table(cols) if cols == &vec!["unmapped.User Agent".to_string(), "actor.user.email_addr".to_string()]
        ));
        assert!(matches!(
            &p_spaced.stages[2],
            PipeStage::Sort(keys)
                if keys.len() == 2
                    && keys[0].field == "unmapped.User Agent"
                    && keys[0].descending
                    && keys[1].field == "actor.user.email_addr"
                    && keys[1].descending
        ));
        assert!(matches!(
            &p_spaced.stages[3],
            PipeStage::Stats { by, .. }
                if by == &vec!["unmapped.User Agent".to_string(), "actor.user.email_addr".to_string()]
        ));

        // Standalone quoted strings (no following operator) MUST remain free-text keyword searches.
        assert_eq!(
            parse_npl(r#""actor.user.email_addr""#).unwrap().search,
            FilterExpr::Keyword("actor.user.email_addr".to_string())
        );
        assert_eq!(
            parse_npl(r#""failed login""#).unwrap().search,
            FilterExpr::Keyword("failed login".to_string())
        );
        assert_eq!(
            parse_npl(r#""error connecting" AND source_type=gcp_audit"#)
                .unwrap()
                .search,
            FilterExpr::And(vec![
                FilterExpr::Keyword("error connecting".to_string()),
                FilterExpr::Compare {
                    field: "source_type".to_string(),
                    op: CmpOp::Eq,
                    value: "gcp_audit".to_string(),
                },
            ])
        );
        assert_eq!(
            parse_npl(r#""actor.user.email_addr" NOT "bob""#).unwrap().search,
            FilterExpr::And(vec![
                FilterExpr::Keyword("actor.user.email_addr".to_string()),
                FilterExpr::Not(Box::new(FilterExpr::Keyword("bob".to_string()))),
            ])
        );

        // Invalid field names (spaces, `-`/`/` outside `unmapped.`/`ext.`, empty, leading
        // digit/dollar, single quotes) MUST NOT silently turn into invalid field filters.
        for bad in [
            r#""has spaces"="foo""#,
            r#""has spaces" IN ("a", "b")"#,
            r#""has spaces" =~ "foo""#,
            r#"""="foo""#,
            r#""$user"="*""#,
            r#""123"="456""#,
            r#""alice@example.com"="alice@example.com""#,
            r#""app.us-east-1"="app.us-east-1""#,
            r#""labels.k8s-pod/app"="web""#,
            r#""unmapped..foo"="v""#,
            r#""unmapped.   "="v""#,
            r#"'actor.user.email_addr'="alice@example.com""#,
        ] {
            assert!(
                parse_npl(bad).is_err(),
                "invalid quoted LHS `{bad}` must not become a field filter"
            );
        }
        // `"has spaces" CONTAINS "foo"` falls back to three implicit-AND keywords, NEVER Compare.
        assert_eq!(
            parse_npl(r#""has spaces" CONTAINS "foo""#).unwrap().search,
            FilterExpr::And(vec![
                FilterExpr::Keyword("has spaces".to_string()),
                FilterExpr::Keyword("CONTAINS".to_string()),
                FilterExpr::Keyword("foo".to_string()),
            ])
        );

        // `| where "a" = "b"`, `| where "status" = "status"`, and `| where 'unmapped.foo'="bar"`
        // keep string-literal comparison semantics via eval lowering.
        for (where_q, exp_l, exp_r) in [
            (r#"* | where "a" = "b""#, "a", "b"),
            (r#"* | where "status" = "status""#, "status", "status"),
            (r#"* | where 'unmapped.foo'="bar""#, "unmapped.foo", "bar"),
        ] {
            let where_lit = parse_npl(where_q).unwrap();
            assert!(
                matches!(
                    where_lit.stages.first(),
                    Some(PipeStage::Eval {
                        expr: EvalExpr::FuncCall { args, .. },
                        ..
                    }) if matches!(
                        args.first(),
                        Some(EvalExpr::Binary {
                            op: BinOp::Eq,
                            left,
                            right,
                        }) if matches!((left.as_ref(), right.as_ref()), (EvalExpr::StrLit(l), EvalExpr::StrLit(r)) if l == exp_l && r == exp_r)
                    )
                ),
                "`{where_q}` must stay a string literal comparison, got {:?}",
                where_lit.stages
            );
        }

        // Quoted slash-bearing vendor paths with numeric comparisons stay `PipeStage::Where`
        // (never silently lowered to `EvalExpr::StrLit`), while real arithmetic (`bytes/div > 10`)
        // still lowers to `PipeStage::Eval`.
        let p_k8s_gt = parse_npl(r#"* | where "unmapped.k8s/replicas" > 1"#).unwrap();
        assert!(
            matches!(
                &p_k8s_gt.stages[..],
                [PipeStage::Where(FilterExpr::Compare { field, op: CmpOp::Gt, value })]
                    if field == "unmapped.k8s/replicas" && value == "1"
            ),
            "expected PipeStage::Where for quoted k8s/replicas > 1, got {:?}",
            p_k8s_gt.stages
        );
        let p_k8s_eq = parse_npl(r#"* | where "unmapped.labels.k8s-pod/app" = 200"#).unwrap();
        assert!(
            matches!(
                &p_k8s_eq.stages[..],
                [PipeStage::Where(FilterExpr::Compare { field, op: CmpOp::Eq, value })]
                    if field == "unmapped.labels.k8s-pod/app" && value == "200"
            ),
            "expected PipeStage::Where for quoted k8s-pod/app = 200, got {:?}",
            p_k8s_eq.stages
        );
        let p_arith = parse_npl("* | where bytes/div > 10").unwrap();
        assert!(
            matches!(p_arith.stages.first(), Some(PipeStage::Eval { .. })),
            "expected arithmetic bytes/div > 10 to lower to Eval, got {:?}",
            p_arith.stages
        );
    }

    /// NAN-6307: `nanosiem-query` prints a `where` filter on a quoted name as
    /// `"a b"=("/x")`. It must be the filter `field="/x"`, wildcards included.
    #[test]
    fn where_takes_a_quoted_name_with_the_value_in_parentheses() {
        for value in ["/x", "/api/v1", "/x*", "*/x*", "/x?", "*", "", "a b", "a|b", "5"] {
            for op in ["=", "!=", "<>", ">", ">=", "<", "<="] {
                for name in [r#""zz""#, "'zz'"] {
                    let got = parse_npl(&format!(r#"* | where {name}{op}("{value}")"#)).unwrap();
                    let want = parse_npl(&format!(r#"* | where zz{op}"{value}""#)).unwrap();
                    assert_eq!(format!("{got:?}"), format!("{want:?}"), "{name}{op}({value})");
                }
            }
        }
        let spaced = parse_npl(r#"* | where "a b" = ( "/x" ) OR NOT ("c d"!=('/y"z') status_id=1)"#).unwrap();
        let [PipeStage::Where(filter)] = &spaced.stages[..] else {
            panic!("{:?}", spaced.stages)
        };
        let filter = CiCompiledFilter::compile(filter).unwrap();
        assert!(filter.eval_json(&serde_json::json!({"a b": "/x", "c d": "n", "status_id": 1})));
        assert!(filter.eval_json(&serde_json::json!({"a b": "n", "c d": "/y\"z", "status_id": 1})));
        assert!(!filter.eval_json(&serde_json::json!({"a b": "n", "c d": "n", "status_id": 1})));

        // Only this form: two quoted strings still compare as text, and a base search has no such value.
        let text = parse_npl(r#"* | where "a b"="/x""#).unwrap();
        assert!(matches!(text.stages.first(), Some(PipeStage::Eval { .. })), "{:?}", text.stages);
        for refused in [
            r#""a b"=("/x")"#,
            r#"* | where ab=("/x" OR "/y") AND "#,
            r#"* | where "a b"=("/x""#,
        ] {
            assert!(parse_npl(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn nan6432_npl_eval_or_zero_conversions_and_to_char_parity() {
        let q = r#"* | eval i1=toIntOrZero("42"), i2=toInt64OrZero("9999999999"), i3=toInt32OrZero("9999999999"), i4=to_int_or_zero(missing_f), i5=toIntOrZero("NaN"), f1=toFloatOrZero("3.5"), f2=toFloat64OrZero("NaN"), f3=to_float_or_zero("inf"), f4=toFloat(missing_f), tc=to_char(1700003661, "%Y-%m-%d %H:%M")"#;
        let parsed = parse_npl(q).expect("parse npl");
        assert_eq!(parsed.stages.len(), 10);
        let lookup = |_: &str| String::new();
        let vals: Vec<serde_json::Value> = parsed
            .stages
            .iter()
            .map(|stage| match stage {
                PipeStage::Eval { expr, .. } => expr.eval_val(&lookup).into_json_value(),
                other => panic!("expected PipeStage::Eval, got {other:?}"),
            })
            .collect();
        assert_eq!(vals[0], serde_json::json!(42));
        assert_eq!(vals[1], serde_json::json!(9_999_999_999i64));
        assert_eq!(vals[2], serde_json::json!(0));
        assert_eq!(vals[3], serde_json::json!(0));
        assert_eq!(vals[4], serde_json::json!(0));
        assert_eq!(vals[5], serde_json::json!(3.5));
        assert_eq!(vals[6], serde_json::json!(0));
        assert_eq!(vals[7], serde_json::json!(0));
        assert_eq!(vals[8], serde_json::json!(0));
        assert_eq!(vals[9], serde_json::json!("2023-11-14 23:14"));
    }
}
